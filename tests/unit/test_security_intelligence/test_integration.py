"""Security-intelligence integration: IOC validation, correlation, STIX, risk."""

from __future__ import annotations

import json

import pytest

from malguard.risk.engine import RiskEngine
from malguard.security_intelligence import Evidence, EvidenceStore
from malguard.security_intelligence.ioc import ExtractionSource, IOCExtractor
from malguard.security_intelligence.ioc.models import ValidationStatus
from malguard.security_intelligence.models import ConfidenceLevel
from malguard.security_intelligence.pipeline import SecurityIntelligenceService
from malguard.security_intelligence.risk_engine import ExtendedRiskEngine
from malguard.security_intelligence.stix import STIXBuilder, STIXValidator
from malguard.security_intelligence.yara import YaraScanner
from malguard.security_intelligence.yara.rules import build_demo_rule_manager


def _evidence(evidence_id: str, engine: str, value: str = "malguard-test.invalid"):
    return Evidence(
        evidence_id=evidence_id,
        analysis_id="test",
        engine=engine,
        component=engine,
        finding_type="ioc_extracted",
        description=f"{engine} saw {value}",
        severity="medium",
        confidence=ConfidenceLevel.MODERATE_STATIC,
        indicator_type="domain",
        indicator_value=value,
    )


def test_ioc_validator_rejects_file_names_and_accepts_reserved_domain():
    extractor = IOCExtractor()
    source = ExtractionSource(analyzer="test")

    iocs = extractor.extract_from_bytes(
        b"import msvcrt.dll; where.pdb; beacon malguard-test.invalid",
        source,
    )
    values = {(i.indicator_type, i.original_value) for i in iocs}
    assert ("domain", "malguard-test.invalid") in values
    assert all(i.validation_status == ValidationStatus.VALID for i in iocs)
    assert not any(v.endswith(".dll") or v.endswith(".pdb") for _, v in values)


def test_correlation_marks_duplicate_observation_as_corroboration_only():
    store = EvidenceStore(analysis_id="test")
    store.add(_evidence("ev_a", "yara"))
    store.add(_evidence("ev_b", "ioc_extractor"))

    engine = ExtendedRiskEngine()
    assessment = engine.assess(
        features={},
        ml_result=None,
        baseline_risk_result=RiskEngine().compute({}, None),
        evidence=store.all(),
    )

    assert "ev_b" in assessment.corroboration_ids
    assert "ev_b" not in assessment.scoring_evidence_ids
    assert "ev_a" in assessment.scoring_evidence_ids


def test_stix_bundle_is_valid_21_and_sanitization_preserves_observables():
    stix2 = pytest.importorskip("stix2")

    builder = STIXBuilder()
    builder.add_identity()
    file_ref = builder.add_file(
        "a" * 64, file_name=r"C:\Users\alice\sample.exe", file_size=10
    )
    domain_ref = builder.add_domain("malguard-test.invalid")
    url_ref = builder.add_url("http://malguard-test.invalid/payload")
    builder.add_indicator(f"[file:hashes.'SHA-256' = '{'a' * 64}']")
    builder.add_observed_data([file_ref, domain_ref, url_ref])
    builder.add_attack_pattern("Command and Scripting Interpreter", "T1059")
    builder.add_report("Investigation")

    bundle = builder.build()
    stix2.parse(json.dumps(bundle), allow_custom=False)
    assert "spec_version" not in bundle

    sanitized = STIXValidator().sanitize_for_export(bundle)
    stix2.parse(json.dumps(sanitized), allow_custom=False)
    assert STIXValidator().validate_bundle(sanitized).valid

    file_obj = next(o for o in sanitized["objects"] if o["type"] == "file")
    url_obj = next(o for o in sanitized["objects"] if o["type"] == "url")
    assert file_obj["name"] == "[PATH_REDACTED]"
    assert url_obj["value"] == "http://malguard-test.invalid/payload"


def test_pipeline_reports_each_engine_status_honestly(tmp_path):
    path = tmp_path / "demo.txt"
    path.write_bytes(b"beacon malguard-test.invalid 192.0.2.10")

    service = SecurityIntelligenceService()
    service.yara_scanner = YaraScanner(rule_manager=build_demo_rule_manager())

    result = service.analyze(
        analysis_id="test-pipeline",
        file_sha256="b" * 64,
        file_type="txt",
        storage_path=str(path),
        features={},
        ml_result=None,
        baseline_risk_result=RiskEngine().compute({}, None),
    )

    verdicts = {name: v.status for name, v in result.engine_verdicts.items()}
    assert verdicts["yara"] == "completed_with_findings"
    assert verdicts["ioc"] == "completed_with_findings"
    assert verdicts["capa"] in {"unsupported_input", "external_service_unavailable", "not_configured"}
    assert verdicts["misp"] == "not_configured"
    assert verdicts["attck"] in {"completed_no_findings", "external_service_unavailable", "not_configured"}

    assert result.evidence_store is not None
    assert result.evidence_store.count() >= 3
    serialized = result.to_dict()
    assert serialized["engine_verdicts"]["misp"]["status"] == "not_configured"
    assert serialized["evidence"]["evidence_count"] == result.evidence_store.count()
    assert any("capa:" in lim for lim in result.limitations)
