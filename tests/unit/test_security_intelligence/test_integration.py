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



def _worker_yara_payload(path, analysis_id: str, file_sha256: str) -> dict:
    """Model the serialized YARA result produced by the isolated worker."""
    output = YaraScanner(rule_manager=build_demo_rule_manager()).scan(
        str(path),
        analysis_id=analysis_id,
        file_sha256=file_sha256,
    )
    scan = output["result"]
    return {
        "status": scan["status"],
        "error": scan.get("error"),
        "runtime_ms": scan.get("scan_time_ms"),
        "evidence": [item.to_dict() for item in output["evidence"]],
        "ruleset_manifest_digest": scan.get("ruleset_manifest_digest"),
    }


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


def test_attack_mapping_inherits_capa_failure(tmp_path):
    """The reference case: capa errored, so ATT&CK must not look clean."""
    from types import SimpleNamespace

    from malguard.security_intelligence.models import EngineStatus
    from malguard.security_intelligence.pipeline import EngineVerdict

    service = SecurityIntelligenceService()
    verdict, mappings, layer = service._run_attack(
        SimpleNamespace(all=lambda: ()),
        None,
        None,
        "test-analysis",
        capa_verdict=EngineVerdict(
            engine="capa",
            status=EngineStatus.ERROR.value,
            evidence_count=0,
            error="AttributeError: broken",
        ),
    )

    assert verdict.status == "skipped_dependency_failed"
    assert "no capability input" in verdict.error
    assert "broken" in verdict.error
    assert mappings == []
    assert layer is None


def test_attack_mapping_inherits_capa_timeout(tmp_path):
    """A capa timeout is partial coverage, not a clean ATT&CK run."""
    from types import SimpleNamespace

    from malguard.security_intelligence.models import EngineStatus
    from malguard.security_intelligence.pipeline import EngineVerdict

    service = SecurityIntelligenceService()
    verdict, mappings, layer = service._run_attack(
        SimpleNamespace(all=lambda: ()),
        None,
        None,
        "test-analysis",
        capa_verdict=EngineVerdict(
            engine="capa",
            status=EngineStatus.TIMEOUT.value,
            evidence_count=0,
            error="capa timed out after 60.0s",
        ),
    )

    assert verdict.status == "skipped_dependency_failed"
    assert "capa timeout" in verdict.error
    assert "60.0s" in verdict.error
    assert mappings == []
    assert layer is None


def test_pipeline_keeps_completed_no_findings_engines_in_engine_results(tmp_path):
    """An engine that ran and found nothing is a result, not an absence."""
    path = tmp_path / "ordinary.txt"
    path.write_bytes(b"ordinary text with no indicators at all")

    service = SecurityIntelligenceService()
    analysis_id = "test-no-findings"
    file_sha256 = "c" * 64

    result = service.analyze(
        analysis_id=analysis_id,
        file_sha256=file_sha256,
        file_type="txt",
        storage_path=str(path),
        features={},
        ml_result=None,
        baseline_risk_result=RiskEngine().compute({}, None),
        worker_enrichment={
            "yara": _worker_yara_payload(path, analysis_id, file_sha256)
        },
    )

    assert result.engine_verdicts["yara"].status == "completed_no_findings"
    assert result.extended_risk.engine_results["yara"]["status"] == "completed_no_findings"
    assert result.extended_risk.engine_results["yara"]["evidence"] == []
    assert result.extended_risk.coverage["engines_completed"] >= 1
    assert "yara" in result.extended_risk.coverage["engine_states"]
    serialized = result.to_dict()["extended_risk"]
    assert serialized["engine_results"]["yara"]["status"] == "completed_no_findings"


def test_apk_inventory_keeps_unsupported_and_not_applicable_states(tmp_path):
    """An APK run has no deobfuscation slot, and CAPA/ATT&CK are stated honestly."""
    import zipfile

    path = tmp_path / "sample.apk"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", "<manifest/>")
        archive.writestr("classes.dex", "dex\n035\0")

    service = SecurityIntelligenceService()
    analysis_id = "test-apk-inventory"
    file_sha256 = "e" * 64

    result = service.analyze(
        analysis_id=analysis_id,
        file_sha256=file_sha256,
        file_type="apk",
        storage_path=str(path),
        features={},
        ml_result=None,
        baseline_risk_result=RiskEngine().compute({}, None),
        worker_enrichment={
            "yara": _worker_yara_payload(path, analysis_id, file_sha256)
        },
    )

    verdicts = {name: v.status for name, v in result.engine_verdicts.items()}
    assert verdicts["yara"] == "completed_no_findings"
    assert verdicts["capa"] == "unsupported_input"
    assert verdicts["attck"] == "not_applicable"
    assert verdicts["misp"] == "not_configured"

    states = result.extended_risk.coverage["engine_states"]
    assert set(states) == {"yara", "ioc", "capa", "attck", "misp"}
    assert "deobfuscator" not in states

    serialized = result.to_dict()["extended_risk"]
    assert serialized["engine_results"]["yara"]["status"] == "completed_no_findings"
    assert serialized["engine_results"]["capa"]["status"] == "unsupported_input"
    assert serialized["engine_results"]["attck"]["status"] == "not_applicable"
    assert serialized["engine_results"]["misp"]["status"] == "not_configured"


def test_pipeline_reports_each_engine_status_honestly(tmp_path):
    path = tmp_path / "demo.txt"
    # The demo YARA rule needs the reserved markers; the routable address is
    # the one the IOC stage may report (documentation IPs are filtered).
    path.write_bytes(b"beacon malguard-test.invalid 192.0.2.10 93.184.216.34")

    service = SecurityIntelligenceService()
    analysis_id = "test-pipeline"
    file_sha256 = "b" * 64

    result = service.analyze(
        analysis_id=analysis_id,
        file_sha256=file_sha256,
        file_type="txt",
        storage_path=str(path),
        features={},
        ml_result=None,
        baseline_risk_result=RiskEngine().compute({}, None),
        worker_enrichment={
            "yara": _worker_yara_payload(path, analysis_id, file_sha256)
        },
    )

    verdicts = {name: v.status for name, v in result.engine_verdicts.items()}
    assert verdicts["yara"] == "completed_with_findings"
    assert verdicts["ioc"] == "completed_with_findings"
    assert verdicts["capa"] in {"unsupported_input", "external_service_unavailable", "not_configured"}
    assert verdicts["misp"] == "not_configured"
    # ATT&CK maps capa's explicit references. When capa does not accept this
    # input the mapping is not applicable; otherwise it is an explicit
    # dependency skip. Neither claims it ran and found nothing.
    expected_attck = (
        "not_applicable"
        if verdicts["capa"] == "unsupported_input"
        else "skipped_dependency_failed"
    )
    assert verdicts["attck"] == expected_attck
    assert "ATT&CK mapping has no capability input" in (
        result.engine_verdicts["attck"].error or ""
    )

    assert result.evidence_store is not None
    assert result.evidence_store.count() >= 3
    # IOC evidence is grouped under the ``ioc`` slot; the producer name must
    # not become a second engine in coverage or the engine map.
    assert "ioc" in result.extended_risk.engine_results
    assert "ioc_extractor" not in result.extended_risk.engine_results
    serialized = result.to_dict()
    assert serialized["engine_verdicts"]["misp"]["status"] == "not_configured"
    assert serialized["evidence"]["evidence_count"] == result.evidence_store.count()
    assert any("capa:" in lim for lim in result.limitations)
