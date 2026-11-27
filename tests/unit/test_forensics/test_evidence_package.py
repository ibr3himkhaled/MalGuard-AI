"""Focused tests for the evidence package export.

Covers: ZIP contents, case metadata, IOC CSV/JSON, STIX bundle validity,
security evidence, custody ledger verification, SHA-256 manifest
verification, and that no malware binary is packaged.
"""

from __future__ import annotations

import json
import zipfile
from datetime import datetime, timezone

from malguard.api.analysis_store import analysis_store
from malguard.common.constants import AnalysisStatus
from malguard.common.types import AnalysisResult, RiskResult
from malguard.forensics.case_store import case_store
from malguard.forensics.evidence_package import evidence_package
from malguard.security.access_control import Principal
from malguard.security_intelligence.stix import STIXValidator


def _sha() -> str:
    import uuid

    return uuid.uuid4().hex * 2


def _completed(sha: str) -> AnalysisResult:
    now = datetime.now(timezone.utc)
    return AnalysisResult(
        file_name="sample.exe",
        file_type="pe",
        sha256=sha,
        file_size=128,
        is_malicious=False,
        ml_result=None,
        risk_result=RiskResult(score=0.0, level="inconclusive", breakdown=[]),
        explanation="",
        features={},
        started_at=now,
        completed_at=now,
        status=AnalysisStatus.COMPLETED.value,
    )


def _make_analysis_with_si(analysis_id: str, si_payload: dict) -> None:
    sha = _sha()
    analysis_store.create(
        analysis_id,
        file_name="sample.exe",
        file_type="pe",
        sha256=sha,
        file_size=128,
    )
    result = _completed(sha)
    result.analysis_evidence = {"security_intelligence": si_payload}
    analysis_store.save(analysis_id, result)


def _si_payload(analysis_id: str) -> dict:
    evidence = [
        {
            "evidence_id": "ev-0001",
            "analysis_id": analysis_id,
            "engine": "yara",
            "component": "yara_scanner",
            "finding_type": "yara_match",
            "indicator_type": "domain",
            "indicator_value": "bad.example.com",
            "description": "YARA rule match",
            "severity": "medium",
            "confidence": "strong_static",
            "source": "yara_engine",
            "attck_technique_id": "T1059",
            "observed_at": "2026-11-27T00:00:00+00:00",
            "related_evidence_ids": [],
            "tags": ["yara"],
        },
        {
            "evidence_id": "ev-0002",
            "analysis_id": analysis_id,
            "engine": "ioc_extractor",
            "component": "ioc_extractor",
            "finding_type": "ioc_extracted",
            "indicator_type": "ipv4",
            "indicator_value": "1.2.3.4",
            "description": "Extracted ipv4",
            "severity": "informational",
            "confidence": "unverified",
            "source": "ioc_extractor",
            "attck_technique_id": None,
            "observed_at": "2026-11-27T00:00:00+00:00",
            "related_evidence_ids": [],
            "tags": ["ioc"],
        },
    ]
    return {
        "analysis_id": analysis_id,
        "file_sha256": "a" * 64,
        "file_type": "pe",
        "engine_verdicts": {
            "yara": {
                "engine": "yara",
                "status": "completed_with_findings",
                "evidence_count": 2,
                "error": None,
                "runtime_ms": 1.0,
            }
        },
        "evidence": {
            "analysis_id": analysis_id,
            "file_sha256": "a" * 64,
            "evidence_count": 2,
            "evidence": evidence,
        },
        "extended_risk": {"level": "medium", "score": 42.0},
        "attack_mappings": [{"technique_id": "T1059", "technique_name": "Command"}],
        "attack_navigator_layer": {"versions": {}},
        "runtime_ms": 1.0,
        "limitations": [],
    }


def _principal() -> Principal:
    return Principal(user_id="u-owner", username="owner", role="analyst")


def _make_case_with_analysis() -> str:
    owner = _principal()
    case = case_store.create_case(title="Export case", owner=owner)
    analysis_id = f"an-{__import__('uuid').uuid4().hex}"
    _make_analysis_with_si(analysis_id, _si_payload(analysis_id))
    case_store.link_analysis(case.case_id, analysis_id, owner=owner)
    return case.case_id


def test_export_package_contents_and_manifest() -> None:
    case_id = _make_case_with_analysis()
    result = evidence_package.build(case_id, _principal())
    zip_path = result["zip_path"]

    with zipfile.ZipFile(zip_path, "r") as zf:
        names = zf.namelist()
        assert "MalGuard_Case_Export/manifest.json" in names
        # No malware binary packaged.
        assert not any(n.endswith((".exe", ".dll", ".bin")) for n in names)
        # Expected artifacts present.
        assert any(n.endswith("case_metadata.json") for n in names)
        assert any(n.endswith("manifest.json") for n in names)
        assert any(
            n.startswith("MalGuard_Case_Export/reports/") and n.endswith(".pdf")
            for n in names
        )
        assert any(n.startswith("MalGuard_Case_Export/intelligence/") for n in names)
        assert any(n.startswith("MalGuard_Case_Export/evidence/") for n in names)

        manifest = json.loads(zf.read("MalGuard_Case_Export/manifest.json"))
        # Manifest does not include itself.
        assert not any(e["relative_path"] == "MalGuard_Case_Export/manifest.json" for e in manifest)
        # Every packaged artifact (except manifest) is in the manifest.
        packaged = {n for n in names if n != "MalGuard_Case_Export/manifest.json"}
        manifest_paths = {e["relative_path"] for e in manifest}
        assert packaged == manifest_paths, (packaged, manifest_paths)

        # Verify each manifest hash against packaged bytes.
        for entry in manifest:
            data = zf.read(entry["relative_path"])
            import hashlib

            actual = hashlib.sha256(data).hexdigest()
            assert actual == entry["sha256"], entry["relative_path"]
            assert entry["size"] == len(data)


def test_export_case_metadata() -> None:
    case_id = _make_case_with_analysis()
    result = evidence_package.build(case_id, _principal())
    with zipfile.ZipFile(result["zip_path"], "r") as zf:
        metadata = json.loads(zf.read("MalGuard_Case_Export/case_metadata.json"))
    assert metadata["case_id"] == case_id
    assert metadata["title"] == "Export case"
    assert metadata["status"] == "open"
    assert metadata["exported_at"]
    assert len(metadata["linked_analyses"]) == 1


def test_export_iocs_json_and_csv() -> None:
    case_id = _make_case_with_analysis()
    result = evidence_package.build(case_id, _principal())
    with zipfile.ZipFile(result["zip_path"], "r") as zf:
        iocs_json = json.loads(zf.read("MalGuard_Case_Export/intelligence/iocs.json"))
        iocs_csv = zf.read("MalGuard_Case_Export/intelligence/iocs.csv").decode("utf-8")
    assert iocs_json["count"] >= 2
    values = {ioc["indicator_value"] for ioc in iocs_json["iocs"]}
    assert "bad.example.com" in values
    assert "1.2.3.4" in values
    assert "indicator_type,indicator_value" in iocs_csv


def test_export_stix_bundle_valid() -> None:
    case_id = _make_case_with_analysis()
    result = evidence_package.build(case_id, _principal())
    with zipfile.ZipFile(result["zip_path"], "r") as zf:
        bundle = json.loads(
            zf.read(
                "MalGuard_Case_Export/intelligence/threat_intelligence.stix.json"
            )
        )
    validator = STIXValidator()
    validation = validator.validate_bundle(bundle)
    assert validation.valid, validation.errors
    assert validation.bundle_id


def test_export_custody_ledger_verified() -> None:
    case_id = _make_case_with_analysis()
    result = evidence_package.build(case_id, _principal())
    assert result["custody_chain_valid"] is True
    with zipfile.ZipFile(result["zip_path"], "r") as zf:
        custody = json.loads(zf.read("MalGuard_Case_Export/evidence/custody_ledger.json"))
    assert custody["chain_valid"] is True
    assert custody["event_count"] >= 1


def test_export_security_evidence() -> None:
    case_id = _make_case_with_analysis()
    result = evidence_package.build(case_id, _principal())
    with zipfile.ZipFile(result["zip_path"], "r") as zf:
        evidence = json.loads(zf.read("MalGuard_Case_Export/evidence/security_evidence.json"))
    assert "analyses" in evidence
    assert len(evidence["analyses"]) == 1


def test_export_requires_visible_case() -> None:
    try:
        evidence_package.build("does-not-exist", _principal())
    except KeyError:
        pass
    else:
        raise AssertionError("exporting a missing case should raise KeyError")
