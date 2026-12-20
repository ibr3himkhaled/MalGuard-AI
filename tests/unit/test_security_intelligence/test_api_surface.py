"""API and dashboard surface for the security-intelligence layer."""

from __future__ import annotations

import hashlib
import io
import uuid
from datetime import datetime, timezone

from malguard.api.analysis_store import analysis_store
from malguard.common.constants import RiskLevel
from malguard.common.types import AnalysisResult, RiskResult
from tests.conftest import ADMIN_USERNAME

BASE = "/api/v1/security-intelligence"


def _make_completed_analysis(
    analysis_evidence: dict | None = None, owner_username: str | None = None
) -> str:
    analysis_id = f"si-api-{uuid.uuid4().hex}"
    payload = b"demo fixture"
    digest = hashlib.sha256(payload).hexdigest()
    analysis_store.create(
        analysis_id,
        file_name="demo.txt",
        file_type="txt",
        sha256=digest,
        file_size=len(payload),
        owner_username=owner_username,
    )
    now = datetime.now(timezone.utc)
    result = AnalysisResult(
        file_name="demo.txt",
        file_type="txt",
        sha256=digest,
        file_size=len(payload),
        is_malicious=False,
        ml_result=None,
        risk_result=RiskResult(
            score=0.0, level=RiskLevel.INCONCLUSIVE.value, breakdown=[]
        ),
        explanation="",
        features={},
        started_at=now,
        completed_at=now,
        status="completed",
    )
    result.analysis_evidence = (
        {"security_intelligence": analysis_evidence} if analysis_evidence else None
    )
    analysis_store.save(analysis_id, result)
    return analysis_id


def _si_payload() -> dict:
    return {
        "analysis_id": "si-api",
        "file_sha256": "d" * 64,
        "file_type": "txt",
        "engine_verdicts": {
            "yara": {
                "engine": "yara",
                "status": "completed_with_findings",
                "evidence_count": 1,
                "error": None,
            },
            "ioc": {
                "engine": "ioc",
                "status": "completed_with_findings",
                "evidence_count": 2,
                "error": None,
            },
            "attck": {
                "engine": "attck",
                "status": "completed_no_findings",
                "evidence_count": 0,
                "error": None,
            },
            "capa": {
                "engine": "capa",
                "status": "unsupported_input",
                "evidence_count": 0,
                "error": "capa does not support txt",
            },
        },
        "evidence": {
            "analysis_id": "si-api",
            "file_sha256": "d" * 64,
            "case_id": None,
            "evidence_count": 2,
            "evidence": [
                {
                    "evidence_id": "ev_1",
                    "analysis_id": "si-api",
                    "engine": "yara",
                    "severity": "medium",
                    "description": "MALGUARD_SCRIPT_001 matched",
                    "indicator_type": None,
                    "indicator_value": None,
                },
                {
                    "evidence_id": "ev_2",
                    "analysis_id": "si-api",
                    "engine": "ioc_extractor",
                    "severity": "informational",
                    "description": "Extracted domain: malguard-test.invalid",
                    "indicator_type": "domain",
                    "indicator_value": "malguard-test.invalid",
                },
            ],
        },
        "extended_risk": {"combined_score": 10.0, "verdict": "inconclusive"},
        "attack_mappings": [],
        "limitations": ["capa: unsupported_input"],
    }


def test_attck_endpoint_serves_pinned_dataset(client):
    response = client.get(f"{BASE}/attck/techniques")
    if response.status_code == 503:
        body = response.json()
        # Clean checkout may not have pinned ATT&CK dataset; service must report unavailability honestly.
        assert body.get("available") is False
        assert body.get("error_code") == "si_attck_unavailable"
        return
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["available"] is True
    assert body["technique_count"] > 600
    assert len(body["dataset_digest"]) == 64
    ids = {t["technique_id"] for t in body["techniques"]}
    assert "T1059" in ids


def test_unconfigured_misp_is_reported_as_disabled_not_clean(client):
    response = client.get(
        f"{BASE}/threat-intel/lookup",
        params={"indicator": "malguard-test.invalid", "indicator_type": "domain"},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "disabled"
    assert "not configured" in (body["error"] or "").lower()


def test_stix_export_includes_analysis_evidence_and_is_valid(client):
    analysis_id = _make_completed_analysis(_si_payload())
    response = client.post(
        f"{BASE}/stix/export",
        json={"analysis_id": analysis_id, "case_id": "case-demo"},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["validation"]["valid"] is True
    bundle = body["stix_bundle"]
    assert "spec_version" not in bundle
    types = [obj["type"] for obj in bundle["objects"]]
    assert "file" in types
    assert "domain-name" in types
    assert "observed-data" in types
    assert "report" in types
    assert any(obj.get("value") == "malguard-test.invalid" for obj in bundle["objects"])

    imported = client.post(f"{BASE}/stix/import", json=bundle)
    assert imported.status_code == 200
    assert imported.json()["valid"] is True


def test_dashboard_renders_server_side_security_intelligence(client):
    """The analysis page renders the stored security-intelligence evidence.

    The page is a React view of ``/api/v1/ui/analysis/<id>`` now, so the same
    claims are asserted against that projection: the rule that matched, the
    domain it extracted and the engine's own status all reach the console.
    """
    analysis_id = _make_completed_analysis(_si_payload())
    response = client.get(f"/api/v1/ui/analysis/{analysis_id}")
    assert response.status_code == 200
    body = response.text
    assert "security_intelligence" in body
    assert "MALGUARD_SCRIPT_001 matched" in body
    assert "Extracted domain: malguard-test.invalid" in body
    assert "capa: unsupported_input" in body


def test_explain_endpoint_explains_the_same_stored_evidence(client):
    analysis_id = _make_completed_analysis(_si_payload())
    response = client.get(f"{BASE}/explain/{analysis_id}")
    assert response.status_code == 200, response.text
    body = response.json()

    assert body["analysis_id"] == analysis_id
    assert body["model_explanation"]["available"] is False
    findings = body["security_explanation"]["findings"]
    assert {"yara", "ioc_extractor"} <= {f["engine"] for f in findings}
    assert any("MALGUARD_SCRIPT_001" in f["description"] for f in findings)
    # The stored risk assessment is returned, not a recomputation that would
    # silently drop the security-intelligence evidence. The extended
    # assessment is a separate advisory dimension: it cannot occupy the
    # authoritative ``verdict`` slot.
    assessment = body["risk_assessment"]
    assert body["verdict"] == "inconclusive"
    assert assessment["stored_risk"]["level"] == "inconclusive"
    assert assessment["advisory_verdict"] == "inconclusive"
    assert assessment["verdict_dimension"] == "extended_advisory"
    assert "verdict" not in assessment


def test_yara_and_ioc_endpoints_scan_uploaded_bytes(client):
    fixture = b"powershell FromBase64String($x); IEX($x) beacon malguard-test.invalid 93.184.216.34"
    yara_response = client.post(
        f"{BASE}/yara/scan",
        files={"file": ("fixture.txt", io.BytesIO(fixture), "text/plain")},
    )
    assert yara_response.status_code == 200, yara_response.text
    yara_body = yara_response.json()
    assert [
        m["rule_id"] for m in yara_body["result"]["matches"]
    ] == ["MALGUARD_SCRIPT_001"]

    ioc_response = client.post(
        f"{BASE}/ioc/extract",
        files={"file": ("fixture.txt", io.BytesIO(fixture), "text/plain")},
    )
    assert ioc_response.status_code == 200, ioc_response.text
    values = {
        (i["indicator_type"], i["original_value"]) for i in ioc_response.json()["iocs"]
    }
    assert ("domain", "malguard-test.invalid") in values
    assert ("ipv4", "93.184.216.34") in values
    # The API must not disclose the server-side temp path.
    references = {i["source_reference"] for i in ioc_response.json()["iocs"]}
    assert references == {"fixture.txt"}


def test_explain_is_not_readable_by_another_user(analyst_client):
    """Cross-user explain must 404, exactly like GET /api/v1/analyze/{id}.

    Regression: the handler used to read the store without
    ``authorize_analysis``, exposing feature attributions and stored
    evidence of another user's analysis to any authenticated principal.
    """
    analysis_id = _make_completed_analysis(owner_username=ADMIN_USERNAME)
    response = analyst_client.get(f"{BASE}/explain/{analysis_id}")
    assert response.status_code == 404
    assert response.json()["error_code"] == "si_analysis_not_found"


def test_stix_export_is_not_readable_by_another_user(analyst_client):
    """Cross-user STIX export must 404 like the analysis detail route."""
    analysis_id = _make_completed_analysis(owner_username=ADMIN_USERNAME)
    response = analyst_client.post(
        f"{BASE}/stix/export", json={"analysis_id": analysis_id}
    )
    assert response.status_code == 404
    assert response.json()["detail"] == "analysis not found"
