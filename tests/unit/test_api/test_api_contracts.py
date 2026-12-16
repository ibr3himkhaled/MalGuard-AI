"""API contract checks for critical frontend/backend boundaries.

These tests validate real response shapes against declared Pydantic schemas and
pin key frontend-consumed fields/enums. They are intentionally behavior-preserving:
they assert current contracts, not desired redesigns.
"""

from __future__ import annotations

import io
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from malguard.api.presentation import build_analysis_response
from malguard.api.schemas import (
    AnalysisResponse,
    HistoryPageSchema,
    UploadResponse,
)
from malguard.common.constants import AnalysisStatus
from malguard.common.types import AnalysisResult, MLResult, RiskResult

TS_TYPES = Path(__file__).resolve().parents[3] / "frontend" / "src" / "lib" / "types.ts"


def _ts_interface_fields(name: str) -> set[str]:
    text = TS_TYPES.read_text(encoding="utf-8")
    m = re.search(rf"export interface {re.escape(name)} \{{(.*?)\n\}}", text, re.S)
    assert m, f"interface {name} not found in frontend/src/lib/types.ts"
    body = m.group(1)
    fields = set()
    for line in body.splitlines():
        m2 = re.match(r"\s*([A-Za-z0-9_]+)\??:\s*", line)
        if m2:
            fields.add(m2.group(1))
    return fields


def _synthetic_result(**overrides) -> AnalysisResult:
    defaults: dict[str, Any] = dict(
        file_name="sample.pdf",
        file_type="pdf",
        sha256="a" * 64,
        file_size=1024,
        is_malicious=False,
        ml_result=MLResult(
            prediction=0,
            confidence=0.9,
            model_name="universal_rf",
            model_version="1.0",
            feature_importance={},
            feature_importance_kind="none",
            feature_importance_scope="global",
            feature_schema_id="test-schema",
            schema_id="test-contract",
        ),
        risk_result=RiskResult(
            score=15.0,
            level="low",
            breakdown=[],
            score_basis="static analysis indicators only",
        ),
        explanation="explanation",
        features={"entropy": 7.5},
        status=AnalysisStatus.COMPLETED.value,
        started_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc),
    )
    defaults.update(overrides)
    return AnalysisResult(**defaults)


def test_ts_types_cover_critical_api_fields() -> None:
    """Frontend TS expectations include critical fields consumed by pages."""
    auth_me = _ts_interface_fields("AuthMe")
    assert {"authenticated", "user"}.issubset(auth_me)

    history = _ts_interface_fields("HistoryPageData")
    assert {
        "items", "total", "page", "page_size", "page_count", "has_next", "has_previous"
    }.issubset(history)

    upload = _ts_interface_fields("UploadResponse")
    assert {"analysis_id", "status", "file_name", "file_type", "sha256"}.issubset(upload)

    analysis = _ts_interface_fields("AnalysisResult")
    for field in [
        "analysis_id", "status", "verdict", "file_type", "sha256",
        "risk_score", "is_scored", "risk_level", "ml_error",
        "ml_inference_status",
    ]:
        assert field in analysis

    workspace = _ts_interface_fields("AnalysisWorkspace")
    assert {"result", "capability", "explanation_state"}.issubset(workspace)


def test_auth_csrf_and_me_contract(anonymous_client: TestClient, client: TestClient) -> None:
    csrf = anonymous_client.get("/api/v1/auth/csrf")
    assert csrf.status_code == 200
    body = csrf.json()
    assert set(body) >= {"csrf_token", "cookie_name"}
    assert body["cookie_name"]

    me_anon = anonymous_client.get("/api/v1/auth/me")
    assert me_anon.status_code == 401
    err = me_anon.json()
    assert "detail" in err

    me = client.get("/api/v1/auth/me")
    assert me.status_code == 200
    body = me.json()
    assert body["authenticated"] is True
    assert set(body["user"]) >= {"id", "username", "role"}
    assert body["auth_method"] in {"session", "bearer"}


def test_auth_login_error_contract(anonymous_client: TestClient) -> None:
    # CSRF bootstrap + login with bad credentials
    csrf = anonymous_client.get("/api/v1/auth/csrf")
    token = csrf.json()["csrf_token"]
    res = anonymous_client.post(
        "/api/v1/auth/login",
        json={"username": "nope", "password": "wrong-password"},
        headers={"X-CSRF-Token": token},
    )
    assert res.status_code == 401
    body = res.json()
    assert body.get("error") == "invalid_credentials"
    assert "detail" in body


def test_bootstrap_contract(anonymous_client: TestClient) -> None:
    res = anonymous_client.get("/api/v1/ui/bootstrap")
    assert res.status_code == 200
    body = res.json()
    for key in ["capabilities", "signup", "runtime", "max_upload_mb", "not_validated_message"]:
        assert key in body
    caps = body["capabilities"]
    assert {"formats", "routes", "matrix", "algorithms"}.issubset(caps)
    assert set(caps["algorithms"]) == {"Random Forest", "XGBoost", "LightGBM"}
    assert isinstance(caps["formats"], list)
    assert isinstance(caps["routes"], list)


def test_dashboard_contract(client: TestClient) -> None:
    res = client.get("/api/v1/ui/dashboard")
    assert res.status_code == 200
    body = res.json()
    assert {
        "stats", "avg_confidence", "confidence_sample", "recent", "trend", "risk"
    }.issubset(body)
    assert set(body["stats"]) == {
        "total",
        "malicious",
        "suspicious",
        "low_risk",
        "benign",
        "inconclusive",
        "failed",
    }
    assert len(body["trend"]["labels"]) == 10


def test_history_contract(client: TestClient) -> None:
    res = client.get("/api/v1/analyze?page=1&page_size=10")
    assert res.status_code == 200
    body = res.json()
    HistoryPageSchema.model_validate(body)
    for key in [
        "items", "total", "page", "page_size", "page_count",
        "has_next", "has_previous", "verdict_counts", "applied_filters",
    ]:
        assert key in body
    for item in body["items"]:
        for key in [
            "analysis_id", "file_name", "file_type", "verdict", "status",
            "is_scored", "risk_level", "ml_available",
        ]:
            assert key in item


def test_upload_and_analysis_response_contract(
    client: TestClient, realistic_pe_bytes: bytes
) -> None:
    res = client.post(
        "/api/v1/analyze/upload",
        files={"file": ("sample.exe", io.BytesIO(realistic_pe_bytes), "application/octet-stream")},
    )
    assert res.status_code == 200, res.text
    body = res.json()
    UploadResponse.model_validate(body)
    for key in [
        "analysis_id", "status", "file_name", "file_type",
        "file_size", "sha256", "created_at",
    ]:
        assert key in body
    assert body["status"] in {"queued", "processing", "completed", "failed"}

    status = client.get(f"/api/v1/analyze/{body['analysis_id']}")
    assert status.status_code == 200
    sbody = status.json()
    assert {"analysis_id", "status"}.issubset(sbody)


def test_analysis_response_schema_allows_optional_fields() -> None:
    response = build_analysis_response("contract-1", _synthetic_result())
    AnalysisResponse.model_validate(response.model_dump(mode="json"))
    payload = response.model_dump(mode="json")
    for key in [
        "decision_trace", "evidence", "feature_diagnostics",
        "consistency_report", "ml_error", "ml_inference_status", "completed_at",
    ]:
        assert key in payload


def test_models_capabilities_selection_contract(client: TestClient) -> None:
    models = client.get("/api/v1/models/")
    assert models.status_code == 200
    mbody = models.json()
    assert "models" in mbody and "caveat" in mbody
    if mbody["models"]:
        assert "display" in mbody["models"][0]

    caps = client.get("/api/v1/models/capabilities")
    assert caps.status_code == 200
    assert "capabilities" in caps.json()

    routes = client.get("/api/v1/models/routes")
    assert routes.status_code == 200
    assert "routes" in routes.json()

    matrix = client.get("/api/v1/models/matrix")
    assert matrix.status_code == 200
    m = matrix.json()
    assert {"cells", "routes", "algorithms", "policy_version"}.issubset(m)

    selection = client.get("/api/v1/models/selection")
    assert selection.status_code == 200
    s = selection.json()
    assert {"matrix", "policy_version"}.issubset(s)

    if s["matrix"]:
        route = s["matrix"][0]["route"]
        detail = client.get(f"/api/v1/models/selection/{route}")
        assert detail.status_code == 200


def test_report_contract(client: TestClient) -> None:
    # No analyses case is valid 404; contract is stable error shape.
    res = client.get("/api/v1/reports/definitely-missing")
    assert res.status_code == 404
    body = res.json()
    assert "detail" in body

    summary = client.get("/api/v1/reports/summary/download")
    assert summary.status_code in {200, 404}


def test_security_intelligence_contracts(client: TestClient) -> None:
    lookup = client.get(
        "/api/v1/security-intelligence/threat-intel/lookup",
        params={"indicator": "abc", "indicator_type": "sha256"},
    )
    assert lookup.status_code == 200
    assert isinstance(lookup.json(), dict)

    techniques = client.get("/api/v1/security-intelligence/attck/techniques")
    assert techniques.status_code in {200, 503}
    tbody = techniques.json()
    assert "techniques" in tbody
    assert "available" in tbody

    explain_missing = client.get("/api/v1/security-intelligence/explain/does-not-exist")
    assert explain_missing.status_code == 404
    assert "detail" in explain_missing.json()
