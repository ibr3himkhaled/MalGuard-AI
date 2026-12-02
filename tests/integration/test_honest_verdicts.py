from __future__ import annotations

import time
from datetime import datetime, timezone

from fastapi.testclient import TestClient

from malguard.api.analysis_store import analysis_store
from malguard.common.types import AnalysisResult, MLResult, RiskResult

VERDICTS = {
    "malicious",
    "suspicious",
    "low_risk",
    "benign",
    "inconclusive",
    "failed",
}

UNVERIFIED_CLAIMS = (
    "99.19",
    "Python 3.14",
    "2,381",
    "auto-deleted after 24",
    "SHAP Feature Contribution",
    "Enterprise",
    "Safe Files",
)


def _store(
    analysis_id: str,
    *,
    status: str,
    ml_result: MLResult | None,
    ml_error: str | None = None,
    error: str | None = None,
) -> None:
    analysis_store.create(
        analysis_id,
        file_name="sample.ps1",
        file_type="script",
        sha256="b" * 64,
        file_size=64,
    )
    analysis_store.save(
        analysis_id,
        AnalysisResult(
            file_name="sample.ps1",
            file_type="script",
            sha256="b" * 64,
            file_size=64,
            is_malicious=bool(ml_result and ml_result.prediction == 1),
            ml_result=ml_result,
            risk_result=RiskResult(score=18.0, level="low"),
            explanation="",
            features={},
            started_at=datetime.now(timezone.utc),
            completed_at=datetime.now(timezone.utc),
            status=status,
            ml_error=ml_error,
            error=error,
        ),
    )


def _ml(prediction: int, confidence: float) -> MLResult:
    return MLResult(
        prediction=prediction,
        confidence=confidence,
        model_name="universal",
        model_version="1.0",
        feature_importance={"entropy": 0.25},
        feature_schema_id="deadbeefdeadbeef",
    )


def test_completed_without_model_is_inconclusive_not_benign(
    client: TestClient,
) -> None:
    _store("m2-no-model", status="completed", ml_result=None)

    payload = client.get("/api/v1/analyze/m2-no-model").json()

    assert payload["verdict"] == "inconclusive"
    assert payload["ml_confidence"] is None
    assert payload["ml_prediction"] is None
    assert payload["model_name"] is None


def test_ml_error_reason_is_exposed_when_inference_was_withheld(
    client: TestClient,
) -> None:
    _store(
        "m2-ml-error",
        status="completed",
        ml_result=None,
        ml_error="feature schema mismatch: model expects 231 features",
    )

    payload = client.get("/api/v1/analyze/m2-ml-error").json()

    assert payload["verdict"] == "inconclusive"
    assert payload["ml_confidence"] is None
    assert "feature schema mismatch" in payload["ml_error"]


def test_failed_analysis_is_reported_as_failed_never_benign(
    client: TestClient,
) -> None:
    _store("m2-failed", status="failed", ml_result=_ml(0, 0.99), error="boom")

    payload = client.get("/api/v1/analyze/m2-failed").json()

    assert payload["verdict"] == "failed"
    assert payload["status"] == "failed"
    assert payload["verdict"] != "benign"


def test_malicious_verdict_requires_a_model_prediction(client: TestClient) -> None:
    _store("m2-malicious", status="completed", ml_result=_ml(1, 0.87))

    payload = client.get("/api/v1/analyze/m2-malicious").json()

    assert payload["verdict"] == "malicious"
    assert payload["ml_confidence"] == 0.87
    assert payload["model_version"] == "1.0"
    assert payload["feature_schema_id"] == "deadbeefdeadbeef"


def test_benign_verdict_requires_a_model_prediction(client: TestClient) -> None:
    _store("m2-benign", status="completed", ml_result=_ml(0, 0.55))

    payload = client.get("/api/v1/analyze/m2-benign").json()

    assert payload["verdict"] == "benign"
    assert payload["ml_confidence"] == 0.55


def test_unsupported_file_never_receives_a_verdict(client: TestClient) -> None:
    response = client.post(
        "/api/v1/analyze/analyze",
        files={"file": ("mystery.xyz", b"data", "application/octet-stream")},
    )

    assert response.status_code in (400, 415, 422)
    body = response.json()
    assert "verdict" not in body
    assert "ml_confidence" not in body


def test_uploaded_analysis_always_reports_a_known_verdict(
    client: TestClient,
) -> None:
    from tests.conftest import wait_for_analysis

    created = client.post(
        "/api/v1/analyze/upload",
        files={"file": ("m2-sample.ps1", b'Write-Host "hello world"', "text/plain")},
    )
    assert created.status_code == 200

    payload = wait_for_analysis(client, created.json()["analysis_id"])

    assert payload["verdict"] in VERDICTS
    if payload["ml_prediction"] is None:
        assert payload["ml_confidence"] is None
    else:
        assert payload["ml_confidence"] is not None
        if payload["ml_enforcement_eligible"]:
            assert payload["verdict"] in ("malicious", "benign")
        else:
            # A scored but unapproved model is advisory: it may inform the
            # risk-based assessment, but it can never be a terminal claim.
            assert payload["verdict"] in ("low_risk", "suspicious", "inconclusive")
            assert payload["verdict"] not in ("malicious", "benign")
            assert payload["verdict_reason"]


def test_stage_events_do_not_report_percentages(client, monkeypatch) -> None:
    """Progress must be reported as real stages, never as fabricated numbers."""
    import malguard.api.routes.analyze as analyze_module
    from tests.conftest import wait_for_analysis

    published: list[dict] = []

    async def _capture(topic: str, data: dict) -> None:
        published.append(data)

    monkeypatch.setattr(analyze_module.event_bus, "publish", _capture)

    created = client.post(
        "/api/v1/analyze/upload",
        files={"file": ("m2-stages.ps1", b'Write-Host "hello"', "text/plain")},
    )
    assert created.status_code == 200

    wait_for_analysis(client, created.json()["analysis_id"])

    deadline = time.monotonic() + 5.0
    while "done" not in [m.get("event") for m in published] and time.monotonic() < deadline:
        time.sleep(0.01)

    assert published, "expected the analysis pipeline to publish stage events"
    events = [message.get("event") for message in published]
    assert "queued" in events, events
    assert "started" in events, events
    assert "stage" in events, events
    assert "done" in events, events
    for message in published:
        assert "progress" not in message
        assert "percent" not in message


def test_dashboard_pages_do_not_render_unverified_claims(client: TestClient) -> None:
    pages = (
        "/dashboard",
        "/dashboard/upload",
        "/dashboard/reports",
        "/dashboard/models",
        "/dashboard/about",
        "/dashboard/history",
    )
    for page in pages:
        response = client.get(page)
        assert response.status_code == 200, page
        html = response.text
        for claim in UNVERIFIED_CLAIMS:
            assert claim not in html, f"{claim!r} rendered on {page}"


def test_dashboard_stats_distinguish_benign_from_inconclusive(
    client: TestClient,
) -> None:
    _store("m2-stats-benign", status="completed", ml_result=_ml(0, 0.7))
    _store("m2-stats-inconclusive", status="completed", ml_result=None)

    html = client.get("/dashboard").text

    assert "Inconclusive" in html
    assert "Failed" in html
    assert "Safe Files" not in html
    assert "stats.clean" not in html


def test_upload_progress_panel_has_no_html_injection_sink(client: TestClient) -> None:
    """Gate G2: the progress panel must not build DOM from attacker-controlled text."""
    html = client.get("/dashboard/upload").text

    assert "innerHTML" not in html
    assert "insertAdjacentHTML" not in html
    assert "textContent" in html


def test_malicious_filename_renders_as_literal_text(client: TestClient) -> None:
    """Gate G2: ``<img src=x onerror=alert(1)>.exe`` must never become live markup."""
    payload = '<img src=x onerror=alert(1)>.exe'
    response = client.post(
        "/api/v1/analyze/analyze",
        files={"file": (payload, b"MZ" + b"\x00" * 200, "application/x-msdownload")},
    )
    assert response.status_code == 200

    page = client.get(f"/dashboard/analysis/{response.json()['analysis_id']}")
    assert page.status_code == 200
    assert "<img src=x onerror" not in page.text
    assert "&lt;img" in page.text


def test_templates_do_not_hardcode_metrics_counts_or_limits(client: TestClient) -> None:
    """Gate G2 fact table: no metric, count, capability or limit is baked into a page.

    Every number shown at runtime must come from the model registry, the settings
    object or the constants module -- never from a template literal.
    """
    forbidden = UNVERIFIED_CLAIMS + (
        "Ensemble: RF + XGBoost + LightGBM",
        "train_all_models.py",
        "trained on all file types",
        "SHAP data available",
    )
    pages = (
        "/dashboard",
        "/dashboard/upload",
        "/dashboard/reports",
        "/dashboard/models",
        "/dashboard/about",
        "/dashboard/history",
    )
    for page in pages:
        html = client.get(page).text
        for claim in forbidden:
            assert claim not in html, f"{claim!r} hardcoded on {page}"
