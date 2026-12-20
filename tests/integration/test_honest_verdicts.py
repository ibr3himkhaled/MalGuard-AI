from __future__ import annotations

from pathlib import Path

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

    # The dashboard is a React view of this payload: the tiles are the keys the
    # console renders, so a benign row and an inconclusive row are two separate
    # numbers and neither can be folded into a "safe" one.
    stats = client.get("/api/v1/ui/dashboard").json()["stats"]

    assert stats["benign"] == 1
    assert stats["inconclusive"] == 1
    assert "failed" in stats
    assert not any(
        key in stats for key in ("clean", "safe", "safe_files")
    ), "the dashboard must not invent a clean/safe bucket"


def test_upload_progress_panel_has_no_html_injection_sink(client: TestClient) -> None:
    """Gate G2: the progress panel must not build DOM from attacker-controlled text.

    The panel is React now, so the page the server returns carries no rendering
    code at all; the injection sink would be in the console source. React escapes
    text by default, so the guarantee holds as long as no component opts out.
    """
    root = Path(__file__).resolve().parents[2] / "frontend" / "src"
    sources = [*root.rglob("*.tsx"), *root.rglob("*.ts")]
    assert sources, "the console sources should be present"

    sinks = {
        "dangerouslySetInnerHTML": [],
        "insertAdjacentHTML": [],
        ".innerHTML": [],
    }
    for source in sources:
        text = source.read_text(encoding="utf-8")
        for marker in sinks:
            if marker in text:
                sinks[marker].append(source.name)

    assert sinks["dangerouslySetInnerHTML"] == [], sinks
    assert sinks["insertAdjacentHTML"] == [], sinks
    assert sinks[".innerHTML"] == [], sinks


def test_malicious_filename_renders_as_literal_text(client: TestClient) -> None:
    """Gate G2: ``<img src=x onerror=alert(1)>.exe`` must never become live markup."""
    payload_name = '<img src=x onerror=alert(1)>.exe'
    response = client.post(
        "/api/v1/analyze/analyze",
        files={"file": (payload_name, b"MZ" + b"\x00" * 200, "application/x-msdownload")},
    )
    assert response.status_code == 200

    analysis_id = response.json()["analysis_id"]
    # The name is evidence, so the API keeps it verbatim -- in JSON, which is not
    # an HTML context. The console renders it as text, which React escapes; the
    # no-raw-HTML sweep in test_upload_progress_panel_has_no_html_injection_sink
    # is what keeps that structural guarantee honest.
    payload = client.get(f"/api/v1/ui/analysis/{analysis_id}")
    assert payload.status_code == 200
    assert payload.headers["content-type"].startswith("application/json")
    assert payload.json()["result"]["file_name"] == payload_name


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
