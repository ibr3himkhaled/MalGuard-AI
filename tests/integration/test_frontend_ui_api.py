"""Read-only JSON projections for the React console.

These tests check the *presentation* boundary only: no analysis engine, model
selection policy or stored verdict is touched.
"""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from malguard.frontend.spa import register_spa


def test_bootstrap_is_public_and_truthful(anonymous_client: TestClient) -> None:
    response = anonymous_client.get("/api/v1/ui/bootstrap")
    assert response.status_code == 200, response.text
    payload = response.json()
    assert set(payload["capabilities"]) >= {
        "formats", "routes", "algorithms", "other_algorithms", "app", "security_intelligence"
    }
    assert set(payload["capabilities"]["algorithms"]) == {
        "Random Forest", "XGBoost", "LightGBM"
    }
    assert set(payload["signup"]) == {"open", "title", "explanation"}
    assert payload["runtime"]["app_version"]
    assert payload["extension_count"] > 0


def test_dashboard_requires_auth(anonymous_client: TestClient) -> None:
    response = anonymous_client.get("/api/v1/ui/dashboard")
    assert response.status_code == 401


def test_dashboard_projection_shape(client: TestClient) -> None:
    response = client.get("/api/v1/ui/dashboard")
    assert response.status_code == 200, response.text
    payload = response.json()
    assert set(payload["stats"]) == {
        "total",
        "malicious",
        "suspicious",
        "low_risk",
        "benign",
        "inconclusive",
        "failed",
    }
    assert len(payload["trend"]["labels"]) == 10
    assert len(payload["trend"]["total"]) == 10
    assert set(payload["risk"]["values"]) == {"low", "medium", "high", "critical"}
    assert payload["recent_scope"]


def test_analysis_projection_requires_auth(anonymous_client: TestClient) -> None:
    response = anonymous_client.get("/api/v1/ui/analysis/missing-id")
    assert response.status_code == 401


def test_analysis_projection_missing_id_is_404(client: TestClient) -> None:
    response = client.get("/api/v1/ui/analysis/definitely-missing")
    assert response.status_code == 404


def test_spa_route_serves_build_when_present(monkeypatch) -> None:
    dist = Path(__file__).resolve().parents[2] / "frontend" / "dist" / "index.html"
    if not dist.exists():
        return
    # conftest pins MALGUARD_FRONTEND_LEGACY=1 so the Jinja rendering tests
    # keep their templates; the SPA path needs its own app with that unset.
    monkeypatch.delenv("MALGUARD_FRONTEND_LEGACY", raising=False)
    app = FastAPI()
    assert register_spa(app) is True
    with TestClient(app) as spa_client:
        response = spa_client.get("/dashboard")
        assert response.status_code == 200, response.text
        assert 'id="root"' in response.text

        # The client router owns these paths; a hard refresh must serve the
        # shell rather than 404. The model-explanation route is the newest one.
        model_page = spa_client.get("/dashboard/analysis/abc123/model-explanation")
        finding_page = spa_client.get("/dashboard/analysis/abc123/findings/f_1")

    assert model_page.status_code == 200, model_page.text
    assert 'id="root"' in model_page.text
    assert finding_page.status_code == 200, finding_page.text


def test_build_assets_are_publicly_served(monkeypatch) -> None:
    assets = Path(__file__).resolve().parents[2] / "frontend" / "dist" / "assets"
    if not assets.is_dir():
        return
    entry = next(assets.glob("*.js"), None)
    assert entry is not None, "the production build has no JavaScript asset"
    monkeypatch.delenv("MALGUARD_FRONTEND_LEGACY", raising=False)
    app = FastAPI()
    assert register_spa(app) is True
    with TestClient(app) as spa_client:
        response = spa_client.get(f"/assets/{entry.name}")
    assert response.status_code == 200, response.text
