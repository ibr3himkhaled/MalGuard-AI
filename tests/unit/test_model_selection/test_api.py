"""Tests for the model selection API endpoints."""

from __future__ import annotations


from tests.conftest import requires_model_artifacts

pytestmark = requires_model_artifacts

from fastapi.testclient import TestClient

from malguard.api.server import create_app
from malguard.ml.model_selection import SELECTION_POLICY_VERSION


def _client():
    return TestClient(create_app())


def test_algorithms_endpoint_returns_three_families(client: TestClient):
    """GET /api/v1/models/algorithms returns exactly Random Forest, XGBoost, LightGBM."""
    resp = client.get("/api/v1/models/algorithms")
    assert resp.status_code == 200
    data = resp.json()
    names = {a["name"] for a in data["algorithms"]}
    assert names == {"Random Forest", "XGBoost", "LightGBM"}
    assert data["total"] == 3
    for algo in data["algorithms"]:
        assert "compatible_routes" in algo
        assert "validated_routes" in algo
        assert "selected_routes" in algo


def test_routes_endpoint_returns_production_routes(client: TestClient):
    """GET /api/v1/models/routes returns the authoritative production route list."""
    resp = client.get("/api/v1/models/routes")
    assert resp.status_code == 200
    data = resp.json()
    routes = {r["route"] for r in data["routes"]}
    assert "pdf" in routes
    assert "zip" in routes
    assert "pe" in routes
    assert "win64" in routes
    assert "universal" not in routes  # retired
    for r in data["routes"]:
        assert "file_type" in r


def test_selection_endpoint_returns_matrix(client: TestClient):
    """GET /api/v1/models/selection returns the per-route matrix."""
    resp = client.get("/api/v1/models/selection")
    assert resp.status_code == 200
    data = resp.json()
    assert "matrix" in data
    assert data["policy_version"] == SELECTION_POLICY_VERSION
    routes = {e["route"] for e in data["matrix"]}
    assert "pdf" in routes
    assert "zip" in routes
    # Every entry has the expected fields
    for entry in data["matrix"]:
        for key in (
            "route", "file_type", "selected_candidate", "version",
            "algorithm", "evidence_class", "selection_status",
            "enforcement_mode", "candidate_count", "eligible_count",
        ):
            assert key in entry, f"missing {key} in {entry}"


def test_selection_route_endpoint(client: TestClient):
    """GET /api/v1/models/selection/{route} returns detail for one route."""
    resp = client.get("/api/v1/models/selection/pdf")
    assert resp.status_code == 200
    data = resp.json()
    assert data["route"] == "pdf"
    assert data["status"] == "selected"
    assert data["selected_candidate"]
    assert data["algorithm"] in {"Random Forest", "XGBoost", "LightGBM"}
    assert "selection_reason" in data
    assert isinstance(data["candidates"], list)


def test_selection_unknown_route_404(client: TestClient):
    """GET /api/v1/models/selection/{unknown} returns 404."""
    resp = client.get("/api/v1/models/selection/nonexistent_route")
    assert resp.status_code == 404


def test_selection_history_endpoint(client: TestClient):
    """GET /api/v1/models/selection/history returns history list."""
    resp = client.get("/api/v1/models/selection/history")
    assert resp.status_code == 200
    data = resp.json()
    assert "history" in data
    assert isinstance(data["history"], list)
