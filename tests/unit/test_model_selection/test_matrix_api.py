"""The GUI's family counts and matrix come from the real per-route matrix."""

from __future__ import annotations


from tests.conftest import requires_model_artifacts

pytestmark = requires_model_artifacts

from fastapi.testclient import TestClient


def test_matrix_endpoint_returns_one_cell_per_route_and_algorithm(client: TestClient):
    resp = client.get("/api/v1/models/matrix")
    assert resp.status_code == 200
    data = resp.json()

    routes = {r["route"] for r in data["routes"]}
    cells = data["cells"]
    assert len(cells) == len(routes) * 3
    assert {(c["route"], c["algorithm"]) for c in cells} == {
        (route, algo) for route in routes for algo in ("Random Forest", "XGBoost", "LightGBM")
    }


def test_matrix_cells_carry_real_or_explicit_missing_state(client: TestClient):
    data = client.get("/api/v1/models/matrix").json()

    for cell in data["cells"]:
        assert cell["state"]
        if cell["state"] in {"UNAVAILABLE", "INSUFFICIENT_DATA", "TRAINING_FAILED"}:
            assert cell["reason"], "missing cells must explain themselves"
        for key in (
            "validation_metrics",
            "test_metrics",
            "dataset_fingerprint",
            "split_fingerprint",
            "enforcement_mode",
            "selected",
        ):
            assert key in cell, f"missing {key} in matrix cell"


def test_bootstrap_exposes_the_complete_matrix(client: TestClient):
    data = client.get("/api/v1/ui/bootstrap").json()
    capabilities = data["capabilities"]
    cells = capabilities["matrix"]
    routes = {r["route"] for r in capabilities["routes"]}
    assert len(cells) == len(routes) * 3
    assert capabilities["policy_version"]
    assert capabilities["legacy_baselines"]


def test_algorithms_counts_match_matrix_cells(client: TestClient):
    algorithms = {a["name"]: a for a in client.get("/api/v1/models/algorithms").json()["algorithms"]}
    cells = client.get("/api/v1/models/matrix").json()["cells"]

    for name, summary in algorithms.items():
        family_cells = [c for c in cells if c["algorithm"] == name]
        assert summary["candidate_records"] == sum(
            1 + c["historical_version_count"]
            for c in family_cells
            if c["candidate_id"]
        )
        assert summary["selected_routes"] == sum(1 for c in family_cells if c["selected"])
