"""End-to-end guarantees for the 19-route x 3-algorithm matrix.

These tests assert properties of the *deployed* model directory. They skip only
when that deployment is genuinely absent (a clean checkout); wherever the
sidecars exist they run and must pass. No test writes to the real selection
store: persistence paths are redirected to a temporary directory.
"""

from __future__ import annotations

import json
from pathlib import Path

import joblib
import pytest
from fastapi.testclient import TestClient

import malguard.ml.model_selection as selection_module
from malguard.ml.model_selection import (
    PRIMARY_ALGORITHM_FAMILIES,
    PRODUCTION_ROUTES,
    _algorithm,
)
from malguard.ml.unified_matrix import build_matrix

_MODEL_DIR = Path(__file__).resolve().parents[3] / "models"

_EXPECTED_ESTIMATOR = {
    "Random Forest": "RandomForest",
    "XGBoost": "XGB",
    "LightGBM": "LGBM",
}


def _deployed() -> bool:
    for route in PRODUCTION_ROUTES:
        # APK and PowerShell ship one verified XGBoost candidate each; the
        # matrix keeps their empty family cells explicit instead of
        # fabricating candidates.
        families = (
            ("XGBoost",)
            if route in {"apk", "powershell"}
            else PRIMARY_ALGORITHM_FAMILIES
        )
        for family in families:
            cell = next(
                (c for c in build_matrix(model_dir=_MODEL_DIR, routes=(route,)).cells
                 if c.algorithm == family),
                None,
            )
            if cell is None or not cell.candidate_name:
                return False
            if route in {"apk", "powershell"}:
                if not cell.artifact_present:
                    return False
                continue
            sidecar = _MODEL_DIR / f"{cell.candidate_name}_v{cell.candidate_version}.json"
            artifact = sidecar.with_suffix(".joblib")
            if not sidecar.is_file() or not artifact.is_file():
                return False
    return True


pytestmark = pytest.mark.skipif(
    not _deployed(),
    reason="the production model deployment is not present in this checkout",
)


def test_matrix_has_exactly_60_cells_across_20_routes():
    report = build_matrix(model_dir=_MODEL_DIR)
    assert len(report.cells) == 60
    routes = {c.route for c in report.cells}
    assert routes == set(PRODUCTION_ROUTES)
    assert len(routes) == 20
    for route in routes:
        families = {c.algorithm for c in report.cells if c.route == route}
        assert families == set(PRIMARY_ALGORITHM_FAMILIES)


def test_every_non_apk_cell_has_a_trained_real_candidate_with_an_artifact():
    cells = build_matrix(model_dir=_MODEL_DIR).cells
    for cell in cells:
        if cell.route in {"apk", "powershell"}:
            continue
        assert cell.training_status == "TRAINED", (cell.route, cell.algorithm, cell.state)
        assert cell.state in {"SELECTED", "VALIDATED", "TRAINED"}, (
            cell.route, cell.algorithm, cell.state, cell.reason
        )
        assert cell.candidate_name and cell.candidate_version
        assert cell.artifact_present, (cell.route, cell.algorithm, "artifact missing")
        assert cell.dataset_fingerprint, (cell.route, cell.algorithm, "dataset provenance missing")
        artifact = _MODEL_DIR / f"{cell.candidate_name}_v{cell.candidate_version}.joblib"
        assert artifact.is_file() and artifact.stat().st_size > 0

    for staged_route, staged_candidate in (
        ("apk", "apk_candidate"),
        ("powershell", "powershell_candidate"),
    ):
        staged = {cell.algorithm: cell for cell in cells if cell.route == staged_route}
        assert staged["XGBoost"].candidate_name == staged_candidate
        assert staged["XGBoost"].training_status == "TRAINED"
        assert staged["XGBoost"].artifact_present
        for family in ("Random Forest", "LightGBM"):
            assert staged[family].state == "UNAVAILABLE"
            assert staged[family].candidate_id == ""


def test_artifacts_load_and_declare_the_right_algorithm():
    for cell in build_matrix(model_dir=_MODEL_DIR).cells:
        if not cell.candidate_id:
            # Empty APK and PowerShell family cells have nothing to load.
            assert cell.route in {"apk", "powershell"}
            continue
        if cell.route in {"apk", "powershell"}:
            # These pairs are staged in experiments/ and are verified by their
            # dedicated loader/discovery; their artifact is not in models/.
            assert cell.artifact_present
            assert cell.feature_schema_hash
            continue
        sidecar = _MODEL_DIR / f"{cell.candidate_name}_v{cell.candidate_version}.json"
        meta = json.loads(sidecar.read_text(encoding="utf-8-sig"))
        assert _algorithm(meta) == cell.algorithm, (
            cell.route, cell.algorithm, meta.get("model_type")
        )
        assert len(meta.get("feature_names") or []) == int(meta.get("n_features") or -1)
        model = joblib.load(sidecar.with_suffix(".joblib"))
        if isinstance(model, dict):
            model = model.get("estimator") or model
        estimator = type(model).__name__
        if estimator == "EmberPEModel":
            assert "Booster" in type(model.booster).__name__
            assert len(model.feature_names) == int(meta["n_features"])
        else:
            assert _EXPECTED_ESTIMATOR[cell.algorithm] in estimator, (
                cell.route, cell.algorithm, estimator
            )
            assert int(getattr(model, "n_features_in_", -1)) == int(meta["n_features"])


def test_route_inventory_is_identical_across_backend_and_api(client: TestClient):
    from malguard.ml.model_selection import ModelSelectionManager

    discovered = set(ModelSelectionManager(_MODEL_DIR).discover_routes())
    assert discovered == set(PRODUCTION_ROUTES)

    api_routes = {r["route"] for r in client.get("/api/v1/models/routes").json()["routes"]}
    matrix_routes = {r["route"] for r in client.get("/api/v1/models/matrix").json()["routes"]}
    bootstrap_routes = {
        r["route"] for r in client.get("/api/v1/ui/bootstrap").json()["capabilities"]["routes"]
    }
    assert api_routes == matrix_routes == bootstrap_routes == discovered


def test_api_statistics_are_derived_from_the_live_matrix(client: TestClient):
    data = client.get("/api/v1/models/matrix").json()
    cells = data["cells"]
    assert len(cells) == 60
    trained = [cell for cell in cells if cell["candidate_id"]]
    assert all(cell["artifact_present"] for cell in trained)
    assert all(cell["training_status"] == "TRAINED" for cell in trained)

    algorithms = {
        a["name"]: a for a in client.get("/api/v1/models/algorithms").json()["algorithms"]
    }
    for name, summary in algorithms.items():
        family = [c for c in cells if c["algorithm"] == name]
        assert summary["candidate_records"] == sum(
            1 + c["historical_version_count"] for c in family if c["candidate_id"]
        )
        assert summary["selected_routes"] == sum(1 for c in family if c["selected"])


def test_explicit_selection_resolves_the_exact_algorithm(client: TestClient, tmp_path, monkeypatch):
    """Selecting a family persists that exact candidate; inference cannot swap it."""
    selections = tmp_path / "route_selections.json"
    history = tmp_path / "selection_history.jsonl"
    monkeypatch.setattr(selection_module, "route_selections_path", lambda *a, **k: selections)
    monkeypatch.setattr(selection_module, "selection_history_path", lambda *a, **k: history)

    for route in ("pe", "elf", "legacy_word", "powerpoint_ooxml", "zip"):
        for family in ("Random Forest", "XGBoost", "LightGBM"):
            # Read the cell immediately before selecting it: an earlier
            # selection on the same route legitimately changes the other
            # families' displayed candidate to their newest registered one.
            expected = next(
                c for c in client.get("/api/v1/models/matrix").json()["cells"]
                if c["route"] == route and c["algorithm"] == family
            )
            resp = client.post(
                f"/api/v1/models/selection/{route}/algorithm",
                json={"algorithm": family, "reason": "coverage test"},
            )
            assert resp.status_code == 200, (route, family, resp.text)
            body = resp.json()
            assert body["algorithm"] == family
            assert body["candidate"] == expected["candidate_name"]
            assert body["version"] == expected["candidate_version"]
            assert body["artifact_sha256"] == expected["artifact_sha256"]

            resolved = selection_module.ModelSelectionManager(_MODEL_DIR).resolve_for_inference(route)
            assert resolved["algorithm"] == family, (route, family, resolved)
            assert resolved["model_name"] == expected["candidate_name"]
            assert resolved["model_version"] == expected["candidate_version"]


def test_explicit_selection_failures_are_loud_and_do_not_substitute(
    client: TestClient, tmp_path, monkeypatch
):
    monkeypatch.setattr(
        selection_module,
        "route_selections_path",
        lambda *a, **k: tmp_path / "route_selections.json",
    )
    monkeypatch.setattr(
        selection_module,
        "selection_history_path",
        lambda *a, **k: tmp_path / "selection_history.jsonl",
    )

    bad_algo = client.post(
        "/api/v1/models/selection/pe/algorithm", json={"algorithm": "Logistic Regression"}
    )
    assert bad_algo.status_code == 400
    assert "Logistic Regression" in bad_algo.json()["detail"]

    bad_route = client.post(
        "/api/v1/models/selection/not_a_route/algorithm", json={"algorithm": "XGBoost"}
    )
    assert bad_route.status_code == 404
    assert "not_a_route" in bad_route.json()["detail"]

    # A successful selection must not be replaced by a different family.
    chosen = client.post(
        "/api/v1/models/selection/elf/algorithm", json={"algorithm": "XGBoost"}
    )
    assert chosen.status_code == 200
    resolved = selection_module.ModelSelectionManager(_MODEL_DIR).resolve_for_inference("elf")
    assert resolved["algorithm"] == "XGBoost"
    assert "xgboost" in resolved["model_name"]


def test_verify_endpoint_reports_loadability_without_fallback(client: TestClient):
    cell = next(
        c for c in client.get("/api/v1/models/matrix").json()["cells"]
        if c["route"] == "docx_ooxml" and c["algorithm"] == "XGBoost"
    )
    resp = client.get(
        f"/api/v1/models/candidates/{cell['candidate_name']}/{cell['candidate_version']}/verify"
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["loadable"] is True
    assert body["schema_matches"] is True
    sidecar = _MODEL_DIR / f"{cell['candidate_name']}_v{cell['candidate_version']}.json"
    expected_features = json.loads(sidecar.read_text(encoding="utf-8-sig"))["n_features"]
    assert body["feature_count"] == expected_features

    missing = client.get("/api/v1/models/candidates/no_such_model/v9.9.9/verify")
    assert missing.status_code == 404
    assert "no_such_model" in missing.json()["detail"]
