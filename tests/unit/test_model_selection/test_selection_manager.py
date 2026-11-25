"""Tests for the ModelSelectionManager and per-format AI model selection."""

from __future__ import annotations


from tests.conftest import requires_model_artifacts

pytestmark = requires_model_artifacts

from pathlib import Path

from malguard.ml.model_selection import (
    CandidateEvaluation,
    ModelSelectionManager,
    PRODUCTION_ROUTES,
    ROUTE_FILE_TYPES,
    SelectionRecord,
    RouteSelection,
    SELECTION_POLICY_VERSION,
    PRIMARY_ALGORITHM_FAMILIES,
    route_selections_path,
    selection_history_path,
)

MODEL_DIR = Path(__file__).resolve().parent.parent.parent.parent / "models"


# ------------------------------------------------------------------ discovery

def test_production_routes_nonempty():
    """There is an authoritative list of production routes."""
    assert len(PRODUCTION_ROUTES) > 0
    assert "universal" not in PRODUCTION_ROUTES


def test_route_file_types_known():
    """Every route maps to a known file type."""
    for route in PRODUCTION_ROUTES:
        ft = ROUTE_FILE_TYPES.get(route)
        assert ft is not None and ft != "unknown", f"route {route} has no file type"


def test_discover_returns_all_production_routes():
    """discover_routes returns the full authoritative list."""
    mgr = ModelSelectionManager(MODEL_DIR)
    routes = mgr.discover_routes()
    assert set(routes) == set(PRODUCTION_ROUTES)


def test_discover_candidates_filters_by_target_analyzer():
    """discover_candidates only returns sidecars matching the route."""
    mgr = ModelSelectionManager(MODEL_DIR)
    pdf = mgr.discover_candidates("pdf")
    assert len(pdf) >= 1
    assert all(str(m.get("target_analyzer")) == "pdf" for m in pdf)
    names = {m.get("name") for m in pdf}
    assert "pdf_candidate" in names


# ------------------------------------------------------------------ evaluation

def test_evaluate_candidates_returns_route_selection():
    """evaluate_candidates returns a RouteSelection with all expected fields."""
    mgr = ModelSelectionManager(MODEL_DIR)
    rs = mgr.evaluate_candidates("pdf")
    assert isinstance(rs, RouteSelection)
    assert rs.route == "pdf"
    assert isinstance(rs.candidates, tuple)
    assert isinstance(rs.eligible_candidates, tuple)
    assert rs.selection is not None
    assert isinstance(rs.selection, SelectionRecord)


def test_pdf_selection_is_the_top_ranked_primary_candidate():
    """The recorded winner is the top-ranked eligible primary-family candidate."""
    mgr = ModelSelectionManager(MODEL_DIR)
    rs = mgr.evaluate_candidates("pdf")
    assert rs.selection is not None
    assert rs.selection.algorithm in PRIMARY_ALGORITHM_FAMILIES
    assert rs.selection.selected_candidate == rs.eligible_candidates[0].name
    assert rs.selection.version == rs.eligible_candidates[0].version
    assert rs.selection.selection_policy_version == SELECTION_POLICY_VERSION


def test_zip_selection_is_the_top_ranked_primary_candidate():
    """ZIP selection follows the same evidence rule, not a hardcoded artifact."""
    mgr = ModelSelectionManager(MODEL_DIR)
    rs = mgr.evaluate_candidates("zip")
    assert rs.selection is not None
    assert rs.selection.algorithm in PRIMARY_ALGORITHM_FAMILIES
    assert rs.selection.selected_candidate == rs.eligible_candidates[0].name
    assert rs.selection.version == rs.eligible_candidates[0].version


def test_pe_selection_is_xgboost():
    """PE route selects XGBoost (win32_candidate v0.3.0 beats dotnet on evidence)."""
    mgr = ModelSelectionManager(MODEL_DIR)
    sel = mgr.get_route_selection("pe")
    assert sel is not None
    assert sel.selected_candidate == "win32_candidate"
    assert sel.algorithm == "XGBoost"


def test_win64_selection_is_xgboost():
    """Win64 route selects XGBoost."""
    mgr = ModelSelectionManager(MODEL_DIR)
    sel = mgr.get_route_selection("win64")
    assert sel is not None
    assert sel.selected_candidate == "win64_candidate"
    assert sel.algorithm == "XGBoost"


def test_selection_is_deterministic():
    """Same input yields same selection every time."""
    mgr = ModelSelectionManager(MODEL_DIR)
    first = mgr.get_route_selection("zip")
    second = mgr.get_route_selection("zip")
    assert first.selected_candidate == second.selected_candidate
    assert first.version == second.version
    assert first.algorithm == second.algorithm


def test_selection_reason_nonempty():
    """Every selection has a human-readable reason."""
    mgr = ModelSelectionManager(MODEL_DIR)
    sel = mgr.get_route_selection("pdf")
    assert sel is not None
    assert sel.selection_reason
    assert len(sel.selection_reason) > 10


# ------------------------------------------------------------------ eligibility

def test_ineligible_candidates_record_reason():
    """Ineligible candidates have a non-empty ineligible_reason."""
    mgr = ModelSelectionManager(MODEL_DIR)
    rs = mgr.evaluate_candidates("legacy_office")
    # excel_candidate has no validation metrics → INSUFFICIENT_EVIDENCE → ineligible
    for c in rs.candidates:
        if not c.eligible:
            assert c.ineligible_reason, f"{c.name} v{c.version} ineligible without reason"


def test_insufficient_evidence_ineligible(tmp_path):
    """A candidate with no trustworthy evidence cannot win."""
    import json

    payload = {
        "name": "no_evidence",
        "version": "0.1.0",
        "model_type": "random_forest",
        "target_analyzer": "pdf",
        "feature_names": ["f0"],
        "is_active": True,
        "provenance": {"worst_evidence_class": "D"},
    }
    (tmp_path / "no_evidence_v0.1.0.json").write_text(json.dumps(payload), encoding="utf-8")
    rs = ModelSelectionManager(tmp_path).evaluate_candidates("pdf")
    # v3 keeps the route covered with a deterministic provisional winner, but
    # it is degraded and explicitly denies a genuine performance winner.
    assert rs.selection is not None
    assert rs.selection.selection_tier == "provisional"
    assert rs.selection.selection_status == "degraded"
    assert "insufficient evidence" in rs.selection.selection_reason.lower()


def test_active_beats_inactive_with_equal_evidence(tmp_path):
    """The active/inactive tiebreak works on a controlled, equal-metric pair."""
    import json

    base = {
        "model_type": "xgboost",
        "target_analyzer": "pdf",
        "feature_names": ["f0"],
        "metrics": {"validation": {"mcc": 0.9, "recall": 0.9, "false_positive_rate": 0.01}},
        "activation_policy": {"mode": "report_only"},
        "provenance": {"worst_evidence_class": "C"},
    }
    for label, active in (("active_one", True), ("inactive_one", False)):
        payload = {**base, "name": label, "version": "0.1.0", "is_active": active}
        (tmp_path / f"{label}_v0.1.0.json").write_text(json.dumps(payload), encoding="utf-8")

    rs = ModelSelectionManager(tmp_path).evaluate_candidates("pdf")
    assert rs.selection is not None
    assert rs.selection.selected_candidate == "active_one"


# ------------------------------------------------------------------ explain

def test_explain_selection_returns_dict():
    """explain_selection returns a dict with route, status, candidates."""
    mgr = ModelSelectionManager(MODEL_DIR)
    explanation = mgr.explain_selection("pdf")
    assert explanation["route"] == "pdf"
    assert explanation["status"] == "selected"
    assert "selection_reason" in explanation
    assert isinstance(explanation["candidates"], list)
    assert len(explanation["candidates"]) >= 1


def test_explain_unavailable_route():
    """A route with no eligible candidates explains as unavailable."""
    mgr = ModelSelectionManager(MODEL_DIR)
    explanation = mgr.explain_selection("no_such_route")
    assert explanation["status"] == "unavailable"
    assert "no eligible candidate" in explanation["reason"]


# ------------------------------------------------------------------ inference resolve

def test_resolve_for_inference_returns_params():
    """resolve_for_inference returns inference parameters for a selected route."""
    mgr = ModelSelectionManager(MODEL_DIR)
    resolved = mgr.resolve_for_inference("pdf")
    assert resolved is not None
    winner = mgr.get_route_selection("pdf")
    assert resolved["model_name"] == winner.selected_candidate
    assert resolved["model_version"] == winner.version
    assert resolved["target_analyzer"] == "pdf"
    assert resolved["algorithm"] in PRIMARY_ALGORITHM_FAMILIES
    assert resolved["is_active"] is True
    assert "artifact_sha256" in resolved
    assert "schema_id" in resolved
    assert "enforcement_mode" in resolved


def test_resolve_for_inference_none_when_unavailable():
    """resolve_for_inference returns None when no eligible candidate exists."""
    mgr = ModelSelectionManager(MODEL_DIR)
    resolved = mgr.resolve_for_inference("no_such_route")
    assert resolved is None
