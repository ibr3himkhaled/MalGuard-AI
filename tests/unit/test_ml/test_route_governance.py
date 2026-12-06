"""Requested vs effective enforcement for the routes that looked enforced.

The PE Win32/Win64 candidates and the PowerPoint OOXML candidate are active and
carry no explicit enforcement approval. Their sidecars may request
``full_enforcement``; that request must never be reported as an active verdict
power, and the persisted selection must carry the effective mode separately.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from malguard.ml.dedicated_inference import _enforcement_mode
from malguard.ml.enforcement import decide_enforcement
from malguard.ml.model_selection import ModelSelectionManager, _restore_recorded
from tests.conftest import requires_model_artifacts

pytestmark = requires_model_artifacts(
    "models/win32_candidate_v0.3.0.json",
    "models/win64_candidate_v0.3.0.json",
    "models/pptx_candidate_v0.6.0.json",
)

ROOT = Path(__file__).resolve().parents[3]
MODELS = ROOT / "models"

SIDECARS = {
    "pe": MODELS / "win32_candidate_v0.3.0.json",
    "win64": MODELS / "win64_candidate_v0.3.0.json",
    "powerpoint_ooxml": MODELS / "pptx_candidate_v0.6.0.json",
}


@pytest.mark.parametrize("route", sorted(SIDECARS))
def test_requested_full_enforcement_is_not_effective(route: str) -> None:
    meta = json.loads(SIDECARS[route].read_text(encoding="utf-8-sig"))

    decision = decide_enforcement(meta)

    assert decision.configured_mode == "full_enforcement"
    assert decision.effective_mode == "report_only"
    assert decision.enforceable is False
    assert decision.approved is False


@pytest.mark.parametrize("route", sorted(SIDECARS))
def test_route_selection_exposes_effective_mode(route: str) -> None:
    result = ModelSelectionManager().evaluate_candidates(route)

    assert result.enforcement_mode == "full_enforcement"  # requested
    assert result.effective_enforcement_mode == "report_only"
    assert result.enforcement_eligible is False
    assert result.enforcement_reason


def test_persisted_selection_carries_the_effective_mode() -> None:
    # A stale record that requests full enforcement must be refreshed from the
    # candidate's current governance instead of staying enforceable forever.
    route = "pe"
    payload = {
        "route": route,
        "selected_candidate": "win32_candidate",
        "version": "0.3.0",
        "algorithm": "XGBoost",
        "artifact_sha256": "x",
        "schema_id": "4e90a866324b0758",
        "selection_policy_version": "3.0.0",
        "selection_reason": "test",
        "selected_at": "2026-01-01T00:00:00Z",
        "evidence_class": "validated",
        "enforcement_mode": "full_enforcement",
        "selection_tier": "quality_pass",
        "selection_status": "active",
        "quality_gate_failures": [],
        "comparison_status": "comparable",
    }

    manager = ModelSelectionManager()
    candidates = manager.evaluate_candidates(route).candidates
    restored = _restore_recorded(route, payload, candidates)[0]

    assert restored is not None
    assert restored.enforcement_mode == "full_enforcement"  # configured survives
    assert restored.effective_enforcement_mode == "report_only"
    assert restored.enforcement_eligible is False


def test_dedicated_sidecar_uses_effective_mode_not_the_request() -> None:
    sidecar = {
        "is_active": True,
        "experimental": True,
        "report_only": False,
        "activation_policy": {"mode": "full_enforcement"},
    }

    assert _enforcement_mode(sidecar) == "report_only"


def test_selection_api_exposes_effective_mode_separately(client) -> None:
    data = client.get("/api/v1/models/selection").json()
    by_route = {row["route"]: row for row in data["matrix"]}

    for route in SIDECARS:
        row = by_route[route]
        assert row["enforcement_mode"] == "full_enforcement"  # requested
        assert row["effective_enforcement_mode"] == "report_only"
        assert row["enforcement_eligible"] is False
        assert row["enforcement_reason"]


def test_capability_view_reports_the_effective_mode() -> None:
    from malguard.dashboard.presentation import build_capabilities

    routes = {row["route"]: row for row in build_capabilities()["routes"]}

    for route in SIDECARS:
        row = routes[route]
        assert row["enforcement_mode"] == "full_enforcement"  # requested
        assert row["effective_enforcement_mode"] == "report_only"
        assert row["enforcement_eligible"] is False
