"""Tests for selection persistence (route_selections.json + history.jsonl)."""

from __future__ import annotations


from tests.conftest import requires_model_artifacts

pytestmark = requires_model_artifacts

import json
from pathlib import Path

from malguard.ml.model_selection import (
    ModelSelectionManager,
    route_selections_path,
    selection_history_path,
)

MODEL_DIR = Path(__file__).resolve().parent.parent.parent.parent / "models"


def _cleanup_files():
    """Remove persisted selection files if they exist (test isolation)."""
    for p in (route_selections_path(MODEL_DIR), selection_history_path(MODEL_DIR)):
        try:
            p.unlink()
        except FileNotFoundError:
            pass


def test_persistence_round_trip():
    """A selection persists to disk and survives a new manager instance."""
    _cleanup_files()
    try:
        mgr = ModelSelectionManager(MODEL_DIR)
        winner = mgr.get_route_selection("zip")
        assert winner is not None
        sel = mgr.activate_selection("zip", winner.selected_candidate, winner.version)
        assert sel.selected_candidate == winner.selected_candidate
        assert sel.version == winner.version
        assert sel.override is None  # automatic, not override

        # File exists on disk
        path = route_selections_path(MODEL_DIR)
        assert path.exists()
        data = json.loads(path.read_text(encoding="utf-8"))
        assert "zip" in data
        assert data["zip"]["selected_candidate"] == winner.selected_candidate

        # New manager instance reads the persisted file
        mgr2 = ModelSelectionManager(MODEL_DIR)
        sel2 = mgr2.get_route_selection("zip")
        assert sel2 is not None
        assert sel2.selected_candidate == winner.selected_candidate
        assert sel2.version == winner.version
    finally:
        _cleanup_files()


def test_override_persists_with_actor():
    """An administrator override is persisted with actor and override flag."""
    _cleanup_files()
    try:
        mgr = ModelSelectionManager(MODEL_DIR)
        sel = mgr.activate_selection(
            "zip", "zip_candidate", "0.2.0", actor="admin", override=True
        )
        assert sel.override is not None
        assert sel.override["override"] is True
        assert sel.override["actor"] == "admin"

        # History records the override
        history = mgr.get_selection_history("zip")
        assert len(history) >= 1
        override_events = [h for h in history if h.get("override")]
        assert len(override_events) >= 1
        assert override_events[0]["actor"] == "admin"
    finally:
        _cleanup_files()


def test_selection_survives_new_manager():
    """Selection persists across manager instances (restart simulation)."""
    _cleanup_files()
    try:
        mgr1 = ModelSelectionManager(MODEL_DIR)
        winner = mgr1.get_route_selection("pdf")
        assert winner is not None
        mgr1.activate_selection("pdf", winner.selected_candidate, winner.version)

        mgr2 = ModelSelectionManager(MODEL_DIR)
        sel = mgr2.get_route_selection("pdf")
        assert sel is not None
        assert sel.selected_candidate == winner.selected_candidate
        assert sel.version == winner.version
    finally:
        _cleanup_files()


def test_history_append_only():
    """History is append-only: each activation adds a line."""
    _cleanup_files()
    try:
        mgr = ModelSelectionManager(MODEL_DIR)
        mgr.activate_selection("zip", "zip_candidate", "0.3.0")
        mgr.activate_selection("zip", "zip_candidate", "0.2.0", override=True, actor="admin")
        history = mgr.get_selection_history("zip")
        assert len(history) == 2
    finally:
        _cleanup_files()


def test_unknown_candidate_raises():
    """Activating a candidate that doesn't exist for the route raises ValueError."""
    _cleanup_files()
    try:
        mgr = ModelSelectionManager(MODEL_DIR)
        try:
            mgr.activate_selection("pdf", "nonexistent_candidate", "9.9.9")
            assert False, "should have raised ValueError"
        except ValueError:
            pass
    finally:
        _cleanup_files()
