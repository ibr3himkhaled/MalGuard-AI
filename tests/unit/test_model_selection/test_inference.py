"""Tests for executor integration with the model selection manager."""

from __future__ import annotations


from tests.conftest import requires_model_artifacts

pytestmark = requires_model_artifacts

from unittest.mock import patch

import pytest

from malguard.execution.executor import AnalysisExecutor
from malguard.ml.model_selection import ModelSelectionManager


def _executor():
    return AnalysisExecutor()


def test_executor_has_selection_manager():
    """AnalysisExecutor holds a ModelSelectionManager."""
    e = _executor()
    assert isinstance(e.selection_manager, ModelSelectionManager)


def test_resolve_selected_model_returns_tuple():
    """_resolve_selected_model returns (name, version, sidecar_path) or None."""
    e = _executor()
    resolved = e._resolve_selected_model("pdf")
    assert resolved is not None
    name, version, sidecar_path = resolved
    winner = e.selection_manager.get_route_selection("pdf")
    assert name == winner.selected_candidate
    assert version == winner.version
    assert sidecar_path.name == f"{name}_v{version}.json"


def test_resolve_selected_model_none_when_unavailable():
    """_resolve_selected_model returns None when no eligible candidate exists."""
    e = _executor()
    # Legacy Office now has genuine coverage; use a route with no sidecars.
    resolved = e._resolve_selected_model("no_such_route")
    assert resolved is None


@patch.object(ModelSelectionManager, "resolve_for_inference", return_value=None)
def test_executor_with_no_eligible_candidate(mock_resolve):
    """When the manager returns no selection, the executor withholds ML."""
    # We can't easily call _predict_* without full setup, but we can verify
    # the manager resolution path returns None.
    e = _executor()
    resolved = e._resolve_selected_model("pdf")
    assert resolved is None
