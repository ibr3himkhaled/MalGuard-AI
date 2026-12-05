"""A failed selected artifact falls back only to a verified same-route candidate."""

from __future__ import annotations

import types

import numpy as np

import malguard.ml.engine as engine_module
from malguard.ml.engine import MLEngine


class _FakeModel:
    def __init__(self, name: str, version: str, *, broken: bool) -> None:
        self.name = name
        self.version = version
        self.feature_names = ["f0", "f1"]
        self.broken = broken

    def predict(self, frame):
        if self.broken:
            raise RuntimeError("artifact deserialization failed: truncated file")
        return np.array([1])

    def predict_proba(self, frame):
        return np.array([[0.1, 0.9]])

    def get_feature_importance(self):
        return {"f0": 0.6, "f1": 0.4}


class _FakeRegistry:
    def load(self, name: str, version: str = "latest"):
        return _FakeModel(name, version, broken=name == "broken_candidate")

    def get_active_for_analyzer(self, route: str):
        return _FakeModel("active", "1.0.0", broken=False)


def _stub_selection_manager(monkeypatch, *, same_route: bool = True) -> list[dict]:
    events: list[dict] = []

    class _Stub:
        def __init__(self, *args, **kwargs):
            pass

        def evaluate_candidates(self, route: str):
            return types.SimpleNamespace(
                selection=types.SimpleNamespace(
                    algorithm="XGBoost", selected_candidate="broken_candidate"
                ),
                candidates=(
                    types.SimpleNamespace(name="broken_candidate", version="1.0.0", algorithm="XGBoost"),
                    types.SimpleNamespace(
                        name="verified_candidate",
                        version="1.0.0",
                        algorithm="LightGBM" if same_route else "XGBoost",
                    ),
                ),
                eligible_candidates=(
                    types.SimpleNamespace(name="broken_candidate", version="1.0.0", algorithm="XGBoost"),
                    types.SimpleNamespace(
                        name="verified_candidate",
                        version="1.0.0",
                        algorithm="LightGBM" if same_route else "XGBoost",
                    ),
                ),
            )

    monkeypatch.setattr(engine_module, "ModelSelectionManager", _Stub)
    monkeypatch.setattr(
        engine_module, "record_fallback_event", lambda event: events.append(event)
    )
    monkeypatch.setattr(
        engine_module,
        "_same_route_verified",
        lambda route, c: same_route and c.name == "verified_candidate" and route == "zip",
    )
    return events


def test_fallback_discloses_original_executed_and_reason(monkeypatch) -> None:
    events = _stub_selection_manager(monkeypatch)
    engine = MLEngine(_FakeRegistry())

    result = engine.predict(
        {"f0": 1.0, "f1": 0.0},
        model_name="broken_candidate",
        model_version="1.0.0",
        target_analyzer="zip",
    )

    assert result.model_name == "verified_candidate"
    assert result.fallback is not None
    assert result.fallback["original_algorithm"] == "XGBoost"
    assert result.fallback["original_candidate"] == "broken_candidate"
    assert result.fallback["executed_algorithm"] == "LightGBM"
    assert result.fallback["executed_candidate"] == "verified_candidate"
    assert "truncated file" in result.fallback["reason"]
    assert len(events) == 1
    assert events[0]["reason"] == result.fallback["reason"]


def test_no_same_route_verified_candidate_reraises_original_failure(monkeypatch) -> None:
    _stub_selection_manager(monkeypatch, same_route=False)
    engine = MLEngine(_FakeRegistry())

    try:
        engine.predict(
            {"f0": 1.0, "f1": 0.0},
            model_name="broken_candidate",
            model_version="1.0.0",
            target_analyzer="zip",
        )
    except RuntimeError as exc:
        assert "truncated file" in str(exc)
    else:
        raise AssertionError("expected the original load/execution failure to surface")
