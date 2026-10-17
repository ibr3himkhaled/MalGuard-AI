from __future__ import annotations

import numpy as np
import pytest

from malguard.core.exceptions import ModelNotFound
from malguard.ml.engine import MLEngine
from malguard.ml.schema import (
    FeatureSchemaMismatch,
    check_feature_schema,
    feature_schema_id,
)


class _FakeModel:
    name = "fake"
    version = "1.0"

    def __init__(self, feature_names: list[str]) -> None:
        self.feature_names = feature_names
        self.predict_calls = 0

    def predict(self, vector):
        self.predict_calls += 1
        return np.array([1])

    def predict_proba(self, vector):
        return np.array([[0.1, 0.9]])

    def get_feature_importance(self):
        return {name: 1.0 for name in self.feature_names}


class _FakeRegistry:
    def __init__(self, model: _FakeModel | None) -> None:
        self._model = model

    def get_active_for_analyzer(self, target_analyzer: str):
        return self._model

    def load(self, model_name: str, model_version: str):
        return self._model


def test_full_coverage_vector_is_accepted() -> None:
    names = ["a", "b", "c"]
    report = check_feature_schema({"a": 1, "b": 2, "c": 3}, names, "model fake")
    assert report.compatible is True
    assert report.coverage == 1.0
    assert report.missing == ()
    assert report.schema_id == feature_schema_id(names)


def test_partial_coverage_is_rejected_not_padded() -> None:
    report = check_feature_schema({"a": 1}, ["a", "b", "c"], "model fake")
    assert report.compatible is False
    assert report.coverage < 1.0
    assert set(report.missing) == {"b", "c"}
    assert "feature schema mismatch" in report.describe()


def test_non_numeric_values_are_rejected() -> None:
    report = check_feature_schema(
        {"a": 1, "b": "not-a-number", "c": 3}, ["a", "b", "c"], "model fake"
    )
    assert report.compatible is False
    assert report.uncoercible == ("b",)


def test_nonfinite_values_are_rejected() -> None:
    # float('nan')/float('inf') coerce, but they are not measurements. A vector
    # containing one must not be scored, padded or rounded.
    for bad in (float("nan"), float("inf"), float("-inf"), "nan"):
        report = check_feature_schema(
            {"a": 1.0, "b": bad, "c": 3.0}, ["a", "b", "c"], "model fake"
        )
        assert report.compatible is False, bad
        assert report.nonfinite == ("b",), bad
        assert "non-finite" in report.describe()


def test_engine_predict_refuses_nonfinite_features_without_calling_model() -> None:
    model = _FakeModel(["alpha", "beta"])
    engine = MLEngine(registry=_FakeRegistry(model))

    with pytest.raises(FeatureSchemaMismatch):
        engine.predict(
            {"alpha": float("nan"), "beta": 1.0}, target_analyzer="universal"
        )

    assert model.predict_calls == 0, "a non-finite vector must never reach the model"


def test_extra_features_do_not_break_compatibility() -> None:
    report = check_feature_schema(
        {"a": 1, "b": 2, "c": 3, "unexpected": 4}, ["a", "b", "c"], "model fake"
    )
    assert report.compatible is True


def test_feature_schema_id_is_order_independent_and_set_specific() -> None:
    assert feature_schema_id(["a", "b"]) == feature_schema_id(["b", "a"])
    assert feature_schema_id(["a", "b"]) != feature_schema_id(["a", "c"])


def test_predict_raises_for_incompatible_features() -> None:
    model = _FakeModel(["alpha", "beta"])
    engine = MLEngine(registry=_FakeRegistry(model))

    with pytest.raises(FeatureSchemaMismatch) as excinfo:
        engine.predict({"alpha": 1.0}, target_analyzer="universal")

    message = str(excinfo.value)
    assert "feature schema mismatch" in message
    assert "beta" in message
    assert model.predict_calls == 0


def test_predict_returns_schema_id_for_compatible_features() -> None:
    model = _FakeModel(["alpha", "beta"])
    engine = MLEngine(registry=_FakeRegistry(model))

    result = engine.predict({"alpha": 1.0, "beta": 2.0}, target_analyzer="universal")

    assert result.model_name == "fake"
    assert result.feature_schema_id == feature_schema_id(["alpha", "beta"])
    assert model.predict_calls == 1


def test_check_compatibility_never_runs_inference() -> None:
    model = _FakeModel(["alpha"])
    engine = MLEngine(registry=_FakeRegistry(model))

    report = engine.check_compatibility({}, target_analyzer="universal")

    assert report.compatible is False
    assert model.predict_calls == 0


def test_missing_active_model_raises_model_not_found() -> None:
    engine = MLEngine(registry=_FakeRegistry(None))
    with pytest.raises(ModelNotFound):
        engine.predict({"alpha": 1.0}, target_analyzer="universal")
