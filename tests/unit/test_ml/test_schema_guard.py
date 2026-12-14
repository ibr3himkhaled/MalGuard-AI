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


def test_values_outside_float64_range_are_refused_not_raised() -> None:
    # An int is part of the feature-value union, and an int larger than
    # float64 can hold raises ``OverflowError`` on ``float()`` -- every other
    # non-measurement (nan, inf, "abc") is refused with a compatibility
    # report, so this one must be refused the same way rather than crashing
    # the gate. Regression for M9.4.
    report = check_feature_schema(
        {"a": 1.0, "b": 10**400, "c": 3.0}, ["a", "b", "c"], "model fake"
    )
    assert report.compatible is False
    assert report.nonfinite == ("b",), "out-of-range values refuse like infinities"
    assert "non-finite" in report.describe()


def test_engine_predict_refuses_out_of_range_integers_with_the_schema_error() -> None:
    model = _FakeModel(["alpha", "beta"])
    engine = MLEngine(registry=_FakeRegistry(model))

    with pytest.raises(FeatureSchemaMismatch):
        engine.predict({"alpha": 10**400, "beta": 1.0}, target_analyzer="universal")

    assert model.predict_calls == 0, "an unrepresentable vector must never reach the model"


def test_check_compatibility_reports_out_of_range_integers_without_raising() -> None:
    model = _FakeModel(["alpha", "beta"])
    engine = MLEngine(registry=_FakeRegistry(model))

    report = engine.check_compatibility(
        {"alpha": 10**400, "beta": 1.0}, target_analyzer="universal"
    )

    assert report.compatible is False
    assert report.nonfinite == ("alpha",)
    assert model.predict_calls == 0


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


def test_confidence_follows_the_estimator_positive_class_column() -> None:
    """``classes_`` decides which probability column is the malicious class."""

    class _ReorderedModel(_FakeModel):
        classes_ = np.array([1, 0])

        def predict_proba(self, vector):
            return np.array([[0.9, 0.1]])

    model = _ReorderedModel(["alpha", "beta"])
    engine = MLEngine(registry=_FakeRegistry(model))

    result = engine.predict({"alpha": 1.0, "beta": 2.0}, target_analyzer="universal")

    # Column 0 is class 1 here, so a naive column-1 read would publish 0.1.
    assert result.confidence == pytest.approx(0.9)


def test_non_binary_class_labels_are_refused_not_guessed() -> None:
    class _MultiClassModel(_FakeModel):
        classes_ = np.array([1, 2])

    model = _MultiClassModel(["alpha", "beta"])
    engine = MLEngine(registry=_FakeRegistry(model))

    with pytest.raises(FeatureSchemaMismatch) as excinfo:
        engine.predict({"alpha": 1.0, "beta": 2.0}, target_analyzer="universal")

    assert "classes" in str(excinfo.value)
    assert model.predict_calls == 0
