"""Regression tests for the M8 correctness fixes.

Each test here pins a defect that shipped in a working-looking form. None of
them raised an error; each produced a plausible number that meant something
other than what its label said. That is the failure mode M8 exists to close, so
the tests assert on *what the number is attached to*, not merely that code runs.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, cast

import numpy as np
import pytest

if TYPE_CHECKING:  # pragma: no cover - import cycle avoidance for type checkers
    from malguard.ml.models.base import BaseModelWrapper


class _StubModel:
    """Minimal BaseModelWrapper stand-in; avoids depending on real training."""

    def __init__(self) -> None:
        self.trained_on: dict[str, Any] = {}
        self.predict_calls: list[int] = []

    def train(self, X, y, X_val=None, y_val=None):  # noqa: N803
        self.trained_on = {
            "X_val_is_none": X_val is None,
            "y_val_is_none": y_val is None,
            "X_val_rows": None if X_val is None else len(X_val),
        }
        return {"train_accuracy": 1.0}

    def predict(self, X):  # noqa: N803
        self.predict_calls.append(len(X))
        return np.zeros(len(X), dtype=int)

    def predict_proba(self, X):  # noqa: N803
        n = len(X)
        return np.tile(np.array([[0.5, 0.5]]), (n, 1))


@pytest.fixture
def data() -> tuple:
    rng = np.random.default_rng(0)
    X_train = rng.normal(size=(120, 4))
    y_train = np.array([0, 1] * 60)
    X_test = rng.normal(size=(40, 4))
    y_test = np.array([0, 1] * 20)
    return X_train, y_train, X_test, y_test


class TestBenchmarkSplitBinding:
    """``pipeline.run`` takes (X_train, y_train, X_val, y_val, X_test, y_test).

    The benchmark used to call it positionally with four arguments, so the test
    split landed in the *validation* slots and the test slots stayed None. No
    exception was raised; the benchmark simply never produced a test metric and
    quietly evaluated on data the model had been given for validation.
    """

    def _run(self, data) -> Any:
        from malguard.ml.benchmarking.benchmark_framework import BenchmarkFramework

        X_train, y_train, X_test, y_test = data
        model = _StubModel()
        return BenchmarkFramework(n_folds=2).run(
            # The stub implements the wrapper's surface but does not inherit from
            # it; the cast says so explicitly rather than hiding the call behind
            # a loose annotation.
            model=cast("BaseModelWrapper", model),
            model_name="stub",
            model_version="1",
            X_train=X_train,
            y_train=y_train,
            X_test=X_test,
            y_test=y_test,
        )

    def test_test_metrics_are_actually_produced(self, data) -> None:
        result = self._run(data)
        for key in ("test_accuracy", "test_f1", "test_mcc"):
            assert key in result.metrics, (
                f"{key} missing: the test split never reached the pipeline"
            )
            assert isinstance(result.metrics[key], float)

    def test_val_metrics_are_absent_when_no_val_split_is_given(self, data) -> None:
        result = self._run(data)
        assert "val_accuracy" not in result.metrics

    def test_test_split_is_not_used_as_the_validation_set(self, data) -> None:
        X_train, y_train, X_test, y_test = data
        from malguard.ml.benchmarking.benchmark_framework import BenchmarkFramework

        model = _StubModel()
        BenchmarkFramework(n_folds=2).run(
            model=cast("BaseModelWrapper", model),
            model_name="stub",
            model_version="1",
            X_train=X_train,
            y_train=y_train,
            X_test=X_test,
            y_test=y_test,
        )
        assert model.trained_on["X_val_is_none"] is True
        assert model.trained_on["X_val_rows"] is None

    def test_inference_speed_is_measured_not_hardcoded_zero(self, data) -> None:
        """The positional bug also forced ``inference_speed`` to 0.0, which the
        dashboard then rendered as a real "0.00 ms" figure."""
        X_train, y_train, X_test, y_test = data
        result = self._run(data)
        assert result.inference_speed != 0.0
        assert result.inference_speed > 0.0

    def test_cross_validation_metrics_are_present(self, data) -> None:
        result = self._run(data)
        for key in ("cv_mean_accuracy", "cv_std_accuracy", "cv_mean_f1", "cv_std_f1"):
            assert key in result.metrics
