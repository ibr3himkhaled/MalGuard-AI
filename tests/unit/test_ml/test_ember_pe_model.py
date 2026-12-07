from __future__ import annotations

import sys
from types import SimpleNamespace

import numpy as np
import pytest

from malguard.ml.ember_pe_model import EmberPEModel


class FakeDMatrix:
    def __init__(self, values: object, *, feature_names: object = None) -> None:
        self.values = np.asarray(values)
        self.feature_names = feature_names


class FakeBooster:
    def __init__(self, probabilities: list[float]) -> None:
        self.probabilities = probabilities
        self.predict_calls: list[dict[str, object]] = []

    def predict(self, matrix: FakeDMatrix, **kwargs: object) -> np.ndarray:
        self.predict_calls.append(kwargs)
        return np.asarray(self.probabilities[: len(matrix.values)])

    def get_score(self, *, importance_type: str) -> dict[str, float]:
        assert importance_type == "gain"
        return {"f0": 1.5, "f2": 3.0, "f99": 9.0, "fnot-an-index": 5.0}


@pytest.fixture
def fake_xgboost(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "xgboost", SimpleNamespace(DMatrix=FakeDMatrix))


def test_predict_proba_returns_binary_columns_and_predict_uses_threshold(
    fake_xgboost: None,
) -> None:
    booster = FakeBooster([0.49, 0.51, 0.8])
    model = EmberPEModel(booster, ["a", "b"], threshold=0.5)

    probabilities = model.predict_proba(
        np.asarray([[1.0, 2.0], [3.0, 4.0], [5.0, 6.0]])
    )

    assert probabilities.shape == (3, 2)
    np.testing.assert_allclose(probabilities[:, 0], [0.51, 0.49, 0.2])
    np.testing.assert_allclose(probabilities[:, 1], [0.49, 0.51, 0.8])
    np.testing.assert_array_equal(
        model.predict(np.asarray([[1.0, 2.0], [3.0, 4.0], [5.0, 6.0]])),
        np.asarray([0, 1, 1], dtype=np.int8),
    )


def test_one_dimensional_input_is_promoted_to_one_row(
    fake_xgboost: None,
) -> None:
    booster = FakeBooster([0.25])
    model = EmberPEModel(booster, ["a", "b"])

    probabilities = model.predict_proba(np.asarray([1.0, 2.0]))

    assert probabilities.shape == (1, 2)
    np.testing.assert_allclose(probabilities[0], [0.75, 0.25])


def test_best_iteration_limits_booster_prediction(
    fake_xgboost: None,
) -> None:
    booster = FakeBooster([0.4])
    model = EmberPEModel(booster, ["a", "b"], best_iteration=7)

    model.predict_proba(np.asarray([[1.0, 2.0]]))

    assert booster.predict_calls == [{"iteration_range": (0, 8)}]


@pytest.mark.parametrize("best_iteration", [None, -1])
def test_missing_or_negative_best_iteration_uses_all_trees(
    fake_xgboost: None,
    best_iteration: int | None,
) -> None:
    booster = FakeBooster([0.4])
    model = EmberPEModel(
        booster, ["a", "b"], best_iteration=best_iteration
    )

    model.predict_proba(np.asarray([[1.0, 2.0]]))

    assert booster.predict_calls == [{}]


def test_wrong_feature_count_is_rejected_before_booster_call(
    fake_xgboost: None,
) -> None:
    booster = FakeBooster([0.4])
    model = EmberPEModel(booster, ["a", "b"])

    with pytest.raises(ValueError, match="expects 2 features, received 3"):
        model.predict_proba(np.asarray([[1.0, 2.0, 3.0]]))

    assert booster.predict_calls == []


def test_feature_importances_follow_declared_feature_order(
    fake_xgboost: None,
) -> None:
    model = EmberPEModel(FakeBooster([0.4]), ["first", "missing", "third"])

    np.testing.assert_allclose(
        model.feature_importances_,
        np.asarray([1.5, 0.0, 3.0]),
    )
