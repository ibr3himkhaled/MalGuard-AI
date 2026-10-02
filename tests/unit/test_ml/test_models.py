from __future__ import annotations

import numpy as np
import pytest

from malguard.ml.models.logistic_regression import LogisticRegressionModel
from malguard.ml.models.random_forest import RandomForestModel


class TestMLModels:
    @pytest.fixture
    def synthetic_data(self) -> tuple[np.ndarray, np.ndarray]:
        rng = np.random.default_rng(42)
        X = rng.standard_normal((200, 10))
        y = (X[:, 0] + X[:, 1] + rng.normal(0, 0.5, 200) > 0).astype(int)
        return X, y

    def test_random_forest_train_and_predict(self, synthetic_data) -> None:
        X, y = synthetic_data
        model = RandomForestModel(n_estimators=10)
        metrics = model.train(X, y)
        assert "train_accuracy" in metrics

        preds = model.predict(X)
        assert preds.shape == (200,)
        assert set(preds.tolist()).issubset({0, 1})

        probs = model.predict_proba(X)
        assert probs.shape == (200, 2)
        assert all(0 <= p <= 1 for p in probs[:, 1])

    def test_logistic_regression_train_and_predict(self, synthetic_data) -> None:
        X, y = synthetic_data
        model = LogisticRegressionModel()
        metrics = model.train(X, y)
        assert "train_accuracy" in metrics

        preds = model.predict(X)
        assert preds.shape == (200,)
        probs = model.predict_proba(X)
        assert probs.shape == (200, 2)
