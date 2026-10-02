from __future__ import annotations

import numpy as np
import pytest

from malguard.ml.models.random_forest import RandomForestModel
from malguard.ml.training.pipeline import TrainingPipeline


class TestTrainingPipeline:
    @pytest.fixture
    def data(self) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
        rng = np.random.default_rng(42)
        X_train = rng.standard_normal((160, 10))
        y_train = (X_train[:, 0] + X_train[:, 1] > 0).astype(int)
        X_test = rng.standard_normal((40, 10))
        y_test = (X_test[:, 0] + X_test[:, 1] > 0).astype(int)
        return X_train, y_train, X_test, y_test

    def test_pipeline_returns_all_metrics(self, data) -> None:
        X_train, y_train, X_test, y_test = data
        model = RandomForestModel(n_estimators=10)
        pipeline = TrainingPipeline(model)

        metrics = pipeline.run(X_train, y_train, X_test, y_test, X_test, y_test)

        required = [
            "train_accuracy", "train_precision", "train_recall", "train_f1",
            "test_accuracy", "test_f1",
            "training_duration_seconds",
        ]
        for key in required:
            assert key in metrics, f"Missing metric: {key}"
            assert metrics[key] >= 0

        assert "train_auc_roc" in metrics
        assert "test_auc_roc" in metrics
