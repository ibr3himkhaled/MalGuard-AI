from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np
from numpy.typing import NDArray
from sklearn.linear_model import LogisticRegression as SklearnLR

from malguard.ml.models.base import BaseModelWrapper


class LogisticRegressionModel(BaseModelWrapper):
    model_type = "logistic_regression"

    def __init__(
        self,
        C: float = 1.0,
        max_iter: int = 1000,
        random_state: int = 42,
        n_jobs: int = -1,
    ) -> None:
        self.model = SklearnLR(
            C=C,
            max_iter=max_iter,
            random_state=random_state,
            n_jobs=n_jobs,
        )
        self._feature_names: list[str] = []

    def train(
        self,
        X_train: NDArray[np.float64],
        y_train: NDArray[np.int64],
        X_val: NDArray[np.float64] | None = None,
        y_val: NDArray[np.int64] | None = None,
    ) -> dict[str, float]:
        self.model.fit(X_train, y_train)
        metrics: dict[str, float] = {}
        train_score = self.model.score(X_train, y_train)
        metrics["train_accuracy"] = float(train_score)

        if X_val is not None and y_val is not None:
            val_score = self.model.score(X_val, y_val)
            metrics["val_accuracy"] = float(val_score)

        return metrics

    def predict(self, X: NDArray[np.float64]) -> NDArray[np.int64]:
        return self.model.predict(X)

    def predict_proba(self, X: NDArray[np.float64]) -> NDArray[np.float64]:
        return self.model.predict_proba(X)

    def get_feature_importance(self) -> dict[str, float]:
        if not self._feature_names:
            return {}
        coef = self.model.coef_[0]
        return {
            name: float(coef[i]) for i, name in enumerate(self._feature_names)
        }

    def save(self, path: Path) -> None:
        joblib.dump(self.model, str(path))

    @classmethod
    def load(cls, path: Path) -> LogisticRegressionModel:
        instance = cls()
        instance.model = joblib.load(str(path))
        return instance
