from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np
from numpy.typing import NDArray
from sklearn.svm import SVC

from malguard.ml.models.base import BaseModelWrapper


class SVMModel(BaseModelWrapper):
    model_type = "svm"

    def __init__(
        self,
        C: float = 1.0,
        kernel: str = "rbf",
        probability: bool = True,
        random_state: int = 42,
    ) -> None:
        self.model = SVC(
            C=C,
            kernel=kernel,
            probability=probability,
            random_state=random_state,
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
        if hasattr(self.model, "coef_") and self._feature_names:
            coef = self.model.coef_[0]
            return {
                name: float(coef[i]) for i, name in enumerate(self._feature_names)
            }
        return {}

    def save(self, path: Path) -> None:
        joblib.dump(self.model, str(path))

    @classmethod
    def load(cls, path: Path) -> SVMModel:
        instance = cls()
        instance.model = joblib.load(str(path))
        return instance
