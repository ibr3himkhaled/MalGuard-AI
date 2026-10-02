from __future__ import annotations

from pathlib import Path

import numpy as np
from numpy.typing import NDArray
from xgboost import XGBClassifier

from malguard.ml.models.base import BaseModelWrapper


class XGBoostModel(BaseModelWrapper):
    model_type = "xgboost"

    def __init__(
        self,
        n_estimators: int = 100,
        max_depth: int = 6,
        learning_rate: float = 0.3,
        random_state: int = 42,
        n_jobs: int = -1,
    ) -> None:
        self.model = XGBClassifier(
            n_estimators=n_estimators,
            max_depth=max_depth,
            learning_rate=learning_rate,
            random_state=random_state,
            n_jobs=n_jobs,
            eval_metric="logloss",
            verbosity=0,
        )
        self._feature_names: list[str] = []

    def train(
        self,
        X_train: NDArray[np.float64],
        y_train: NDArray[np.int64],
        X_val: NDArray[np.float64] | None = None,
        y_val: NDArray[np.int64] | None = None,
    ) -> dict[str, float]:
        eval_set = [(X_train, y_train)]
        if X_val is not None and y_val is not None:
            eval_set.append((X_val, y_val))

        self.model.fit(
            X_train, y_train,
            eval_set=eval_set,
            verbose=False,
        )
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
        return {
            name: float(imp)
            for name, imp in zip(self._feature_names, self.model.feature_importances_)
        }

    def save(self, path: Path) -> None:
        self.model.save_model(str(path))

    @classmethod
    def load(cls, path: Path) -> XGBoostModel:
        instance = cls()
        instance.model = XGBClassifier()
        instance.model.load_model(str(path))
        return instance
