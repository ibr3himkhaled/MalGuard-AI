from __future__ import annotations

from pathlib import Path
from typing import Any, cast

import joblib
import lightgbm as lgb
import numpy as np
from numpy.typing import NDArray

from malguard.ml.models.base import BaseModelWrapper


class LightGBMModel(BaseModelWrapper):
    model_type = "lightgbm"

    def __init__(
        self,
        n_estimators: int = 100,
        max_depth: int = -1,
        learning_rate: float = 0.1,
        random_state: int = 42,
        n_jobs: int = -1,
    ) -> None:
        self.model = lgb.LGBMClassifier(
            n_estimators=n_estimators,
            max_depth=max_depth,
            learning_rate=learning_rate,
            random_state=random_state,
            n_jobs=n_jobs,
            verbose=-1,
        )
        self._feature_names: list[str] = []

    def train(
        self,
        X_train: NDArray[np.float64],
        y_train: NDArray[np.int64],
        X_val: NDArray[np.float64] | None = None,
        y_val: NDArray[np.int64] | None = None,
    ) -> dict[str, float]:
        # eval_set annotated rather than inferred: lightgbm's stub types
        # eval_set against a much narrower union than the value actually is
        # (a list of (ndarray, ndarray) pairs), so inference produces an
        # incompatible-type error on correct code. No runtime effect.
        eval_set: list[tuple[NDArray[np.float64], NDArray[np.int64]]] = [(X_train, y_train)]
        if X_val is not None and y_val is not None:
            eval_set.append((X_val, y_val))
        # The cast is for lightgbm's bundled stubs, not for the runtime. Its
        # `fit` stub declares eval_set's label element as
        # `list[float] | list[int] | ndarray[Any, Any] | ...`, and `ndarray[Any,
        # Any]` does not unify with a concrete `ndarray[np.int64]` because dtype
        # is not covariant. The values handed over are ordinary int arrays,
        # which is what lightgbm documents it accepts; the tests exercise this
        # path for real. `ignore_missing_imports` is already on, but stubs ship
        # inside the wheel, so they are type-checked rather than ignored.
        self.model.fit(
            X_train, y_train,
            eval_set=cast("Any", eval_set),
        )
        metrics: dict[str, float] = {}
        train_score = self.model.score(X_train, y_train)
        metrics["train_accuracy"] = float(train_score)

        if X_val is not None and y_val is not None:
            val_score = self.model.score(X_val, y_val)
            metrics["val_accuracy"] = float(val_score)

        return metrics

    # np.asarray on the way out. lightgbm's stubs declare the return as
    # `ndarray | Any | list`, because in principle a caller can hand it a list.
    # This wrapper only accepts an ndarray already, so the value coming back is
    # an ndarray; asarray states that and keeps the declared return type honest
    # instead of casting it away.
    def predict(self, X: NDArray[np.float64]) -> NDArray[np.int64]:
        return np.asarray(self.model.predict(X))

    def predict_proba(self, X: NDArray[np.float64]) -> NDArray[np.float64]:
        return np.asarray(self.model.predict_proba(X))

    def get_feature_importance(self) -> dict[str, float]:
        if not self._feature_names:
            return {}
        return {
            name: float(imp)
            for name, imp in zip(
                self._feature_names, self.model.feature_importances_
            )
        }

    def save(self, path: Path) -> None:
        joblib.dump(self.model, str(path))

    @classmethod
    def load(cls, path: Path) -> LightGBMModel:
        instance = cls()
        instance.model = joblib.load(str(path))
        return instance
