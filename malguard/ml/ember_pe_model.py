"""Picklable Win64 scorer wrapping an xgboost Booster.

The booster is trained with :class:`xgboost.QuantileDMatrix` so the dense
training matrix can be released before boosting starts.  ``XGBClassifier``
cannot be used for that shape of training, so this thin wrapper supplies the
``predict`` / ``predict_proba`` surface the registry and inference service
expect.  It lives in an importable module because joblib must be able to
reconstruct it when the artifact is loaded.
"""

from __future__ import annotations

from typing import Any

import numpy as np


class EmberPEModel:
    """A binary EMBER PE booster plus its ordered feature contract."""

    def __init__(
        self,
        booster: Any,
        feature_names: list[str] | tuple[str, ...],
        *,
        threshold: float = 0.5,
        best_iteration: int | None = None,
    ) -> None:
        self.booster = booster
        self.feature_names = list(feature_names)
        self.threshold = float(threshold)
        #: Validation-best boosting round. A raw xgboost Booster keeps every
        #: tree it built; ``predict`` would otherwise score with trees past the
        #: early-stopping point while the recorded metrics were taken at the
        #: best round. Pinning the range makes the served model and the
        #: published measurements the same model.
        self.best_iteration = (
            None if best_iteration is None else int(best_iteration)
        )

    def _iteration_range(self) -> tuple[int, int] | None:
        if self.best_iteration is None or self.best_iteration < 0:
            return None
        return (0, self.best_iteration + 1)

    def _matrix(self, X: Any) -> Any:
        import xgboost as xgb

        array = np.asarray(X, dtype=np.float32)
        if array.ndim == 1:
            array = array.reshape(1, -1)
        if array.shape[1] != len(self.feature_names):
            raise ValueError(
                f"Win64 model expects {len(self.feature_names)} features, "
                f"received {array.shape[1]}"
            )
        return xgb.DMatrix(array, feature_names=None)

    def predict_proba(self, X: Any) -> np.ndarray:
        matrix = self._matrix(X)
        iteration_range = self._iteration_range()
        positive = (
            self.booster.predict(matrix)
            if iteration_range is None
            else self.booster.predict(matrix, iteration_range=iteration_range)
        )
        positive = np.asarray(positive, dtype=np.float64).reshape(-1)
        return np.column_stack([1.0 - positive, positive])

    def predict(self, X: Any) -> np.ndarray:
        positive = self.predict_proba(X)[:, 1]
        return (positive >= self.threshold).astype(np.int8)

    @property
    def feature_importances_(self) -> np.ndarray:
        """Gain importance aligned to the ordered feature contract."""
        importances = np.zeros(len(self.feature_names), dtype=np.float64)
        for key, value in self.booster.get_score(importance_type="gain").items():
            if key.startswith("f"):
                try:
                    index = int(key[1:])
                except ValueError:
                    continue
                if 0 <= index < len(importances):
                    importances[index] = float(value)
        return importances


__all__ = ["EmberPEModel"]
