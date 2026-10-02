from __future__ import annotations

import numpy as np
from numpy.typing import NDArray


class EnsembleClassifier:
    """Weighted soft-voting ensemble of tree-based classifiers."""

    def __init__(
        self,
        models: dict[str, object] | None = None,
        weights: dict[str, float] | None = None,
        feature_names: list[str] | None = None,
        name: str = "ensemble",
        version: str = "1.0",
    ) -> None:
        self.models = models or {}
        self.weights = weights or {n: 1.0 for n in self.models}
        self.feature_names = feature_names or []
        self.name = name
        self.version = version
        self._normalize_weights()

    def _normalize_weights(self) -> None:
        total = sum(self.weights.get(n, 1.0) for n in self.models)
        if total > 0:
            self.weights = {n: w / total for n, w in self.weights.items()}

    @property
    def dim(self) -> int:
        return len(self.feature_names) or 2568

    def fit(self, X: NDArray, y: NDArray) -> EnsembleClassifier:
        for name, model in self.models.items():
            if hasattr(model, "fit"):
                model.fit(X, y)
        return self

    def predict(self, X: NDArray) -> NDArray:
        probs = self.predict_proba(X)
        return (probs[:, 1] >= 0.5).astype(int)

    def predict_proba(self, X: NDArray) -> NDArray:
        weighted_sum = np.zeros((X.shape[0], 2), dtype=np.float64)
        for name, model in self.models.items():
            w = self.weights.get(name, 0.0)
            if w == 0:
                continue
            if hasattr(model, "predict_proba"):
                proba = model.predict_proba(X)
                if proba.ndim == 1:
                    proba = np.column_stack([1 - proba, proba])
                weighted_sum += w * proba
            elif hasattr(model, "predict"):
                pred = model.predict(X).astype(np.float64)
                weighted_sum[:, 1] += w * pred
                weighted_sum[:, 0] += w * (1 - pred)
        return weighted_sum

    def get_feature_importance(self) -> dict[str, float]:
        combined: dict[str, float] = {}
        for name, model in self.models.items():
            w = self.weights.get(name, 0.0)
            imp = {}
            if hasattr(model, "feature_importances_"):
                imp = {
                    self.feature_names[i] if i < len(self.feature_names) else f"f{i}": float(v)
                    for i, v in enumerate(model.feature_importances_)
                }
            elif hasattr(model, "coef_"):
                coefs = model.coef_[0] if model.coef_.ndim > 1 else model.coef_
                imp = {
                    self.feature_names[i] if i < len(self.feature_names) else f"f{i}": abs(float(v))
                    for i, v in enumerate(coefs)
                }
            for fname, fval in imp.items():
                combined[fname] = combined.get(fname, 0.0) + w * fval
        return combined

    def add_model(self, name: str, model: object, weight: float = 1.0) -> None:
        self.models[name] = model
        self.weights[name] = weight
        self._normalize_weights()
