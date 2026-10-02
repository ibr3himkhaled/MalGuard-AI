from __future__ import annotations

import pandas as pd


class DatasetValidator:
    def __init__(self, expected_features: list[str] | None = None) -> None:
        self.expected_features = expected_features

    def validate(self, X: pd.DataFrame, y: pd.Series) -> list[str]:
        errors: list[str] = []

        if X.empty:
            errors.append("Feature DataFrame is empty")

        if y.empty:
            errors.append("Label Series is empty")

        if len(X) != len(y):
            errors.append(
                f"Feature/label length mismatch: {len(X)} vs {len(y)}"
            )

        null_features = X.columns[X.isnull().any()].tolist()
        if null_features:
            errors.append(f"Null values found in features: {null_features[:5]}")

        inf_features = X.columns[
            X.replace([float("inf"), float("-inf")], float("nan")).isnull().any()
        ].tolist()
        if inf_features:
            errors.append(f"Infinite values in features: {inf_features[:5]}")

        unique_labels = y.unique()
        if len(unique_labels) < 2:
            errors.append(f"Only one class present: {unique_labels}")

        if self.expected_features:
            missing = [f for f in self.expected_features if f not in X.columns]
            if missing:
                errors.append(f"Missing expected features: {missing[:10]}")

        return errors
