from __future__ import annotations

import pandas as pd
from sklearn.preprocessing import StandardScaler


class Preprocessor:
    def __init__(self, feature_names: list[str] | None = None) -> None:
        self.feature_names = feature_names
        self.scaler = StandardScaler()
        self._fitted = False

    def fit_transform(self, X: pd.DataFrame, y: pd.Series | None = None) -> pd.DataFrame:
        if self.feature_names:
            missing = [f for f in self.feature_names if f not in X.columns]
            for f in missing:
                X[f] = 0.0
            X = X[self.feature_names]

        X = X.fillna(0.0)
        X = X.replace([float("inf"), float("-inf")], 0.0)

        scaled_values = self.scaler.fit_transform(X)
        self._fitted = True
        return pd.DataFrame(scaled_values, columns=X.columns, index=X.index)

    def transform(self, X: pd.DataFrame) -> pd.DataFrame:
        if self.feature_names:
            missing = [f for f in self.feature_names if f not in X.columns]
            for f in missing:
                X[f] = 0.0
            X = X[self.feature_names]

        X = X.fillna(0.0)
        X = X.replace([float("inf"), float("-inf")], 0.0)

        if self._fitted:
            scaled_values = self.scaler.transform(X)
            return pd.DataFrame(scaled_values, columns=X.columns, index=X.index)
        return X

    @staticmethod
    def align_features(
        X: pd.DataFrame,
        master_feature_names: list[str],
    ) -> pd.DataFrame:
        aligned = pd.DataFrame(0.0, index=X.index, columns=master_feature_names)
        for col in X.columns:
            if col in master_feature_names:
                aligned[col] = X[col]
        return aligned
