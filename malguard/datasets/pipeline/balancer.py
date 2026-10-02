from __future__ import annotations

import pandas as pd
from imblearn.over_sampling import SMOTE
from imblearn.under_sampling import RandomUnderSampler
from sklearn.utils import resample


class ClassBalancer:
    def __init__(self, strategy: str = "smote", random_state: int = 42) -> None:
        self.strategy = strategy
        self.random_state = random_state

    def balance(self, X: pd.DataFrame, y: pd.Series) -> tuple[pd.DataFrame, pd.Series]:
        class_counts = y.value_counts()
        if len(class_counts) < 2:
            return X, y

        min_count = class_counts.min()
        max_count = class_counts.max()
        ratio = min_count / max_count

        if ratio >= 0.8:
            return X, y

        if self.strategy == "smote":
            sampler = SMOTE(random_state=self.random_state)
            X_resampled, y_resampled = sampler.fit_resample(X, y)
            return pd.DataFrame(X_resampled, columns=X.columns), pd.Series(y_resampled)

        if self.strategy == "undersample":
            sampler = RandomUnderSampler(random_state=self.random_state)
            X_resampled, y_resampled = sampler.fit_resample(X, y)
            return pd.DataFrame(X_resampled, columns=X.columns), pd.Series(y_resampled)

        if self.strategy == "oversample":
            majority_class = class_counts.idxmax()
            minority_class = class_counts.idxmin()
            minority_df = X[y == minority_class]
            majority_df = X[y == majority_class]
            minority_upsampled = resample(
                minority_df,
                replace=True,
                n_samples=len(majority_df),
                random_state=self.random_state,
            )
            X_balanced = pd.concat([majority_df, minority_upsampled])
            y_balanced = pd.Series(
                [majority_class] * len(majority_df) + [minority_class] * len(minority_upsampled)
            )
            return X_balanced, y_balanced

        return X, y
