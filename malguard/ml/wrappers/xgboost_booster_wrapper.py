"""Wrapper for xgboost Booster to provide sklearn-compatible interface."""

import xgboost as xgb
import numpy as np
from scipy.sparse import csr_matrix


class XGBBoosterWrapper:
    """Wrapper to give xgboost Booster sklearn-compatible interface."""
    
    def __init__(self, booster: xgb.Booster, n_features: int = 4556):
        self.booster = booster
        self.n_features_in_ = n_features
    
    def predict(self, X) -> np.ndarray:
        """Return class labels (0 or 1)."""
        if hasattr(X, 'toarray'):
            X = X.toarray()
        dmatrix = xgb.DMatrix(X)
        margins = self.booster.predict(dmatrix)
        return (margins > 0).astype(int)
    
    def predict_proba(self, X) -> np.ndarray:
        """Return probabilities for both classes."""
        if hasattr(X, 'toarray'):
            X = X.toarray()
        dmatrix = xgb.DMatrix(X)
        margins = self.booster.predict(dmatrix)
        # Apply sigmoid for binary classification
        prob_pos = 1 / (1 + np.exp(-margins))
        prob_neg = 1 - prob_pos
        return np.column_stack([prob_neg, prob_pos])
    
    def get_feature_importance(self) -> dict:
        """Return feature importance."""
        scores = self.booster.get_score(importance_type='weight')
        importance = {f'feat_{i}': scores.get(f'feat_{i}', 0.0) for i in range(self.n_features_in_)}
        return importance