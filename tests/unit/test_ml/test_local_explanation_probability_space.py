"""Local explanations must verify in the output space the model actually exposes.

A scikit-learn forest's TreeExplainer returns SHAP values that decompose
``predict_proba`` (probability space), not the log-odds margin the old verifier
assumed. Comparing a probability-space sum against a logit produced a large
false additivity error and refused every genuine RandomForest explanation.
These tests pin the correct output space while keeping additivity verification
strict.
"""

from __future__ import annotations

import numpy as np
import pytest

from malguard.ml.explainability.local_explanation import (
    ADDITIVITY_TOLERANCE,
    METHOD_SHAP,
    UNIT_LOG_ODDS,
    UNIT_PROBABILITY,
    LocalExplainer,
)

sklearn_ensemble = pytest.importorskip("sklearn.ensemble")


def _forest_and_vector():
    rng = np.random.default_rng(20261217)
    X = rng.normal(size=(80, 3))
    y = (X[:, 0] + 0.5 * X[:, 1] > 0).astype(int)
    model = sklearn_ensemble.RandomForestClassifier(
        n_estimators=7,
        max_depth=3,
        random_state=20261217,
    )
    model.fit(X, y)
    return model, X[0:1]


def test_sklearn_forest_explanation_verifies_against_probability_output() -> None:
    pytest.importorskip("shap")
    model, X = _forest_and_vector()
    names = ["alpha", "beta", "gamma"]

    explanation = LocalExplainer().explain(model, X, names)

    assert explanation.available, explanation.reason
    assert explanation.method == METHOD_SHAP
    assert explanation.verified is True
    assert explanation.unit == UNIT_PROBABILITY
    assert explanation.additivity_error <= ADDITIVITY_TOLERANCE

    positive = list(model.classes_).index(1)
    expected = float(model.predict_proba(X)[0, positive])
    reconstructed = explanation.base_value + explanation.total_contribution
    assert abs(reconstructed - expected) <= ADDITIVITY_TOLERANCE
    assert abs(explanation.reference_output - expected) <= ADDITIVITY_TOLERANCE
    assert explanation.contributions
    assert sum(value for _, value in explanation.contributions) == pytest.approx(
        explanation.total_contribution, abs=1e-9
    )


def test_forest_additivity_failure_is_still_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    """The fix selects the output space; it does not weaken the check."""
    shap = pytest.importorskip("shap")
    model, X = _forest_and_vector()

    class WrongExplainer:
        expected_value = np.array([0.5, 0.5])

        def shap_values(self, _X):
            return np.zeros((1, X.shape[1]))

    monkeypatch.setattr(shap, "TreeExplainer", lambda *a, **k: WrongExplainer())
    explanation = LocalExplainer().explain(model, X, ["alpha", "beta", "gamma"])

    assert explanation.available is False
    assert explanation.verified is False
    assert explanation.reason and "additivity" in explanation.reason


def test_xgboost_style_margin_models_keep_log_odds_unit() -> None:
    """Models whose SHAP output is raw margin must not be relabelled probability."""

    class XGBClassifierStub:
        feature_importances_ = np.array([1.0, 1.0])
        classes_ = np.array([0, 1])

        def predict(self, X, output_margin=True):
            return np.array([0.75])

        def predict_proba(self, X):
            return np.array([[0.25, 0.75]])

    class ExplainerStub:
        expected_value = np.array([0.0, 0.1])

        def shap_values(self, X):
            return np.array([[0.2, 0.45]])

    shap = pytest.importorskip("shap")
    original = shap.TreeExplainer
    try:
        shap.TreeExplainer = lambda *a, **k: ExplainerStub()
        explanation = LocalExplainer().explain(
            XGBClassifierStub(), np.zeros((1, 2)), ["a", "b"]
        )
    finally:
        shap.TreeExplainer = original

    assert explanation.available is True
    assert explanation.unit == UNIT_LOG_ODDS
    assert explanation.reference_output == pytest.approx(0.75)
    assert explanation.base_value == pytest.approx(0.1)
    assert explanation.total_contribution == pytest.approx(0.65)
    assert explanation.additivity_error <= ADDITIVITY_TOLERANCE
