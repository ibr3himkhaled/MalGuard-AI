"""Behavioural tests for the ML wrappers and the soft-voting ensemble.

These modules were at 0% coverage because nothing in the suite instantiated
them: the trained artefacts under ``models/`` were produced offline, so the
wrappers were only ever exercised by inference through ``InferenceService``.

The tests here train tiny models on tiny synthetic data and assert observable
behaviour -- metrics, prediction shape and dtype, probability rows summing to
one, feature-importance keys, and a save/load round trip that reproduces the
same predictions. They deliberately avoid the real feature matrix: the wrappers
are shape-agnostic and a 2568-column matrix would cost seconds per model for no
extra signal.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pytest

SEED = 42


@pytest.fixture(scope="module")
def data() -> tuple[np.ndarray, np.ndarray]:
    """A small, linearly separable two-class problem."""
    rng = np.random.default_rng(SEED)
    n = 120
    X = np.vstack(
        [
            rng.normal(loc=-2.0, scale=0.5, size=(n // 2, 8)),
            rng.normal(loc=+2.0, scale=0.5, size=(n // 2, 8)),
        ]
    ).astype(np.float64)
    y = np.concatenate([np.zeros(n // 2, dtype=np.int64), np.ones(n // 2, dtype=np.int64)])
    return X, y


# --------------------------------------------------------------------------
# Ensemble
# --------------------------------------------------------------------------


class TestEnsemble:
    def test_weights_are_normalised_to_sum_to_one(self, data) -> None:
        from sklearn.linear_model import LogisticRegression

        from malguard.ml.ensemble import EnsembleClassifier

        X, y = data
        a = LogisticRegression(max_iter=200).fit(X, y)
        b = LogisticRegression(max_iter=200, C=0.5).fit(X, y)
        ens = EnsembleClassifier(models={"a": a, "b": b}, weights={"a": 3.0, "b": 1.0})
        assert ens.weights["a"] == pytest.approx(0.75)
        assert ens.weights["b"] == pytest.approx(0.25)

    def test_predict_proba_rows_are_a_distribution(self, data) -> None:
        from sklearn.tree import DecisionTreeClassifier

        from malguard.ml.ensemble import EnsembleClassifier

        X, y = data
        ens = EnsembleClassifier(
            models={"t1": DecisionTreeClassifier(max_depth=3, random_state=SEED).fit(X, y)}
        )
        proba = ens.predict_proba(X)
        assert proba.shape == (X.shape[0], 2)
        assert np.allclose(proba.sum(axis=1), 1.0)

    def test_predict_thresholds_at_one_half(self, data) -> None:
        from sklearn.tree import DecisionTreeClassifier

        from malguard.ml.ensemble import EnsembleClassifier

        X, y = data
        ens = EnsembleClassifier(
            models={"t": DecisionTreeClassifier(max_depth=3, random_state=SEED).fit(X, y)}
        )
        pred = ens.predict(X)
        assert pred.dtype.kind == "i"
        assert set(np.unique(pred)).issubset({0, 1})
        assert np.array_equal(pred, (ens.predict_proba(X)[:, 1] >= 0.5).astype(int))

    def test_one_dimensional_proba_is_promoted_to_two_columns(self) -> None:
        """A model returning a 1-D probability column must not break the sum.

        ``predict_proba`` reshapes 1-D output into (1-p, p); without that the
        weighted sum silently produces a malformed distribution.
        """

        class OneDimensional:
            def predict_proba(self, X):
                return np.full(X.shape[0], 0.7, dtype=np.float64)

        from malguard.ml.ensemble import EnsembleClassifier

        ens = EnsembleClassifier(models={"odd": OneDimensional()})
        proba = ens.predict_proba(np.zeros((5, 3)))
        assert proba.shape == (5, 2)
        assert np.allclose(proba[:, 1], 0.7)
        assert np.allclose(proba.sum(axis=1), 1.0)

    def test_a_predict_only_model_still_votes(self) -> None:
        """Hard-label models contribute to both columns."""

        class PredictOnly:
            def predict(self, X):
                return np.ones(X.shape[0], dtype=np.int64)

        from malguard.ml.ensemble import EnsembleClassifier

        ens = EnsembleClassifier(models={"hard": PredictOnly()})
        proba = ens.predict_proba(np.zeros((4, 2)))
        assert np.allclose(proba[:, 1], 1.0)
        assert np.allclose(proba[:, 0], 0.0)

    def test_zero_weight_excludes_a_model(self, data) -> None:
        from sklearn.tree import DecisionTreeClassifier

        from malguard.ml.ensemble import EnsembleClassifier

        X, y = data
        kept = DecisionTreeClassifier(max_depth=3, random_state=SEED).fit(X, y)
        excluded = DecisionTreeClassifier(max_depth=1, random_state=0).fit(X, y)
        ens = EnsembleClassifier(
            models={"keep": kept, "drop": excluded},
            weights={"keep": 1.0, "drop": 0.0},
        )
        only_keep = EnsembleClassifier(models={"keep": kept}, weights={"keep": 1.0})
        assert np.allclose(ens.predict_proba(X), only_keep.predict_proba(X))

    def test_feature_importance_combines_across_models(self, data) -> None:
        from sklearn.linear_model import LogisticRegression
        from sklearn.tree import DecisionTreeClassifier

        from malguard.ml.ensemble import EnsembleClassifier

        X, _y = data
        names = [f"f{i}" for i in range(X.shape[1])]
        y = data[1]
        tree = DecisionTreeClassifier(max_depth=3, random_state=SEED).fit(X, y)
        logit = LogisticRegression(max_iter=200).fit(X, y)
        ens = EnsembleClassifier(
            models={"tree": tree, "logit": logit},
            weights={"tree": 0.5, "logit": 0.5},
            feature_names=names,
        )
        imp = ens.get_feature_importance()
        assert set(imp) == set(names)
        assert all(v >= 0 for v in imp.values())

    def test_feature_names_beyond_the_list_fall_back_to_index(self, data) -> None:
        from sklearn.tree import DecisionTreeClassifier

        from malguard.ml.ensemble import EnsembleClassifier

        X, y = data
        tree = DecisionTreeClassifier(max_depth=3, random_state=SEED).fit(X, y)
        ens = EnsembleClassifier(models={"t": tree}, feature_names=["only_one"])
        imp = ens.get_feature_importance()
        assert "only_one" in imp
        assert "f1" in imp

    def test_dim_falls_back_when_no_feature_names(self) -> None:
        from malguard.ml.ensemble import EnsembleClassifier

        assert EnsembleClassifier().dim == 2568
        assert EnsembleClassifier(feature_names=["a", "b"]).dim == 2

    def test_add_model_renormalises(self) -> None:
        from sklearn.tree import DecisionTreeClassifier

        from malguard.ml.ensemble import EnsembleClassifier

        ens = EnsembleClassifier(models={"a": object()}, weights={"a": 1.0})
        ens.add_model("b", object(), weight=3.0)
        assert ens.weights["a"] == pytest.approx(0.25)
        assert ens.weights["b"] == pytest.approx(0.75)
        assert isinstance(ens, EnsembleClassifier)
        assert DecisionTreeClassifier is not None

    def test_fit_returns_self_and_delegates(self, data) -> None:
        from malguard.ml.ensemble import EnsembleClassifier

        X, y = data
        ens = EnsembleClassifier()
        assert ens.fit(X, y) is ens

    def test_all_zero_weights_leave_the_probabilities_at_zero(self) -> None:
        """A degenerate configuration must not divide by zero.

        ``_normalize_weights`` guards on ``total > 0``; with every weight at
        zero it leaves the map alone, so ``predict_proba`` returns the zero
        array it started from rather than NaNs.
        """

        class Noisy:
            def predict_proba(self, X):
                return np.ones((X.shape[0], 2))

        from malguard.ml.ensemble import EnsembleClassifier

        ens = EnsembleClassifier(models={"m": Noisy()}, weights={"m": 0.0})
        proba = ens.predict_proba(np.zeros((3, 2)))
        assert not np.isnan(proba).any()
        assert np.allclose(proba, 0.0)


# --------------------------------------------------------------------------
# Wrappers
# --------------------------------------------------------------------------


class TestXGBoostWrapper:
    def test_train_predict_and_roundtrip(self, data, tmp_path: Path) -> None:
        from malguard.ml.models.xgboost_model import XGBoostModel

        X, y = data
        m = XGBoostModel(n_estimators=10, max_depth=3, n_jobs=1)
        metrics = m.train(X, y)
        assert metrics["train_accuracy"] == pytest.approx(1.0, abs=0.05)
        assert "val_accuracy" not in metrics

        pred = m.predict(X)
        assert pred.shape == (X.shape[0],)

        proba = m.predict_proba(X)
        assert proba.shape == (X.shape[0], 2)
        assert np.allclose(proba.sum(axis=1), 1.0)

        path = tmp_path / "xgb.json"
        m.save(path)
        reloaded = XGBoostModel.load(path)
        assert np.array_equal(reloaded.predict(X), pred)

    def test_validation_metrics_are_reported(self, data) -> None:
        from malguard.ml.models.xgboost_model import XGBoostModel

        X, y = data
        metrics = XGBoostModel(n_estimators=10, max_depth=3, n_jobs=1).train(X, y, X, y)
        assert "train_accuracy" in metrics
        assert "val_accuracy" in metrics

    def test_feature_importance_is_empty_without_names(self, data) -> None:
        from malguard.ml.models.xgboost_model import XGBoostModel

        X, y = data
        m = XGBoostModel(n_estimators=5, max_depth=2, n_jobs=1)
        m.train(X, y)
        assert m.get_feature_importance() == {}


class TestLightGBMWrapper:
    def test_train_predict_and_roundtrip(self, data, tmp_path: Path) -> None:
        from malguard.ml.models.lightgbm_model import LightGBMModel

        X, y = data
        m = LightGBMModel(n_estimators=10, max_depth=3, n_jobs=1)
        metrics = m.train(X, y)
        assert "train_accuracy" in metrics
        assert m.predict(X).shape == (X.shape[0],)
        proba = m.predict_proba(X)
        assert proba.shape == (X.shape[0], 2)

        path = tmp_path / "lgbm.txt"
        m.save(path)
        reloaded = LightGBMModel.load(path)
        assert np.array_equal(reloaded.predict(X), m.predict(X))

    def test_predictions_are_plain_ints(self, data) -> None:
        """The wrapper narrows to integer labels for downstream consumers."""
        from malguard.ml.models.lightgbm_model import LightGBMModel

        X, y = data
        m = LightGBMModel(n_estimators=5, max_depth=2, n_jobs=1)
        m.train(X, y)
        pred = m.predict(X)
        assert pred.dtype.kind == "i"
        assert set(np.unique(pred)).issubset({0, 1})


class TestSklearnWrappers:
    def test_svm_train_predict_and_roundtrip(self, data, tmp_path: Path) -> None:
        from malguard.ml.models.svm_model import SVMModel

        X, y = data
        m = SVMModel()
        m.train(X, y)
        assert m.predict(X).shape == (X.shape[0],)
        proba = m.predict_proba(X)
        assert proba.shape == (X.shape[0], 2)
        assert np.allclose(proba.sum(axis=1), 1.0)

        path = tmp_path / "svm.joblib"
        m.save(path)
        reloaded = SVMModel.load(path)
        assert np.array_equal(reloaded.predict(X), m.predict(X))

    def test_logistic_regression_feature_importance_is_empty_without_names(
        self, data
    ) -> None:
        """The wrappers refuse to invent feature names.

        ``_feature_names`` is set from the feature schema at load time. With no
        names there is nothing to key the importances by, so the wrappers return
        an empty dict rather than positional ``f0..fN`` labels that would not
        match the real schema.
        """
        from malguard.ml.models.logistic_regression import LogisticRegressionModel

        X, y = data
        m = LogisticRegressionModel()
        m.train(X, y)
        assert m.get_feature_importance() == {}

    def test_logistic_regression_feature_importance_uses_named_features(
        self, data
    ) -> None:
        from malguard.ml.models.logistic_regression import LogisticRegressionModel

        X, y = data
        names = [f"f{i}" for i in range(X.shape[1])]
        m = LogisticRegressionModel()
        m.train(X, y)
        # train() does not take names; they are supplied from the feature
        # schema when the artefact is loaded, so the test sets the same field.
        m._feature_names = names
        imp = m.get_feature_importance()
        assert set(imp) == set(names)
        assert len(imp) == X.shape[1]

    def test_random_forest_feature_importance_is_non_negative(self, data) -> None:
        from malguard.ml.models.random_forest import RandomForestModel

        X, y = data
        names = [f"f{i}" for i in range(X.shape[1])]
        m = RandomForestModel(n_estimators=10, n_jobs=1)
        m.train(X, y)
        m._feature_names = names
        imp = m.get_feature_importance()
        assert len(imp) == X.shape[1]
        assert all(v >= 0 for v in imp.values())
        # importances are a distribution over the feature set
        assert sum(imp.values()) == pytest.approx(1.0, abs=1e-6)

    def test_random_forest_importance_is_empty_without_names(self, data) -> None:
        from malguard.ml.models.random_forest import RandomForestModel

        X, y = data
        m = RandomForestModel(n_estimators=5, n_jobs=1)
        m.train(X, y)
        assert m.get_feature_importance() == {}

    def test_random_forest_roundtrip(self, data, tmp_path: Path) -> None:
        from malguard.ml.models.random_forest import RandomForestModel

        X, y = data
        m = RandomForestModel(n_estimators=10, n_jobs=1)
        m.train(X, y)
        path = tmp_path / "rf.joblib"
        m.save(path)
        reloaded = RandomForestModel.load(path)
        assert np.array_equal(reloaded.predict(X), m.predict(X))
