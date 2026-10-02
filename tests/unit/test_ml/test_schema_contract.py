from __future__ import annotations

import numpy as np
import pytest

from malguard.ml.engine import MLEngine
from malguard.ml.schema import FeatureSchemaMismatch, check_feature_schema
from malguard.ml.universal_schema import (
    FEATURE_NAMES,
    OPTIONAL_KEYS,
    REQUIRED_KEYS,
    UNIVERSAL_SCHEMA,
)


class _FakeUniversalModel:
    """A model that claims the universal contract, with a configurable layout."""

    name = "fake-universal"
    version = "9.9"
    target_analyzer = "universal"

    def __init__(self, feature_names: list[str] | None = None) -> None:
        self.feature_names = list(feature_names or FEATURE_NAMES)
        self.predict_calls = 0
        self.last_vector = None

    def predict(self, vector):
        self.predict_calls += 1
        self.last_vector = vector
        return np.array([1])

    def predict_proba(self, vector):
        return np.array([[0.2, 0.8]])

    def get_feature_importance(self):
        return {}


class _FakeRegistry:
    def __init__(self, model: _FakeUniversalModel | None) -> None:
        self._model = model

    def get_active_for_analyzer(self, target_analyzer: str):
        return self._model

    def load(self, model_name: str, model_version: str):
        return self._model


def _complete_features(value: float = 1.0) -> dict[str, float]:
    return {name: value for name in FEATURE_NAMES}


def _engine(model: _FakeUniversalModel) -> MLEngine:
    return MLEngine(registry=_FakeRegistry(model))


class TestSchemaContractEnforcement:
    def test_complete_vector_is_accepted(self) -> None:
        model = _FakeUniversalModel()
        result = _engine(model).predict(_complete_features(), target_analyzer="universal")

        assert model.predict_calls == 1
        assert model.last_vector.shape == (1, len(FEATURE_NAMES))
        assert result.schema_id == UNIVERSAL_SCHEMA.schema_id
        assert result.feature_schema_id == UNIVERSAL_SCHEMA.names_id

    def test_vector_is_built_in_contract_order(self) -> None:
        model = _FakeUniversalModel()
        shuffled = {name: float(FEATURE_NAMES.index(name)) for name in FEATURE_NAMES}
        reversed_keys = dict(reversed(list(shuffled.items())))
        _engine(model).predict(reversed_keys, target_analyzer="universal")

        assert list(model.last_vector[0]) == [float(i) for i in range(len(FEATURE_NAMES))]

    def test_missing_optional_key_is_zero_filled_like_training(self) -> None:
        optional_key = next(name for name in OPTIONAL_KEYS)

        features = _complete_features()
        del features[optional_key]

        model = _FakeUniversalModel()
        _engine(model).predict(features, target_analyzer="universal")

        assert model.predict_calls == 1
        index = FEATURE_NAMES.index(optional_key)
        assert model.last_vector[0][index] == 0.0

    def test_missing_required_key_is_rejected(self) -> None:
        features = _complete_features()
        del features[next(iter(REQUIRED_KEYS))]

        model = _FakeUniversalModel()
        with pytest.raises(FeatureSchemaMismatch) as excinfo:
            _engine(model).predict(features, target_analyzer="universal")

        assert "feature schema mismatch" in str(excinfo.value)
        assert model.predict_calls == 0

    def test_non_numeric_required_value_is_rejected(self) -> None:
        features = _complete_features()
        key = next(iter(REQUIRED_KEYS))
        features[key] = "not-a-number"

        model = _FakeUniversalModel()
        with pytest.raises(FeatureSchemaMismatch):
            _engine(model).predict(features, target_analyzer="universal")

        assert model.predict_calls == 0

    def test_reordered_model_feature_list_is_refused(self) -> None:
        """C1 regression: a reordered list silently permutes every feature."""
        model = _FakeUniversalModel(list(reversed(FEATURE_NAMES)))

        with pytest.raises(FeatureSchemaMismatch) as excinfo:
            _engine(model).predict(_complete_features(), target_analyzer="universal")

        message = str(excinfo.value)
        assert "contract order" in message
        assert UNIVERSAL_SCHEMA.schema_id in message
        assert model.predict_calls == 0

    def test_renamed_model_feature_list_is_refused(self) -> None:
        renamed = list(FEATURE_NAMES)
        renamed[0] = renamed[0] + "_v2"
        model = _FakeUniversalModel(renamed)

        with pytest.raises(FeatureSchemaMismatch):
            _engine(model).predict(_complete_features(), target_analyzer="universal")

        assert model.predict_calls == 0

    def test_truncated_model_feature_list_is_refused(self) -> None:
        model = _FakeUniversalModel(list(FEATURE_NAMES)[:10])

        with pytest.raises(FeatureSchemaMismatch):
            _engine(model).predict(_complete_features(), target_analyzer="universal")

        assert model.predict_calls == 0


class TestCompatibilityReport:
    def test_report_lists_zero_filled_keys_without_failing(self) -> None:
        optional_key = next(name for name in OPTIONAL_KEYS)
        features = _complete_features()
        del features[optional_key]

        report = check_feature_schema(
            features,
            list(FEATURE_NAMES),
            model_label="universal",
            required_names=REQUIRED_KEYS,
        )

        assert report.compatible is True
        assert report.zero_filled == (optional_key,)
        assert report.missing == ()

    def test_report_lists_missing_required_keys(self) -> None:
        required_key = next(iter(REQUIRED_KEYS))
        features = _complete_features()
        del features[required_key]

        report = check_feature_schema(
            features,
            list(FEATURE_NAMES),
            model_label="universal",
            required_names=REQUIRED_KEYS,
        )

        assert report.compatible is False
        assert report.missing == (required_key,)
        assert "feature schema mismatch" in report.describe()

    def test_strict_mode_still_requires_full_coverage(self) -> None:
        features = _complete_features()
        del features[next(name for name in OPTIONAL_KEYS)]

        report = check_feature_schema(features, list(FEATURE_NAMES), "universal")

        assert report.compatible is False
        assert report.coverage < 1.0
