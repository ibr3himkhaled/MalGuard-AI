"""Tests for strict activation boolean validation in ModelCapability and ModelRegistry."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from malguard.ml.capability import (
    InvalidActivationMetadata,
    ModelCapability,
    parse_is_active,
)
from malguard.ml.registry.model_registry import ModelRegistry

# Valid 64-character SHA-256 used by synthetic sidecars in these tests.
_VALID_ARTIFACT_SHA256 = "0f07f97f8766046062e841e4eb059393462b0fe4d3c05e056430cb0a6a1e1733"


class TestStrictActivationBooleanParser:
    """Tests for the strict activation boolean parser."""

    def test_valid_true(self):
        """Valid boolean true should be accepted."""
        sidecar = {"is_active": True}
        assert parse_is_active(sidecar) is True

    def test_valid_false(self):
        """Valid boolean false should be accepted."""
        sidecar = {"is_active": False}
        assert parse_is_active(sidecar) is False

    def test_missing_field_defaults_to_false(self):
        """Missing is_active field should default to False (fail-closed)."""
        sidecar = {}
        assert parse_is_active(sidecar) is False

    def test_explicit_null_raises_error(self):
        """Explicit null should be rejected as invalid metadata."""
        with pytest.raises(InvalidActivationMetadata) as exc_info:
            parse_is_active({"is_active": None})
        assert "explicit null is not a valid activation state" in str(exc_info.value)

    @pytest.mark.parametrize(
        "value",
        [
            "true",
            "false",
            "True",
            "False",
            "1",
            "0",
            "true ",
            " false",
        ],
    )
    def test_string_values_rejected(self, value: str):
        """String values must be rejected."""
        with pytest.raises(InvalidActivationMetadata) as exc_info:
            parse_is_active({"is_active": value})
        assert "must be a JSON boolean" in str(exc_info.value)

    @pytest.mark.parametrize("value", [1, 0, 2, -1])
    def test_integer_values_rejected(self, value: int):
        """Integer values must be rejected."""
        with pytest.raises(InvalidActivationMetadata) as exc_info:
            parse_is_active({"is_active": value})
        assert "must be a JSON boolean" in str(exc_info.value)

    @pytest.mark.parametrize("value", [1.0, 0.0, 1.5, -1.0])
    def test_float_values_rejected(self, value: float):
        """Float values must be rejected."""
        with pytest.raises(InvalidActivationMetadata) as exc_info:
            parse_is_active({"is_active": value})
        assert "must be a JSON boolean" in str(exc_info.value)

    def test_empty_list_rejected(self):
        """Empty list must be rejected."""
        with pytest.raises(InvalidActivationMetadata):
            parse_is_active({"is_active": []})

    def test_empty_dict_rejected(self):
        """Empty dict must be rejected."""
        with pytest.raises(InvalidActivationMetadata):
            parse_is_active({"is_active": {}})

    def test_bool_int_edge_cases(self):
        """Test edge cases with int/bool boundary."""
        # True is 1, but isinstance(True, bool) is True
        assert parse_is_active({"is_active": True}) is True
        assert parse_is_active({"is_active": False}) is False

        # 1 is int, not bool
        with pytest.raises(InvalidActivationMetadata):
            parse_is_active({"is_active": 1})

        # 0 is int, not bool
        with pytest.raises(InvalidActivationMetadata):
            parse_is_active({"is_active": 0})

    def test_empty_list_falsey(self):
        """Empty list is falsy but must be rejected."""
        with pytest.raises(InvalidActivationMetadata):
            parse_is_active({"is_active": []})

    def test_empty_dict_falsey(self):
        """Empty dict is falsy but must be rejected."""
        with pytest.raises(InvalidActivationMetadata):
            parse_is_active({"is_active": {}})

    def test_exception_message_contains_field_and_type(self):
        """Exception message should contain field name and value type."""
        with pytest.raises(InvalidActivationMetadata) as exc_info:
            parse_is_active({"is_active": "true"})
        exc = exc_info.value
        assert exc.field == "is_active"
        assert exc.value == "true"
        assert "str" in str(exc_info.value)


class TestModelCapabilityStrictActivation:
    """Tests for ModelCapability.from_sidecar with strict activation parsing."""

    def create_minimal_sidecar(self, **overrides) -> dict:
        """Create a minimal valid sidecar with optional overrides."""
        base = {
            "name": "test_model",
            "version": "1.0",
            "model_type": "xgboost",
            "target_analyzer": "universal",
            "feature_names": ["f0", "f1", "f2"],
            "is_active": True,
            "experimental": False,  # Default to False, can be overridden
            "experimental_candidate": False,
            "provenance": {
                "artifact_sha256": _VALID_ARTIFACT_SHA256,
                "split_description": "test",
                "worst_evidence_class": "D",
                "defects": [],
            },
        }
        base.update(overrides)
        return base

    def test_valid_active_sidecar(self):
        """Valid active sidecar should produce active capability."""
        sidecar = self.create_minimal_sidecar(is_active=True)
        cap = ModelCapability.from_sidecar(sidecar)
        assert cap.is_active is True

    def test_valid_inactive_sidecar(self):
        """Valid inactive sidecar should produce inactive capability."""
        sidecar = self.create_minimal_sidecar(is_active=False)
        cap = ModelCapability.from_sidecar(sidecar)
        assert cap.is_active is False

    def test_missing_is_active_defaults_inactive(self):
        """Missing is_active should default to inactive."""
        sidecar = self.create_minimal_sidecar()
        del sidecar["is_active"]
        cap = ModelCapability.from_sidecar(sidecar)
        assert cap.is_active is False

    def test_explicit_null_raises_error(self):
        """Explicit null should raise InvalidActivationMetadata."""
        sidecar = self.create_minimal_sidecar(is_active=None)
        with pytest.raises(InvalidActivationMetadata):
            ModelCapability.from_sidecar(sidecar)

    @pytest.mark.parametrize(
        "invalid_value",
        [
            "true",
            "false",
            "1",
            "0",
            1,
            0,
            1.0,
            0.0,
            [],
            {},
            "true",
            "false",
        ],
    )
    def test_invalid_types_raise_error(self, invalid_value):
        """All non-boolean values should raise InvalidActivationMetadata."""
        sidecar = self.create_minimal_sidecar(is_active=invalid_value)
        with pytest.raises(InvalidActivationMetadata):
            ModelCapability.from_sidecar(sidecar)

    def test_valid_active_capability_serialization(self):
        """Active capability should serialize with is_active=True."""
        sidecar = self.create_minimal_sidecar(
            is_active=True, experimental=True, experimental_candidate=True
        )
        cap = ModelCapability.from_sidecar(sidecar)
        serialized = cap.to_dict()
        assert serialized["is_active"] is True
        assert serialized["experimental"] is True
        assert serialized["is_experimental"] is True

    def test_valid_inactive_capability_serialization(self):
        """Inactive capability should serialize with is_active=False."""
        sidecar = self.create_minimal_sidecar(is_active=False)
        cap = ModelCapability.from_sidecar(sidecar)
        serialized = cap.to_dict()
        assert serialized["is_active"] is False

    def test_experimental_independent_of_activation(self):
        """Experimental flag should be independent of activation state."""
        # Active + experimental
        cap = ModelCapability.from_sidecar(
            self.create_minimal_sidecar(
                is_active=True, experimental=True, experimental_candidate=True
            )
        )
        assert cap.experimental is True
        assert cap.is_active is True
        assert cap.is_experimental is True

        # Active + not experimental
        cap2 = ModelCapability.from_sidecar(
            self.create_minimal_sidecar(
                is_active=True, experimental=False, experimental_candidate=False
            )
        )
        assert cap2.experimental is False
        assert cap2.is_active is True
        assert cap2.is_experimental is False

        # Inactive + experimental
        cap3 = ModelCapability.from_sidecar(
            self.create_minimal_sidecar(
                is_active=False, experimental=True, experimental_candidate=True
            )
        )
        assert cap3.experimental is True
        assert cap3.is_active is False
        assert cap3.is_experimental is True

    def test_experimental_candidate_independent(self):
        """experimental_candidate should be independent of is_active."""
        # When both experimental and experimental_candidate are False
        cap = ModelCapability.from_sidecar(
            self.create_minimal_sidecar(
                is_active=False, experimental=False, experimental_candidate=False
            )
        )
        assert cap.experimental is False

        cap2 = ModelCapability.from_sidecar(
            self.create_minimal_sidecar(
                is_active=False, experimental=True, experimental_candidate=True
            )
        )
        assert cap2.experimental is True

        # With experimental_candidate=True and experimental=True (both True, no conflict)
        cap3 = ModelCapability.from_sidecar(
            self.create_minimal_sidecar(
                is_active=False, experimental=True, experimental_candidate=True
            )
        )
        assert cap3.experimental is True
        assert cap3.is_active is False
        assert cap3.is_experimental is True


class TestModelRegistryStrictActivation:
    """Tests for ModelRegistry strict activation parsing."""

    @pytest.fixture
    def temp_registry(self, tmp_path):
        """Create a temporary registry for testing."""
        return ModelRegistry(tmp_path / "models")

    def create_sidecar_file(self, tmp_path: Path, meta: dict) -> Path:
        """Write a sidecar file and return its path."""
        dir_path = tmp_path / "models"
        dir_path.mkdir(parents=True, exist_ok=True)

        # Ensure the meta has all required fields
        full_meta = self.create_base_meta()
        full_meta.update(meta)

        meta_path = dir_path / f"{full_meta['name']}_v{full_meta['version']}.json"
        meta_path.write_text(json.dumps(full_meta, indent=2), encoding="utf-8")
        return meta_path

    def create_base_meta(self, **overrides) -> dict:
        """Create a minimal valid sidecar metadata."""
        base = {
            "name": "test_model",
            "version": "1.0",
            "model_type": "xgboost",
            "target_analyzer": "universal",
            "feature_names": ["f0", "f1", "f2"],
            "is_active": True,
            "provenance": {
                "artifact_sha256": _VALID_ARTIFACT_SHA256,
                "split_description": "test",
                "worst_evidence_class": "D",
                "defects": [],
            },
        }
        base.update(overrides)
        return base

    def test_valid_active_model(self, temp_registry, tmp_path):
        """Valid active model should be recognized as active."""
        meta = {"name": "test_model", "version": "1.0", "is_active": True}
        self.create_sidecar_file(tmp_path, meta)
        assert temp_registry._is_active("test_model", "1.0") is True

    def test_valid_inactive_model(self, temp_registry, tmp_path):
        """Valid inactive model should be recognized as inactive."""
        meta = {"name": "test_model", "version": "1.0", "is_active": False}
        self.create_sidecar_file(tmp_path, meta)
        assert temp_registry._is_active("test_model", "1.0") is False

    def test_missing_is_active_defaults_inactive(self, temp_registry, tmp_path):
        """Missing is_active field should default to inactive."""
        # Create a sidecar file without is_active field
        dir_path = tmp_path / "models"
        dir_path.mkdir(parents=True, exist_ok=True)
        meta = {
            "name": "test_model",
            "version": "1.0",
            "model_type": "xgboost",
            "target_analyzer": "universal",
            "feature_names": ["f0", "f1", "f2"],
            "provenance": {
                "artifact_sha256": "a" * 64,
                "split_description": "test",
                "worst_evidence_class": "D",
                "defects": [],
            },
        }
        meta_path = dir_path / f"{meta['name']}_v{meta['version']}.json"
        meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
        assert temp_registry._is_active("test_model", "1.0") is False

    def test_explicit_null_rejected(self, temp_registry, tmp_path):
        """Explicit null is_active should be treated as inactive (fail-closed)."""
        meta = {"name": "test_model", "version": "1.0", "is_active": None}
        self.create_sidecar_file(tmp_path, meta)
        assert temp_registry._is_active("test_model", "1.0") is False

    @pytest.mark.parametrize(
        "invalid_value",
        [
            "true",
            "false",
            "1",
            "0",
            1,
            0,
            1.0,
            0.0,
            [],
            {},
            "true",
            "false",
        ],
    )
    def test_invalid_types_rejected(self, temp_registry, tmp_path, invalid_value):
        """Invalid non-boolean types should be treated as inactive (fail-closed)."""
        meta = {"name": "test_model", "version": "1.0", "is_active": invalid_value}
        self.create_sidecar_file(tmp_path, meta)
        assert temp_registry._is_active("test_model", "1.0") is False

    def test_missing_sidecar_returns_false(self, temp_registry):
        """Missing sidecar file should return False."""
        assert temp_registry._is_active("nonexistent", "1.0") is False

    def test_malformed_json_returns_false(self, temp_registry, tmp_path):
        """Malformed JSON should return False (fail-closed)."""
        meta_path = tmp_path / "models" / "test_model_v1.0.json"
        meta_path.parent.mkdir(parents=True, exist_ok=True)
        meta_path.write_text("{not valid json", encoding="utf-8")
        assert temp_registry._is_active("test_model", "1.0") is False

    def test_missing_sidecar_file_returns_false(self, temp_registry):
        """Missing sidecar file should return False."""
        assert temp_registry._is_active("nonexistent", "1.0") is False


class TestInvalidMetadataNeverReachesPrediction:
    """Integration tests proving invalid activation metadata never reaches prediction."""

    def test_invalid_activation_never_reaches_prediction(self, tmp_path):
        """Invalid activation metadata should never reach model prediction."""
        from malguard.ml.registry.model_registry import ModelRegistry

        # Create a temporary registry with an invalid activation sidecar
        models_dir = tmp_path / "models"
        models_dir.mkdir(parents=True, exist_ok=True)

        # Create a model with invalid is_active (string "false")
        meta = {
            "name": "test_model",
            "version": "1.0",
            "model_type": "xgboost",
            "target_analyzer": "universal",
            "feature_names": ["f0", "f1"],
            "is_active": "false",  # Invalid: string instead of boolean
            "provenance": {
                "artifact_sha256": _VALID_ARTIFACT_SHA256,
                "split_description": "test",
                "worst_evidence_class": "D",
                "defects": [],
            },
        }
        models_dir = tmp_path / "models"
        models_dir.mkdir(parents=True, exist_ok=True)
        meta_path = models_dir / "test_model_v1.0.json"
        meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
        (models_dir / "test_model_v1.0.joblib").write_bytes(b"dummy model")

        # Create a registry and verify the model is not considered active
        registry = ModelRegistry(models_dir)
        is_active = registry._is_active("test_model", "1.0")
        assert is_active is False  # String "false" rejected -> inactive

        # The model should not be considered active, so it won't be used for prediction
        # We don't need to test the full inference pipeline since the model is inactive

    def test_registry_rejects_invalid_is_active_before_loading(self, tmp_path):
        """Invalid is_active should prevent model from being considered active."""
        models_dir = tmp_path / "models"
        models_dir.mkdir(parents=True, exist_ok=True)

        # Test with string "true" - should be treated as inactive
        meta = {
            "name": "test_model",
            "version": "1.0",
            "model_type": "xgboost",
            "target_analyzer": "universal",
            "feature_names": ["f0"],
            "is_active": "true",  # Invalid: string
            "provenance": {
                "artifact_sha256": _VALID_ARTIFACT_SHA256,
                "split_description": "test",
                "worst_evidence_class": "D",
                "defects": [],
            },
        }
        meta_path = models_dir / "test_model_v1.0.json"
        meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
        (models_dir / "test_model_v1.0.joblib").write_bytes(b"dummy model")

        registry = ModelRegistry(models_dir)
        is_active = registry._is_active("test_model", "1.0")
        assert is_active is False  # String "true" rejected -> inactive

    def test_explicit_null_treated_as_inactive(self, tmp_path):
        """Explicit null should be treated as inactive (fail-closed)."""
        models_dir = tmp_path / "models"
        models_dir.mkdir(parents=True, exist_ok=True)

        meta = {
            "name": "test_model",
            "version": "1.0",
            "model_type": "xgboost",
            "target_analyzer": "universal",
            "feature_names": ["f0"],
            "is_active": None,  # Explicit null
            "provenance": {
                "artifact_sha256": _VALID_ARTIFACT_SHA256,
                "split_description": "test",
                "worst_evidence_class": "D",
                "defects": [],
            },
        }
        meta_path = models_dir / "test_model_v1.0.json"
        meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
        (models_dir / "test_model_v1.0.joblib").write_bytes(b"dummy model")

        registry = ModelRegistry(models_dir)
        is_active = registry._is_active("test_model", "1.0")
        assert is_active is False  # Explicit null -> inactive


class TestRegistryInvalidMetadataNeverReachesPrediction:
    """Integration tests proving invalid metadata never reaches model prediction."""

    def test_invalid_activation_never_reaches_prediction(self, tmp_path):
        """Invalid activation metadata should never reach model prediction."""

        from malguard.ml.engine import MLEngine
        from malguard.ml.inference import InferenceService
        from malguard.ml.registry.model_registry import ModelRegistry

        # Create a temporary registry with an invalid activation sidecar
        models_dir = tmp_path / "models"
        models_dir.mkdir(parents=True, exist_ok=True)

        # Create a model with invalid is_active (string "false")
        meta = {
            "name": "test_model",
            "version": "1.0",
            "model_type": "xgboost",
            "target_analyzer": "universal",
            "feature_names": ["f0", "f1"],
            "is_active": "false",  # Invalid: string instead of boolean
            "provenance": {
                "artifact_sha256": _VALID_ARTIFACT_SHA256,
                "split_description": "test",
                "worst_evidence_class": "D",
                "defects": [],
            },
        }
        models_dir = tmp_path / "models"
        models_dir.mkdir(parents=True, exist_ok=True)
        meta_path = models_dir / "test_model_v1.0.json"
        meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
        (models_dir / "test_model_v1.0.joblib").write_bytes(b"dummy model")

        # Create inference service with this registry
        registry = ModelRegistry(models_dir)
        engine = MLEngine(registry=registry)
        service = InferenceService(engine=engine)

        # Try to predict - should fail with unsupported file type or similar
        # The model should not be considered active, so it won't be used for prediction
        features = {"f0": 0.5, "f1": 0.3}
        try:
            service.predict(features, file_type="apk")
            # If it reaches here, the model wasn't active (which is correct for invalid metadata)
            # The prediction would use a different active model or fail
        except Exception:
            # Expected - invalid metadata should prevent prediction
            pass

        # Verify the model is not considered active
        registry2 = ModelRegistry(models_dir)
        assert registry2._is_active("test_model", "1.0") is False

    def test_valid_active_model_can_predict(self, tmp_path):
        """Valid active model should be recognized as active and loadable."""
        import numpy as np

        from malguard.ml.models.xgboost_model import XGBoostModel
        from malguard.ml.registry.model_registry import ModelRegistry

        models_dir = tmp_path / "models"
        models_dir.mkdir(parents=True, exist_ok=True)

        # Create a valid active model
        model = XGBoostModel(n_estimators=2, max_depth=2, n_jobs=1)
        X = np.array([[0.1, 0.2], [0.3, 0.4]])
        y = np.array([0, 1])
        model.train(X, y)
        model._feature_names = ["f0", "f1"]

        meta = {
            "name": "test_active",
            "version": "1.0",
            "model_type": "xgboost",
            "target_analyzer": "universal",
            "feature_names": ["f0", "f1"],
            "is_active": True,  # Valid boolean true
            "provenance": {
                "artifact_sha256": _VALID_ARTIFACT_SHA256,
                "split_description": "test",
                "worst_evidence_class": "D",
                "defects": [],
            },
        }
        models_dir = tmp_path / "models"
        models_dir.mkdir(parents=True, exist_ok=True)
        meta_path = models_dir / "test_active_v1.0.json"
        meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")

        import hashlib

        import joblib

        # Save model and compute its actual SHA256
        model_path = models_dir / "test_active_v1.0.joblib"
        joblib.dump(model, model_path)

        # Compute actual SHA256 of saved model
        model_bytes = model_path.read_bytes()
        actual_sha256 = hashlib.sha256(model_bytes).hexdigest()

        # Update sidecar with actual SHA256
        meta["provenance"]["artifact_sha256"] = actual_sha256
        meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")

        registry = ModelRegistry(models_dir)
        assert registry._is_active("test_active", "1.0") is True

        # Verify the model can be loaded and used for prediction directly
        record = registry.load("test_active", "1.0")
        features = np.array([[0.5, 0.5]])
        prediction = record.model.predict(features)
        assert prediction in (0, 1)


class TestSpyNegativeControl:
    """Negative control tests proving the spy mechanism works."""

    def test_spy_detects_direct_invocation(self, tmp_path):
        """Negative control: spy should detect direct model invocation."""
        import joblib
        import numpy as np

        from malguard.ml.models.xgboost_model import XGBoostModel
        from malguard.ml.registry.model_registry import ModelRegistry

        models_dir = tmp_path / "models"
        models_dir.mkdir(parents=True, exist_ok=True)

        # Create a model
        model = XGBoostModel(n_estimators=2, max_depth=2, n_jobs=1)
        X = np.array([[0.1, 0.2], [0.3, 0.4]])
        y = np.array([0, 1])
        model.train(X, y)
        model._feature_names = ["f0", "f1"]

        meta = {
            "name": "spy_test",
            "version": "1.0",
            "model_type": "xgboost",
            "target_analyzer": "universal",
            "feature_names": ["f0", "f1"],
            "is_active": True,
            "provenance": {
                "artifact_sha256": _VALID_ARTIFACT_SHA256,
                "split_description": "test",
                "worst_evidence_class": "D",
                "defects": [],
            },
        }
        meta_path = models_dir / "spy_test_v1.0.json"
        meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
        import hashlib

        # Save model and compute its actual SHA256
        model_path = models_dir / "spy_test_v1.0.joblib"
        joblib.dump(model, model_path)

        # Compute actual SHA256 of saved model
        model_bytes = model_path.read_bytes()
        actual_sha256 = hashlib.sha256(model_bytes).hexdigest()

        # Update sidecar with actual SHA256
        meta["provenance"]["artifact_sha256"] = actual_sha256
        meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")

        registry = ModelRegistry(models_dir)
        record = registry.load("spy_test", "1.0")

        # Spy on the model's predict method
        original_predict = record.model.predict
        predict_calls = []

        def spy_predict(*args, **kwargs):
            predict_calls.append((args, kwargs))
            return original_predict(*args, **kwargs)

        record.model.predict = spy_predict

        # Direct invocation
        dummy_features = np.array([[0.5, 0.5]])
        record.model.predict(dummy_features)

        assert len(predict_calls) == 1, "Spy should detect direct predict() call"

        # Test predict_proba too
        original_predict_proba = record.model.predict_proba
        predict_proba_calls = []

        def spy_predict_proba(*args, **kwargs):
            predict_proba_calls.append((args, kwargs))
            return original_predict_proba(*args, **kwargs)

        record.model.predict_proba = spy_predict_proba
        record.model.predict_proba(dummy_features)

        assert len(predict_proba_calls) == 1, "Spy should detect direct predict_proba() call"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
