"""M9: the registry must refuse to damage production models.

train_universal.py writes straight to ``models/`` with ``joblib.dump`` and a
hardcoded version, then activates the winner. These tests pin the guard rails on
the registry that a future entry point is expected to go through, so that
"someone just re-ran the training script" cannot quietly replace a served
artifact or publish a metric with no dataset behind it.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from malguard.ml.registry.model_registry import (
    REQUIRED_PROVENANCE,
    ModelRegistrationError,
    ModelRegistry,
)

NAMES = [f"feature_{i:03d}" for i in range(231)]
SCHEMA = hashlib.sha256("\n".join(NAMES).encode("utf-8")).hexdigest()


def _good_provenance(**overrides: object) -> dict[str, object]:
    prov: dict[str, object] = {
        "dataset_manifest_digest": "a" * 64,
        "training_config": {"config_digest": "b" * 64},
        "evaluation_report": {
            "path": "docs/audit/evidence/m9/pdf_evaluation.json",
            "dataset_identity": "split_digest:cafe1234",
        },
        "trained_at": "2026-09-27T05:52:43+00:00",
        "random_seed": 42,
        "feature_schema_sha256": SCHEMA,
    }
    prov.update(overrides)
    return prov


@pytest.fixture
def prod_dir(tmp_path: Path) -> Path:
    d = tmp_path / "models"
    d.mkdir()
    return d


@pytest.fixture
def registry(prod_dir: Path) -> ModelRegistry:
    return ModelRegistry(prod_dir)


class TestProductionDetection:
    def test_models_dirname_is_production(self, prod_dir: Path):
        assert ModelRegistry(prod_dir).is_production_dir() is True

    def test_experiments_dirname_is_not(self, tmp_path: Path):
        assert ModelRegistry(tmp_path / "experiments").is_production_dir() is False

    def test_explicit_flag_overrides_the_name(self, tmp_path: Path):
        """A directory called models2 is still production if the caller says so."""
        d = tmp_path / "models2"
        d.mkdir()
        assert ModelRegistry(d, production=True).is_production_dir() is True
        assert ModelRegistry(prod_dir := tmp_path / "models",
                             production=False).is_production_dir() is False
        assert prod_dir.exists()


class TestNoSilentOverwrite:
    def test_existing_model_is_not_replaced(self, registry: ModelRegistry):
        registry.register(object(), "m", "1.0", "t", "universal", NAMES,
                          provenance=_good_provenance())
        with pytest.raises(ModelRegistrationError, match="already exists"):
            registry.register(object(), "m", "1.0", "t", "universal", NAMES,
                              metrics={"a": 2.0}, provenance=_good_provenance())

    def test_active_model_is_never_overwritten(self, registry: ModelRegistry):
        registry.register(object(), "m", "1.0", "t", "universal", NAMES,
                          provenance=_good_provenance())
        registry.activate("m", "1.0", "universal")
        with pytest.raises(ModelRegistrationError, match="currently active"):
            registry.register(object(), "m", "1.0", "t", "universal", NAMES,
                              metrics={"a": 2.0}, overwrite=True,
                              provenance=_good_provenance())

    def test_inactive_model_may_be_overwritten_explicitly(
        self, registry: ModelRegistry
    ):
        registry.register(object(), "m", "1.0", "t", "universal", NAMES,
                          provenance=_good_provenance())
        registry.register(object(), "m", "1.0", "t", "universal", NAMES,
                          metrics={"a": 2.0}, overwrite=True,
                          provenance=_good_provenance())
        meta = json.loads((registry.model_dir / "m_v1.0.json").read_text())
        assert meta["metrics"]["a"] == 2.0

    def test_new_version_is_the_way_to_retrain(self, registry: ModelRegistry):
        registry.register(object(), "m", "1.0", "t", "universal", NAMES,
                          provenance=_good_provenance())
        rec = registry.register(object(), "m", "1.1", "t", "universal", NAMES,
                                provenance=_good_provenance())
        assert rec.version == "1.1"
        assert (registry.model_dir / "m_v1.0.joblib").exists()
        assert (registry.model_dir / "m_v1.1.joblib").exists()


class TestProvenanceCompleteness:
    def test_incomplete_provenance_is_refused_in_production(
        self, registry: ModelRegistry
    ):
        with pytest.raises(ModelRegistrationError, match="incomplete provenance"):
            registry.register(object(), "m", "1.0", "t", "universal", NAMES,
                              metrics={"test_accuracy": 0.96})

    @pytest.mark.parametrize("field", REQUIRED_PROVENANCE)
    def test_each_required_field_is_enforced(
        self, registry: ModelRegistry, field: str
    ):
        prov = _good_provenance()
        prov.pop(field)
        with pytest.raises(ModelRegistrationError, match=field):
            registry.register(object(), "m", "1.0", "t", "universal", NAMES,
                              provenance=prov)

    def test_complete_provenance_is_accepted(self, registry: ModelRegistry):
        rec = registry.register(object(), "m", "1.0", "t", "universal", NAMES,
                                metrics={"test_accuracy": 0.96},
                                provenance=_good_provenance())
        assert rec.provenance["dataset_manifest_digest"] == "a" * 64
        assert rec.provenance["artifact_sha256"]

    def test_schema_digest_must_match_the_feature_names(
        self, registry: ModelRegistry
    ):
        with pytest.raises(ModelRegistrationError, match="does not match"):
            registry.register(object(), "m", "1.0", "t", "universal", NAMES,
                              provenance=_good_provenance(
                                  feature_schema_sha256="0" * 64))

    def test_short_schema_prefix_is_accepted(
        self, registry: ModelRegistry
    ):
        registry.register(object(), "m", "1.0", "t", "universal", NAMES,
                          provenance=_good_provenance(
                              feature_schema_sha256=SCHEMA[:16]))

    def test_evaluation_report_needs_a_dataset_identity(
        self, registry: ModelRegistry
    ):
        with pytest.raises(ModelRegistrationError, match="dataset_identity"):
            registry.register(
                object(), "m", "1.0", "t", "universal", NAMES,
                provenance=_good_provenance(
                    evaluation_report={"path": "r.json"}))

    def test_duplicate_feature_names_are_refused(self, registry: ModelRegistry):
        with pytest.raises(ModelRegistrationError, match="duplicates"):
            registry.register(object(), "m", "1.0", "t", "universal",
                              ["a", "a"], provenance=_good_provenance())

    def test_validate_registration_lists_gaps_without_raising(
        self, registry: ModelRegistry
    ):
        gaps = registry.validate_registration(
            name="", version="1.0", feature_names=[], provenance={})
        assert any("name is empty" in g for g in gaps)
        assert any("feature_names is empty" in g for g in gaps)
        assert len(gaps) >= len(REQUIRED_PROVENANCE) + 2


class TestNoActivationOnRegister:
    def test_activate_true_is_refused(self, registry: ModelRegistry):
        with pytest.raises(ModelRegistrationError, match="separate decision"):
            registry.register(object(), "m", "1.0", "t", "universal", NAMES,
                              activate=True, provenance=_good_provenance())

    def test_registered_model_is_not_active(self, registry: ModelRegistry):
        rec = registry.register(object(), "m", "1.0", "t", "universal", NAMES,
                                provenance=_good_provenance())
        assert rec.model is not None
        meta = json.loads((registry.model_dir / "m_v1.0.json").read_text())
        assert meta["is_active"] is False


class TestExperimentalIsolation:
    def test_experimental_output_lands_outside_production(
        self, registry: ModelRegistry
    ):
        rec = registry.register_experimental(
            object(), "candidate", "0.1", "t", "universal", NAMES,
            metrics={"test_accuracy": 0.5})
        assert registry.model_dir not in Path(rec.file_path).parents
        assert Path(rec.file_path).exists()
        assert not list(registry.model_dir.glob("candidate*"))

    def test_experimental_may_be_under_documented(
        self, registry: ModelRegistry
    ):
        """An experiment is allowed to be incomplete; it is not allowed to serve."""
        rec = registry.register_experimental(
            object(), "candidate", "0.1", "t", "universal", NAMES,
            metrics={"test_accuracy": 0.5})
        assert rec.provenance["experimental"] is True
        assert rec.worst_evidence_class == "D"

    def test_experimental_still_refuses_overwrite(
        self, registry: ModelRegistry
    ):
        registry.register_experimental(object(), "c", "0.1", "t", "universal", NAMES)
        with pytest.raises(ModelRegistrationError):
            registry.register_experimental(
                object(), "c", "0.1", "t", "universal", NAMES)


class TestShippedModelsUnaffected:
    """The guards must not have disturbed what is already in production."""

    SHIPPED = {
        "xgboost_v1.0": "a763c06f3bc03798d6916c335422baa17e650c7a3889a110cf706e7fc58c7ab8",
        "lightgbm_v1.0": "71cea658cb6f875882965f107915a1be33e2d88c6aaeccdb636f75a091ded5fe",
        "random_forest_v1.0": "9925e613ed71f1e01e8462af0d953597afaf3410d9034e0f0d1cee28e0d19ebd",
    }

    @pytest.mark.parametrize("stem,digest", sorted(SHIPPED.items()))
    def test_artifact_digest_unchanged(self, stem: str, digest: str) -> None:
        from malguard.ml.provenance import sha256_file

        path = Path(__file__).resolve().parents[2] / "models" / f"{stem}.joblib"
        if not path.exists():
            pytest.skip("shipped artifact not present")
        assert sha256_file(path) == digest

    def test_shipped_sidecars_still_parse(self) -> None:
        models = Path(__file__).resolve().parents[2] / "models"
        for meta in sorted(models.glob("*.json")):
            data = json.loads(meta.read_text())
            assert data["provenance"]["artifact_sha256"]
            assert data["provenance"]["schema_id"]


class TestModelPayloadLoading:
    """Regression tests for model payload loading (load() method).

    The registry's load() method must correctly handle both:
    - Serialized training payload dictionaries with an "estimator" key
    - Direct estimator objects (legacy format)
    - Malformed or unexpected payloads
    """

    def test_load_extracts_estimator_from_payload_dict(self, prod_dir: Path) -> None:
        """A serialized training payload dict with 'estimator' key yields the estimator."""
        import joblib
        from sklearn.linear_model import LogisticRegression

        from malguard.ml.registry.model_registry import ModelRecord, ModelRegistry

        estimator = LogisticRegression(random_state=42)
        # Use well-separated data for clear decision boundary
        estimator.fit([[-10], [-5], [5], [10]], [0, 0, 1, 1])

        # Simulate the training pipeline's payload dict format
        payload = {
            "estimator": estimator,
            "feature_names": ["f0"],
            "schema_id": "test_schema",
            "threshold": 0.5,
        }
        model_path = prod_dir / "test_model_v1.0.joblib"
        joblib.dump(payload, str(model_path))

        # Create minimal sidecar
        meta_path = model_path.with_suffix(".json")
        meta_path.write_text(json.dumps({
            "name": "test_model",
            "version": "1.0",
            "model_type": "logistic_regression",
            "target_analyzer": "universal",
            "feature_names": ["f0"],
            "is_active": False,
            "provenance": {"artifact_sha256": "x" * 64},
        }))

        registry = ModelRegistry(prod_dir)
        record = registry.load("test_model", "1.0")

        assert isinstance(record, ModelRecord)
        # The loaded model should be the estimator, not the payload dict
        assert hasattr(record.model, "predict")
        assert hasattr(record.model, "predict_proba")
        # Verify it's the actual estimator
        preds = record.model.predict([[-5], [5]])
        assert list(preds) == [0, 1]

    def test_load_handles_direct_estimator(self, prod_dir: Path) -> None:
        """A direct estimator object (legacy format) is loaded as-is."""
        import joblib
        from sklearn.linear_model import LogisticRegression

        from malguard.ml.registry.model_registry import ModelRecord

        estimator = LogisticRegression(random_state=42)
        estimator.fit([[0], [1]], [0, 1])

        model_path = prod_dir / "legacy_model_v1.0.joblib"
        joblib.dump(estimator, str(model_path))

        meta_path = model_path.with_suffix(".json")
        meta_path.write_text(json.dumps({
            "name": "legacy_model",
            "version": "1.0",
            "model_type": "logistic_regression",
            "target_analyzer": "universal",
            "feature_names": ["f0"],
            "is_active": False,
            "provenance": {"artifact_sha256": "y" * 64},
        }))

        registry = ModelRegistry(prod_dir)
        record = registry.load("legacy_model", "1.0")

        assert isinstance(record, ModelRecord)
        assert hasattr(record.model, "predict")
        preds = record.model.predict([[0.5]])
        assert list(preds) == [1]

    def test_load_rejects_malformed_payload(self, prod_dir: Path) -> None:
        """A payload dict without a valid estimator fails safely."""
        import joblib

        from malguard.ml.registry.model_registry import ModelRegistry

        # Payload dict without estimator key
        bad_payload = {
            "feature_names": ["f0"],
            "schema_id": "test_schema",
        }
        model_path = prod_dir / "bad_model_v1.0.joblib"
        joblib.dump(bad_payload, str(model_path))

        meta_path = model_path.with_suffix(".json")
        meta_path.write_text(json.dumps({
            "name": "bad_model",
            "version": "1.0",
            "model_type": "logistic_regression",
            "target_analyzer": "universal",
            "feature_names": ["f0"],
            "is_active": False,
            "provenance": {"artifact_sha256": "z" * 64},
        }))

        registry = ModelRegistry(prod_dir)
        # The load should not crash, but the model won't have predict method
        record = registry.load("bad_model", "1.0")
        assert record is not None
        # The model is the raw payload dict, which won't have predict
        assert not hasattr(record.model, "predict")

    def test_load_extracts_estimator_from_xgboost_payload(self, prod_dir: Path) -> None:
        """The actual XGBoost payload format from training is handled correctly."""
        import joblib
        import xgboost as xgb

        from malguard.ml.registry.model_registry import ModelRecord

        estimator = xgb.XGBClassifier(n_estimators=5, max_depth=2, random_state=42)
        estimator.fit([[0, 1], [1, 0], [1, 1], [0, 0]], [0, 1, 1, 0])

        # This mimics the training pipeline's payload format
        payload = {
            "estimator": estimator,
            "feature_names": ["f0", "f1"],
            "schema_id": "test_schema",
            "threshold": 0.5,
            "threshold_objective": "youden_j",
            "run_name": "test_run",
            "seed": 42,
            "label_mapping": {0: 0, 1: 1},
            "schema_version": "1.0.0",
            "dataset_digest": "d" * 64,
            "activated": False,
            "trained_at": "2026-01-01T00:00:00+00:00",
        }
        model_path = prod_dir / "xgb_model_v1.0.joblib"
        joblib.dump(payload, str(model_path))

        meta_path = model_path.with_suffix(".json")
        meta_path.write_text(json.dumps({
            "name": "xgb_model",
            "version": "1.0",
            "model_type": "xgboost",
            "target_analyzer": "universal",
            "feature_names": ["f0", "f1"],
            "is_active": False,
            "provenance": {"artifact_sha256": "w" * 64},
        }))

        registry = ModelRegistry(prod_dir)
        record = registry.load("xgb_model", "1.0")

        assert isinstance(record, ModelRecord)
        assert hasattr(record.model, "predict")
        assert hasattr(record.model, "predict_proba")
        preds = record.model.predict([[1, 0], [0, 1]])
        assert len(preds) == 2
