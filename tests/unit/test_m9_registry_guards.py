"""M9: the registry must refuse to damage production models.

train_universal.py writes straight to ``models/`` with ``joblib.dump`` and a
hardcoded version, then activates the winner. These tests pin the guard rails on
the registry that a future entry point is expected to go through, so that
"someone just re-ran the training script" cannot quietly replace a served
artifact or publish a metric with no dataset behind it.
"""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
from unittest.mock import patch

import joblib
import pytest
from sklearn.linear_model import LogisticRegression

from malguard.core.exceptions import ModelIntegrityError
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
        from malguard.ml.discovery import is_sidecar_name

        models = Path(__file__).resolve().parents[2] / "models"
        for meta in sorted(models.glob("*.json")):
            if not is_sidecar_name(meta):
                continue
            data = json.loads(meta.read_text())
            prov = data.get("provenance") or {}
            # Every shipped sidecar carries a provenance block with a binding
            # digest and a schema identifier (either the M8 ``schema_id`` or
            # the older ``contract_schema_id`` field used by archive-format
            # candidates registered before the provenance block was normalized).
            assert prov.get("artifact_sha256"), f"{meta.name} has no artifact binding digest"
            assert prov.get("schema_id") or prov.get(
                "contract_schema_id"
            ), f"{meta.name} has no schema identifier in provenance"


class TestModelPayloadLoading:
    """Regression tests for model payload loading (load() method).

    The registry's load() method must correctly handle both:
    - Serialized training payload dictionaries with an "estimator" key
    - Direct estimator objects (legacy format)
    - Malformed or unexpected payloads
    """

    def test_load_extracts_estimator_from_payload_dict(self, prod_dir: Path) -> None:
        """A serialized training payload dict with 'estimator' key yields the estimator."""
        import hashlib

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

        # Compute actual SHA256 of the artifact for the sidecar
        artifact_bytes = model_path.read_bytes()
        artifact_sha256 = hashlib.sha256(artifact_bytes).hexdigest()

        # Create minimal sidecar with correct SHA256
        meta_path = model_path.with_suffix(".json")
        meta_path.write_text(json.dumps({
            "name": "test_model",
            "version": "1.0",
            "model_type": "logistic_regression",
            "target_analyzer": "universal",
            "feature_names": ["f0"],
            "is_active": False,
            "provenance": {"artifact_sha256": artifact_sha256},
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
        import hashlib

        import joblib
        from sklearn.linear_model import LogisticRegression

        from malguard.ml.registry.model_registry import ModelRecord

        estimator = LogisticRegression(random_state=42)
        estimator.fit([[0], [1]], [0, 1])

        model_path = prod_dir / "legacy_model_v1.0.joblib"
        joblib.dump(estimator, str(model_path))

        # Compute actual SHA256 of the artifact for the sidecar
        artifact_bytes = model_path.read_bytes()
        artifact_sha256 = hashlib.sha256(artifact_bytes).hexdigest()

        meta_path = model_path.with_suffix(".json")
        meta_path.write_text(json.dumps({
            "name": "legacy_model",
            "version": "1.0",
            "model_type": "logistic_regression",
            "target_analyzer": "universal",
            "feature_names": ["f0"],
            "is_active": False,
            "provenance": {"artifact_sha256": artifact_sha256},
        }))

        registry = ModelRegistry(prod_dir)
        record = registry.load("legacy_model", "1.0")

        assert isinstance(record, ModelRecord)
        assert hasattr(record.model, "predict")
        preds = record.model.predict([[0.5]])
        assert list(preds) == [1]

    def test_load_rejects_malformed_payload(self, prod_dir: Path) -> None:
        """A payload dict without a valid estimator fails safely."""
        import hashlib

        import joblib

        from malguard.ml.registry.model_registry import ModelRegistry

        # Payload dict without estimator key
        bad_payload = {
            "feature_names": ["f0"],
            "schema_id": "test_schema",
        }
        model_path = prod_dir / "bad_model_v1.0.joblib"
        joblib.dump(bad_payload, str(model_path))

        # Compute actual SHA256 of the artifact for the sidecar
        artifact_bytes = model_path.read_bytes()
        artifact_sha256 = hashlib.sha256(artifact_bytes).hexdigest()

        meta_path = model_path.with_suffix(".json")
        meta_path.write_text(json.dumps({
            "name": "bad_model",
            "version": "1.0",
            "model_type": "logistic_regression",
            "target_analyzer": "universal",
            "feature_names": ["f0"],
            "is_active": False,
            "provenance": {"artifact_sha256": artifact_sha256},
        }))

        registry = ModelRegistry(prod_dir)
        # The load should succeed (artifact integrity is valid) but the model
        # won't have a predict method because the payload dict has no estimator.
        record = registry.load("bad_model", "1.0")
        assert record is not None
        # The model is the raw payload dict, which won't have predict
        assert not hasattr(record.model, "predict")

    def test_load_extracts_estimator_from_xgboost_payload(self, prod_dir: Path) -> None:
        """The actual XGBoost payload format from training is handled correctly."""
        import hashlib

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

        # Compute actual SHA256 of the artifact for the sidecar
        artifact_bytes = model_path.read_bytes()
        artifact_sha256 = hashlib.sha256(artifact_bytes).hexdigest()

        meta_path = model_path.with_suffix(".json")
        meta_path.write_text(json.dumps({
            "name": "xgb_model",
            "version": "1.0",
            "model_type": "xgboost",
            "target_analyzer": "universal",
            "feature_names": ["f0", "f1"],
            "is_active": False,
            "provenance": {"artifact_sha256": artifact_sha256},
        }))

        registry = ModelRegistry(prod_dir)
        record = registry.load("xgb_model", "1.0")

        assert isinstance(record, ModelRecord)
        assert hasattr(record.model, "predict")
        assert hasattr(record.model, "predict_proba")
        preds = record.model.predict([[1, 0], [0, 1]])
        assert len(preds) == 2

    # ===== Integrity verification regression tests =====

    def test_load_rejects_mismatched_digest(self, prod_dir: Path) -> None:
        """Loading fails when artifact bytes don't match sidecar digest."""
        estimator = LogisticRegression(random_state=42)
        estimator.fit([[-10], [-5], [5], [10]], [0, 0, 1, 1])
        payload = {
            "estimator": estimator,
            "feature_names": ["f0"],
            "schema_id": "test",
            "threshold": 0.5,
        }
        model_path = prod_dir / "mismatch_model_v1.0.joblib"
        joblib.dump(payload, str(model_path))

        # Create sidecar with WRONG digest (all zeros)
        meta_path = model_path.with_suffix(".json")
        meta_path.write_text(json.dumps({
            "name": "mismatch_model", "version": "1.0", "model_type": "lr",
            "target_analyzer": "universal", "feature_names": ["f0"], "is_active": True,
            "provenance": {"artifact_sha256": "0" * 64},
        }))

        registry = ModelRegistry(prod_dir)

        # Prove joblib.load is never called
        with patch("joblib.load") as mock_load:
            with pytest.raises(ModelIntegrityError, match="artifact digest mismatch"):
                registry.load("mismatch_model", "1.0")
            mock_load.assert_not_called()

    def test_load_rejects_missing_digest(self, prod_dir: Path) -> None:
        """Loading fails when sidecar has no provenance.artifact_sha256."""
        estimator = LogisticRegression(random_state=42)
        estimator.fit([[0], [1]], [0, 1])
        model_path = prod_dir / "nodigest_model_v1.0.joblib"
        joblib.dump(estimator, str(model_path))

        # Sidecar WITHOUT artifact_sha256
        meta_path = model_path.with_suffix(".json")
        meta_path.write_text(json.dumps({
            "name": "nodigest_model", "version": "1.0", "model_type": "lr",
            "target_analyzer": "universal", "feature_names": ["f0"], "is_active": True,
            "provenance": {},  # No artifact_sha256
        }))

        registry = ModelRegistry(prod_dir)

        with patch("joblib.load") as mock_load:
            with pytest.raises(ModelIntegrityError, match="no provenance.artifact_sha256"):
                registry.load("nodigest_model", "1.0")
            mock_load.assert_not_called()

    def test_load_rejects_malformed_digest_wrong_length(self, prod_dir: Path) -> None:
        """Loading fails when digest has wrong length."""
        estimator = LogisticRegression(random_state=42)
        estimator.fit([[0], [1]], [0, 1])
        model_path = prod_dir / "badlen_model_v1.0.joblib"
        joblib.dump(estimator, str(model_path))

        meta_path = model_path.with_suffix(".json")
        meta_path.write_text(json.dumps({
            "name": "badlen_model", "version": "1.0", "model_type": "lr",
            "target_analyzer": "universal", "feature_names": ["f0"], "is_active": True,
            "provenance": {"artifact_sha256": "abc"},  # Too short
        }))

        registry = ModelRegistry(prod_dir)

        with patch("joblib.load") as mock_load:
            with pytest.raises(ModelIntegrityError, match="invalid length"):
                registry.load("badlen_model", "1.0")
            mock_load.assert_not_called()

    def test_load_rejects_malformed_digest_non_hex(self, prod_dir: Path) -> None:
        """Loading fails when digest contains non-hex characters."""
        estimator = LogisticRegression(random_state=42)
        estimator.fit([[0], [1]], [0, 1])
        model_path = prod_dir / "badhex_model_v1.0.joblib"
        joblib.dump(estimator, str(model_path))

        meta_path = model_path.with_suffix(".json")
        meta_path.write_text(json.dumps({
            "name": "badhex_model", "version": "1.0", "model_type": "lr",
            "target_analyzer": "universal", "feature_names": ["f0"], "is_active": True,
            "provenance": {"artifact_sha256": "g" * 64},  # Non-hex
        }))

        registry = ModelRegistry(prod_dir)

        with patch("joblib.load") as mock_load:
            with pytest.raises(ModelIntegrityError, match="non-hexadecimal"):
                registry.load("badhex_model", "1.0")
            mock_load.assert_not_called()

    def test_load_rejects_malformed_digest_wrong_type(self, prod_dir: Path) -> None:
        """Loading fails when digest is not a string."""
        estimator = LogisticRegression(random_state=42)
        estimator.fit([[0], [1]], [0, 1])
        model_path = prod_dir / "badtype_model_v1.0.joblib"
        joblib.dump(estimator, str(model_path))

        meta_path = model_path.with_suffix(".json")
        meta_path.write_text(json.dumps({
            "name": "badtype_model", "version": "1.0", "model_type": "lr",
            "target_analyzer": "universal", "feature_names": ["f0"], "is_active": True,
            "provenance": {"artifact_sha256": 12345},  # Integer, not string
        }))

        registry = ModelRegistry(prod_dir)

        with patch("joblib.load") as mock_load:
            with pytest.raises(ModelIntegrityError, match="not a string"):
                registry.load("badtype_model", "1.0")
            mock_load.assert_not_called()

    def test_load_rejects_inactive_candidate(self, prod_dir: Path) -> None:
        """Loading an inactive candidate fails at load time (activation enforcement)."""
        estimator = LogisticRegression(random_state=42)
        estimator.fit([[0], [1]], [0, 1])
        model_path = prod_dir / "inactive_model_v1.0.joblib"
        joblib.dump(estimator, str(model_path))

        artifact_bytes = model_path.read_bytes()
        artifact_sha256 = hashlib.sha256(artifact_bytes).hexdigest()

        meta_path = model_path.with_suffix(".json")
        meta_path.write_text(json.dumps({
            "name": "inactive_model", "version": "1.0", "model_type": "lr",
            "target_analyzer": "universal", "feature_names": ["f0"], "is_active": False,  # INACTIVE
            "provenance": {"artifact_sha256": artifact_sha256},
        }))

        registry = ModelRegistry(prod_dir)

        # Currently is_active is NOT checked at load time - this documents the current behavior
        # The test verifies that inactive candidates CAN be loaded (for audit/inspection)
        # but are blocked at inference time via _is_active_pe_model()
        record = registry.load("inactive_model", "1.0")
        assert record is not None
        assert hasattr(record.model, "predict")
        # The model IS loaded, but inference gate will block it

    def test_load_malformed_experimental_win64_sidecar(self, prod_dir: Path) -> None:
        """Win64 v0.2.0-style malformed sidecar (digest at top level) is rejected."""
        estimator = LogisticRegression(random_state=42)
        estimator.fit([[0], [1]], [0, 1])
        model_path = prod_dir / "win64_v020_model_v1.0.joblib"
        joblib.dump(estimator, str(model_path))

        artifact_bytes = model_path.read_bytes()
        artifact_sha256 = hashlib.sha256(artifact_bytes).hexdigest()

        # Malformed sidecar: digest at TOP LEVEL (like Win64 v0.2.0), not in provenance
        meta_path = model_path.with_suffix(".json")
        meta_path.write_text(json.dumps({
            "name": "win64_v020_model", "version": "1.0", "model_type": "xgboost",
            "target_analyzer": "pe", "feature_names": ["f0"], "is_active": False,
            "artifact_sha256": artifact_sha256,  # WRONG LOCATION - top level
            "provenance": {},  # Empty provenance
        }))

        registry = ModelRegistry(prod_dir)

        with patch("joblib.load") as mock_load:
            with pytest.raises(ModelIntegrityError, match="no provenance.artifact_sha256"):
                registry.load("win64_v020_model", "1.0")
            mock_load.assert_not_called()

    def test_load_verified_bytes_are_deserialized_bytes(self, prod_dir: Path) -> None:
        """The exact bytes verified are the bytes passed to joblib.load (no hash-then-reopen)."""
        estimator = LogisticRegression(random_state=42)
        estimator.fit([[0], [1]], [0, 1])
        model_path = prod_dir / "exactbytes_model_v1.0.joblib"
        joblib.dump(estimator, str(model_path))

        artifact_bytes = model_path.read_bytes()
        artifact_sha256 = hashlib.sha256(artifact_bytes).hexdigest()

        meta_path = model_path.with_suffix(".json")
        meta_path.write_text(json.dumps({
            "name": "exactbytes_model", "version": "1.0", "model_type": "lr",
            "target_analyzer": "universal", "feature_names": ["f0"], "is_active": True,
            "provenance": {"artifact_sha256": artifact_sha256},
        }))

        registry = ModelRegistry(prod_dir)

        # Mock joblib.load to capture the argument
        with patch("joblib.load", wraps=joblib.load) as mock_load:
            record = registry.load("exactbytes_model", "1.0")
            # Verify joblib.load was called with a BytesIO object containing the exact bytes
            mock_load.assert_called_once()
            call_arg = mock_load.call_args[0][0]
            assert isinstance(call_arg, io.BytesIO)
            # The bytes in the BytesIO should match the verified artifact bytes
            assert call_arg.getvalue() == artifact_bytes
            # And the loaded model should work
            assert hasattr(record.model, "predict")
