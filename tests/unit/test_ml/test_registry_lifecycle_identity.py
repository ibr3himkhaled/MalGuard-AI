"""Exact model identity, truthful activation, and safe persistence.

Every test writes only into ``tmp_path``. The reviewed Win64 candidate is copied,
never modified, and the production lifecycle is never exercised here.
"""

from __future__ import annotations


from tests.conftest import requires_model_artifacts

pytestmark = requires_model_artifacts

import json
from pathlib import Path

import pytest

from malguard.core.exceptions import ModelIntegrityError
from malguard.ml.registry.model_registry import (
    ModelIdentity,
    ModelIdentityMismatchError,
    ModelNotFoundError,
    ModelPathError,
    ModelRegistry,
)
from tests.model_lifecycle_fixtures import (
    WIN64_ARTIFACT_SHA256,
    WIN64_CONTRACT_SCHEMA_ID,
    WIN64_FEATURE_COUNT,
    WIN64_NAME,
    WIN64_SCHEMA_ID,
    WIN64_VERSION,
    build_isolated_deployment,
    copy_reviewed_candidate,
    read_sidecar,
    register_synthetic,
    sha256,
)


def _exact_reviewed_identity(**overrides: object) -> ModelIdentity:
    values: dict[str, object] = {
        "name": WIN64_NAME,
        "version": WIN64_VERSION,
        "target_analyzer": "win64",
        "artifact_sha256": WIN64_ARTIFACT_SHA256,
        "schema_id": WIN64_SCHEMA_ID,
        "contract_schema_id": WIN64_CONTRACT_SCHEMA_ID,
        "feature_count": WIN64_FEATURE_COUNT,
        "supported_pe_subtypes": ("win64",),
    }
    values.update(overrides)
    return ModelIdentity(**values)  # type: ignore[arg-type]


class TestExactCandidateIdentity:
    def test_reviewed_candidate_matches_every_asserted_field(self, tmp_path: Path):
        deployment = build_isolated_deployment(tmp_path)
        registry = deployment["experimental"]
        assert isinstance(registry, ModelRegistry)

        inspection = registry.inspect_exact(_exact_reviewed_identity())

        assert inspection["found"] is True
        assert inspection["identity_matches"] is True
        assert inspection["mismatches"] == []
        assert inspection["eligible"] is True
        assert inspection["feature_count"] == WIN64_FEATURE_COUNT
        assert inspection["schema_id"] == WIN64_SCHEMA_ID
        assert inspection["contract_schema_id"] == WIN64_CONTRACT_SCHEMA_ID
        assert inspection["artifact_bound"] is True
        assert inspection["experimental"] is True
        assert inspection["experimental_candidate"] is True
        assert inspection["is_active"] is False
        assert inspection["registry_kind"] == "experimental"
        assert inspection["identity"]["artifact_sha256"] == WIN64_ARTIFACT_SHA256
        assert inspection["identity"]["supported_pe_subtypes"] == ["win64"]

    def test_a_pe_analyzer_request_does_not_match_win64(self, tmp_path: Path):
        deployment = build_isolated_deployment(tmp_path)
        registry = deployment["experimental"]
        assert isinstance(registry, ModelRegistry)

        inspection = registry.inspect_exact(
            _exact_reviewed_identity(target_analyzer="pe")
        )

        assert inspection["identity_matches"] is False
        assert any("target_analyzer" in reason for reason in inspection["mismatches"])

    def test_a_wrong_artifact_digest_is_a_mismatch_not_a_hint(self, tmp_path: Path):
        deployment = build_isolated_deployment(tmp_path)
        registry = deployment["experimental"]
        assert isinstance(registry, ModelRegistry)

        inspection = registry.inspect_exact(
            _exact_reviewed_identity(artifact_sha256="0" * 64)
        )

        assert inspection["identity_matches"] is False
        assert any("artifact digest" in reason for reason in inspection["mismatches"])
        assert inspection["artifact_bound"] is True

    def test_a_wrong_contract_schema_id_is_a_mismatch(self, tmp_path: Path):
        deployment = build_isolated_deployment(tmp_path)
        registry = deployment["experimental"]
        assert isinstance(registry, ModelRegistry)

        inspection = registry.inspect_exact(
            _exact_reviewed_identity(contract_schema_id="0" * 16)
        )

        assert inspection["identity_matches"] is False
        assert any(
            "contract schema id" in reason for reason in inspection["mismatches"]
        )

    def test_a_requested_feature_count_must_agree(self, tmp_path: Path):
        deployment = build_isolated_deployment(tmp_path)
        registry = deployment["experimental"]
        assert isinstance(registry, ModelRegistry)

        inspection = registry.inspect_exact(
            _exact_reviewed_identity(feature_count=373)
        )

        assert inspection["identity_matches"] is False
        assert any("feature count" in reason for reason in inspection["mismatches"])

    def test_unknown_version_is_not_found_and_not_substituted(self, tmp_path: Path):
        deployment = build_isolated_deployment(tmp_path)
        registry = deployment["experimental"]
        assert isinstance(registry, ModelRegistry)

        with pytest.raises(ModelNotFoundError):
            registry.inspect_exact(_exact_reviewed_identity(version="9.9.9"))

        # Asking for 0.1.0 with the reviewed candidate's digest must not fall back
        # to the reviewed candidate; it is the legacy artifact and the digest is
        # the evidence of the difference.
        inspection = registry.inspect_exact(
            _exact_reviewed_identity(version="0.1.0")
        )
        assert inspection["identity_matches"] is False
        assert inspection["identity"]["version"] == "0.1.0"

    def test_incompatible_v2_reports_its_integrity_failure(self, tmp_path: Path):
        deployment = build_isolated_deployment(tmp_path)
        registry = deployment["experimental"]
        assert isinstance(registry, ModelRegistry)

        with pytest.raises(ModelIdentityMismatchError) as refusal:
            registry.activate_exact(_exact_reviewed_identity(version="0.2.0"))

        assert any("artifact digest" in reason for reason in refusal.value.detail.split("; "))

        # ``register`` caches the loaded record, and the fixture tampered with the
        # sidecar *after* registration. Refresh is the documented way to drop that
        # cache; without it, ``load`` would return the pre-tamper object and the
        # integrity failure would be invisible until a restart.
        registry.refresh()
        with pytest.raises(ModelIntegrityError):
            registry.load(WIN64_NAME, "0.2.0")

    def test_path_traversal_is_refused(self, tmp_path: Path):
        deployment = build_isolated_deployment(tmp_path)
        registry = deployment["experimental"]
        assert isinstance(registry, ModelRegistry)

        with pytest.raises(ModelPathError):
            registry.inspect_exact(
                ModelIdentity(name="../win64_candidate", version=WIN64_VERSION)
            )
        with pytest.raises(ModelPathError):
            registry.inspect_exact(ModelIdentity(name=WIN64_NAME, version="0.3.0/../x"))


class TestTruthfulActivation:
    def _staged_models(self, tmp_path: Path) -> tuple[ModelRegistry, Path]:
        models = tmp_path / "models"
        models.mkdir()
        copy_reviewed_candidate(models)
        registry = ModelRegistry(models, production=True)
        return registry, models / f"{WIN64_NAME}_v{WIN64_VERSION}.json"

    def test_incorrect_analyzer_returns_false_and_changes_nothing(self, tmp_path: Path):
        registry, sidecar = self._staged_models(tmp_path)
        before = sidecar.read_bytes()

        assert registry.activate(WIN64_NAME, WIN64_VERSION, "pe") is False

        assert sidecar.read_bytes() == before
        assert read_sidecar(sidecar)["is_active"] is False
        assert registry.get_active_name("pe") is None
        assert registry.get_active_name("win64") is None

    def test_incorrect_hash_is_refused_and_changes_nothing(self, tmp_path: Path):
        registry, sidecar = self._staged_models(tmp_path)
        before = sidecar.read_bytes()

        with pytest.raises(ModelIdentityMismatchError):
            registry.activate_exact(
                _exact_reviewed_identity(artifact_sha256="f" * 64)
            )

        assert sidecar.read_bytes() == before

    def test_success_is_read_back_and_idempotent(self, tmp_path: Path):
        registry, sidecar = self._staged_models(tmp_path)
        original = read_sidecar(sidecar)

        first = registry.activate_exact(_exact_reviewed_identity())

        assert first.ok is True
        assert first.status == "activated"
        assert first.previous_active is False
        assert read_sidecar(sidecar)["is_active"] is True
        # Activation must not relax the experimental gate or any other field.
        assert read_sidecar(sidecar)["experimental"] is True
        assert read_sidecar(sidecar)["experimental_candidate"] is True
        changed = read_sidecar(sidecar)
        for key, value in original.items():
            if key == "is_active":
                continue
            assert changed[key] == value

        second = registry.activate_exact(_exact_reviewed_identity())

        assert second.ok is True
        assert second.status == "already_active"
        assert second.previous_active is True
        assert read_sidecar(sidecar)["is_active"] is True

    def test_missing_activation_field_reads_inactive(self, tmp_path: Path):
        models = tmp_path / "models"
        models.mkdir()
        registry = ModelRegistry(models, production=True)
        sidecar = register_synthetic(
            registry,
            name="legacy_free",
            version="1.0.0",
            target_analyzer="universal",
            feature_count=3,
        )
        meta = read_sidecar(sidecar)
        meta.pop("is_active")
        sidecar.write_text(json.dumps(meta, indent=2), encoding="utf-8")

        inspection = registry.inspect_exact(
            ModelIdentity(name="legacy_free", version="1.0.0")
        )
        assert inspection["is_active"] is False

        result = registry.deactivate_exact(
            ModelIdentity(name="legacy_free", version="1.0.0")
        )
        assert result.status == "already_inactive"
        assert result.ok is True

    def test_invalid_boolean_fails_closed(self, tmp_path: Path):
        models = tmp_path / "models"
        models.mkdir()
        registry = ModelRegistry(models, production=True)
        sidecar = register_synthetic(
            registry,
            name="bad_bool",
            version="1.0.0",
            target_analyzer="universal",
            feature_count=3,
        )
        meta = read_sidecar(sidecar)
        meta["is_active"] = "false"
        sidecar.write_text(json.dumps(meta, indent=2), encoding="utf-8")

        with pytest.raises(Exception) as refusal:
            registry.activate_exact(
                ModelIdentity(
                    name="bad_bool", version="1.0.0", target_analyzer="universal"
                )
            )
        assert "activation metadata" in str(refusal.value)
        assert read_sidecar(sidecar)["is_active"] == "false"
        # The inventory read path is strict too: a string "false" is not active.
        assert registry.get_active_name("universal") is None


class TestExactDeactivation:
    def test_deactivation_touches_only_the_requested_model(self, tmp_path: Path):
        deployment = build_isolated_deployment(tmp_path)
        models = deployment["models"]
        production = deployment["production"]
        assert isinstance(models, Path)
        assert isinstance(production, ModelRegistry)

        copy_reviewed_candidate(models)
        production.activate_exact(_exact_reviewed_identity())

        win32_before = (models / "win32_candidate_v0.3.0.json").read_bytes()

        result = production.deactivate_exact(_exact_reviewed_identity())

        assert result.ok is True
        assert result.status == "deactivated"
        assert read_sidecar(models / f"{WIN64_NAME}_v{WIN64_VERSION}.json")[
            "is_active"
        ] is False
        assert (models / "win32_candidate_v0.3.0.json").read_bytes() == win32_before
        assert production.get_active_name("pe") == "win32_candidate"

    def test_deactivating_a_missing_model_does_not_report_success(self, tmp_path: Path):
        models = tmp_path / "models"
        models.mkdir()
        registry = ModelRegistry(models, production=True)
        with pytest.raises(ModelNotFoundError):
            registry.deactivate_exact(
                ModelIdentity(name="absent", version="1.0.0", target_analyzer="pe")
            )


class TestStagingIsSeparateFromActivation:
    def test_staged_candidate_is_inactive_and_source_is_untouched(self, tmp_path: Path):
        deployment = build_isolated_deployment(tmp_path)
        experimental = deployment["experimental"]
        source_sidecar = deployment["sidecar_v3"]
        assert isinstance(experimental, ModelRegistry)
        assert isinstance(source_sidecar, Path)
        source_before = source_sidecar.read_bytes()

        destination = tmp_path / "staging"
        result = experimental.stage_exact(_exact_reviewed_identity(), destination)

        assert result.ok is True
        assert result.status == "staged"
        staged_sidecar = destination / source_sidecar.name
        staged_artifact = destination / source_sidecar.with_suffix(".joblib").name
        assert read_sidecar(staged_sidecar)["is_active"] is False
        assert read_sidecar(staged_sidecar)["experimental"] is True
        assert sha256(staged_artifact) == WIN64_ARTIFACT_SHA256
        assert source_sidecar.read_bytes() == source_before

    def test_staging_into_the_production_directory_is_refused(self, tmp_path: Path):
        deployment = build_isolated_deployment(tmp_path)
        experimental = deployment["experimental"]
        models = deployment["models"]
        assert isinstance(experimental, ModelRegistry)
        assert isinstance(models, Path)

        with pytest.raises(ModelPathError):
            experimental.stage_exact(_exact_reviewed_identity(), models)

        assert not (models / f"{WIN64_NAME}_v{WIN64_VERSION}.json").exists()

    def test_staging_never_overwrites_a_different_model(self, tmp_path: Path):
        deployment = build_isolated_deployment(tmp_path)
        experimental = deployment["experimental"]
        assert isinstance(experimental, ModelRegistry)
        destination = tmp_path / "staging"
        destination.mkdir()
        existing = destination / f"{WIN64_NAME}_v{WIN64_VERSION}.json"
        existing.write_text(json.dumps({"name": "something_else"}), encoding="utf-8")
        (destination / f"{WIN64_NAME}_v{WIN64_VERSION}.joblib").write_bytes(b"not it")
        before = existing.read_bytes()

        with pytest.raises(ModelIdentityMismatchError):
            experimental.stage_exact(_exact_reviewed_identity(), destination)

        assert existing.read_bytes() == before
