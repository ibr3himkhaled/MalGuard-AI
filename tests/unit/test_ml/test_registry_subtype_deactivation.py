"""Subtype-aware deactivation and cross-model isolation.

The registry is the only thing mutated, and it always lives under ``tmp_path``.
Win32, ELF and universal models are real synthetic registrations, not mocks, so a
broad deactivation would visibly change them.
"""

from __future__ import annotations


from tests.conftest import requires_model_artifacts

pytestmark = requires_model_artifacts

import json
import shutil
from pathlib import Path

import pytest

from malguard.ml.registry.model_registry import (
    ModelDeactivationAmbiguousError,
    ModelIdentity,
    ModelIntegrityVerificationError,
    ModelNotFoundError,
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


def _reviewed_identity() -> ModelIdentity:
    return ModelIdentity(
        name=WIN64_NAME,
        version=WIN64_VERSION,
        target_analyzer="win64",
        artifact_sha256=WIN64_ARTIFACT_SHA256,
        schema_id=WIN64_SCHEMA_ID,
        contract_schema_id=WIN64_CONTRACT_SCHEMA_ID,
        feature_count=WIN64_FEATURE_COUNT,
        supported_pe_subtypes=("win64",),
    )


def _copy_legacy_into(
    deployment: dict, destination: Path
) -> tuple[Path, Path]:
    legacy_sidecar = deployment["legacy_v1"]
    assert isinstance(legacy_sidecar, Path)
    legacy_artifact = legacy_sidecar.with_suffix(".joblib")
    destination.mkdir(parents=True, exist_ok=True)
    target_sidecar = destination / legacy_sidecar.name
    target_artifact = destination / legacy_artifact.name
    shutil.copyfile(legacy_sidecar, target_sidecar)
    shutil.copyfile(legacy_artifact, target_artifact)
    return target_artifact, target_sidecar


class TestSubtypeDeactivation:
    def test_covers_legacy_win64_without_touching_win32(self, tmp_path: Path):
        deployment = build_isolated_deployment(tmp_path)
        models = deployment["models"]
        production = deployment["production"]
        legacy_source = deployment["legacy_v1"]
        assert isinstance(models, Path)
        assert isinstance(production, ModelRegistry)
        assert isinstance(legacy_source, Path)

        legacy_artifact, legacy_sidecar = _copy_legacy_into(deployment, models)
        copy_reviewed_candidate(models)

        # The legacy model is pe-scoped but declares win64. Activating it must
        # not touch the active Win32 model, and subtype rollback must find it.
        assert production.activate(WIN64_NAME, "0.1.0", "pe") is True

        win32_before = (models / "win32_candidate_v0.3.0.json").read_bytes()
        elf_before = (models / "elf_candidate_v0.2.0.json").read_bytes()
        universal_before = (models / "universal_model_v1.0.json").read_bytes()
        legacy_artifact_before = sha256(legacy_artifact)

        result = production.deactivate_subtype("win64")

        assert result.ok is True
        assert result.status == "deactivated"
        assert result.changed == (f"{WIN64_NAME} v0.1.0",)
        assert read_sidecar(legacy_sidecar)["is_active"] is False
        assert read_sidecar(
            models / f"{WIN64_NAME}_v{WIN64_VERSION}.json"
        )["is_active"] is False
        assert sha256(legacy_artifact) == legacy_artifact_before
        assert (models / "win32_candidate_v0.3.0.json").read_bytes() == win32_before
        assert (models / "elf_candidate_v0.2.0.json").read_bytes() == elf_before
        assert (models / "universal_model_v1.0.json").read_bytes() == universal_before
        assert production.get_active_name("pe") == "win32_candidate"
        assert production.get_active_name("elf") == "elf_candidate"
        assert production.get_active_name("universal") == "universal_model"

    def test_covers_modern_win64_without_touching_win32(self, tmp_path: Path):
        deployment = build_isolated_deployment(tmp_path)
        models = deployment["models"]
        production = deployment["production"]
        assert isinstance(models, Path)
        assert isinstance(production, ModelRegistry)

        copy_reviewed_candidate(models)
        production.activate_exact(_reviewed_identity())
        win32_before = (models / "win32_candidate_v0.3.0.json").read_bytes()

        result = production.deactivate_subtype("win64")

        assert result.changed == (f"{WIN64_NAME} v{WIN64_VERSION}",)
        assert read_sidecar(
            models / f"{WIN64_NAME}_v{WIN64_VERSION}.json"
        )["is_active"] is False
        assert (models / "win32_candidate_v0.3.0.json").read_bytes() == win32_before
        assert production.get_active_name("pe") == "win32_candidate"

    def test_a_filename_is_not_subtype_evidence(self, tmp_path: Path):
        models = tmp_path / "models"
        models.mkdir()
        registry = ModelRegistry(models, production=True)
        # The name says win64; the metadata says win32. Metadata wins.
        lookalike = register_synthetic(
            registry,
            name="win64_lookalike",
            version="0.4.0",
            target_analyzer="pe",
            supported_pe_subtypes=["win32"],
            active=True,
        )
        before = lookalike.read_bytes()

        with pytest.raises(ModelNotFoundError):
            registry.deactivate_subtype("win64")

        assert lookalike.read_bytes() == before
        assert registry.get_active_name("pe") == "win64_lookalike"

    def test_missing_subtype_metadata_is_never_treated_as_win64(self, tmp_path: Path):
        models = tmp_path / "models"
        models.mkdir()
        registry = ModelRegistry(models, production=True)
        sidecar = register_synthetic(
            registry,
            name="undeclared",
            version="0.4.0",
            target_analyzer="pe",
            supported_pe_subtypes=["win32"],
            active=True,
        )
        meta = read_sidecar(sidecar)
        meta.pop("supported_pe_subtypes")
        sidecar.write_text(json.dumps(meta, indent=2), encoding="utf-8")
        before = sidecar.read_bytes()

        with pytest.raises(ModelNotFoundError):
            registry.deactivate_subtype("win64")

        assert sidecar.read_bytes() == before

    def test_invalid_member_metadata_prevents_a_partial_sweep(self, tmp_path: Path):
        models = tmp_path / "models"
        models.mkdir()
        registry = ModelRegistry(models, production=True)
        first = register_synthetic(
            registry,
            name="win64_first",
            version="0.3.0",
            target_analyzer="pe",
            supported_pe_subtypes=["win64"],
            active=True,
        )
        second = register_synthetic(
            registry,
            name="win64_second",
            version="0.3.0",
            target_analyzer="pe",
            supported_pe_subtypes=["win64"],
        )
        malformed = read_sidecar(second)
        malformed["is_active"] = "false"
        second.write_text(json.dumps(malformed, indent=2), encoding="utf-8")
        first_before = first.read_bytes()
        second_before = second.read_bytes()

        with pytest.raises(ModelIntegrityVerificationError):
            registry.deactivate_subtype("win64")

        # The valid member must not have been stood down before the invalid one
        # was discovered.
        assert first.read_bytes() == first_before
        assert read_sidecar(first)["is_active"] is True
        assert second.read_bytes() == second_before
        assert registry.get_active_name("pe") == "win64_first"

    def test_unknown_subtype_is_not_a_successful_deactivation(self, tmp_path: Path):
        deployment = build_isolated_deployment(tmp_path)
        production = deployment["production"]
        assert isinstance(production, ModelRegistry)

        with pytest.raises(ModelNotFoundError):
            production.deactivate_subtype("dotnet")


class TestAmbiguousBroadDeactivation:
    def test_pe_scope_spanning_win32_and_win64_is_rejected(self, tmp_path: Path):
        deployment = build_isolated_deployment(tmp_path)
        experiments = deployment["experiments"]
        experimental = deployment["experimental"]
        assert isinstance(experiments, Path)
        assert isinstance(experimental, ModelRegistry)

        # A legacy Win64 candidate and a Win32 candidate both declare themselves
        # pe-scoped. Broad `pe` deactivation cannot tell the operator's intent.
        register_synthetic(
            experimental,
            name="win32_sibling",
            version="0.2.0",
            target_analyzer="pe",
            supported_pe_subtypes=["win32"],
            active=True,
        )
        legacy_before = deployment["legacy_v1"].read_bytes()
        win32_before = (experiments / "win32_sibling_v0.2.0.json").read_bytes()

        with pytest.raises(ModelDeactivationAmbiguousError) as refusal:
            experimental.deactivate_all("pe")

        assert "deactivate_subtype" in refusal.value.detail
        assert deployment["legacy_v1"].read_bytes() == legacy_before
        assert (experiments / "win32_sibling_v0.2.0.json").read_bytes() == win32_before

    def test_single_subtype_pe_scope_still_deactivates(self, tmp_path: Path):
        models = tmp_path / "models"
        models.mkdir()
        registry = ModelRegistry(models, production=True)
        register_synthetic(
            registry,
            name="win32_candidate",
            version="0.3.0",
            target_analyzer="pe",
            supported_pe_subtypes=["win32"],
            active=True,
        )

        changed = registry.deactivate_all("pe")

        assert changed == ("win32_candidate v0.3.0",)
        assert registry.get_active_name("pe") is None

    def test_unknown_analyzer_is_not_found(self, tmp_path: Path):
        models = tmp_path / "models"
        models.mkdir()
        registry = ModelRegistry(models, production=True)
        register_synthetic(
            registry,
            name="universal_model",
            version="1.0",
            target_analyzer="universal",
            active=True,
        )
        with pytest.raises(ModelNotFoundError):
            registry.deactivate_all("pe")


class TestExactVersionIsolation:
    def test_deactivating_v1_does_not_deactivate_v3(self, tmp_path: Path):
        deployment = build_isolated_deployment(tmp_path)
        experiments = deployment["experiments"]
        experimental = deployment["experimental"]
        assert isinstance(experiments, Path)
        assert isinstance(experimental, ModelRegistry)

        assert experimental.activate(WIN64_NAME, "0.1.0", "pe") is True
        experimental.activate_exact(_reviewed_identity())

        # ``activate_exact`` stands down every overlapping model, so v0.1.0 is
        # inactive here. Put it back directly to represent a legacy sidecar that
        # was left active by an older tool, then prove exact deactivation is not
        # a subtype-wide sweep.
        legacy_sidecar = experiments / f"{WIN64_NAME}_v0.1.0.json"
        legacy_meta = read_sidecar(legacy_sidecar)
        legacy_meta["is_active"] = True
        legacy_sidecar.write_text(json.dumps(legacy_meta, indent=2), encoding="utf-8")
        v3_before = (experiments / f"{WIN64_NAME}_v{WIN64_VERSION}.json").read_bytes()

        result = experimental.deactivate_exact(
            ModelIdentity(
                name=WIN64_NAME,
                version="0.1.0",
                target_analyzer="pe",
                supported_pe_subtypes=("win64",),
            )
        )

        assert result.status == "deactivated"
        assert result.changed == (f"{WIN64_NAME} v0.1.0",)
        assert read_sidecar(legacy_sidecar)["is_active"] is False
        assert read_sidecar(
            experiments / f"{WIN64_NAME}_v{WIN64_VERSION}.json"
        )["is_active"] is True
        assert (experiments / f"{WIN64_NAME}_v{WIN64_VERSION}.json").read_bytes() == v3_before
