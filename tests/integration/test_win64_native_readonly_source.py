"""Windows read-only source protection for the experimental model directory.

The experimental tree is a *source*: discovery and inspection must work when
it is read-only, and the application must not attempt to write into it. This
test uses a temporary copy of the reviewed candidate, marks it read-only with
Windows file attributes, and asserts the boundary:

* candidate inspection succeeds against the read-only copy;
* the artifact still loads and its hash still verifies;
* a write into the read-only tree is rejected by the operating system;
* staging writes to a *separate* destination and leaves the source intact.

Windows semantics are deliberately not overstated here: the read-only file
attribute blocks writes to that file and blocks file creation in a read-only
directory, but it is not an ACL and not a container read-only mount.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from malguard.ml.registry.model_registry import ModelIdentity, ModelRegistry
from tests.conftest import requires_model_artifacts
from tests.model_lifecycle_fixtures import (
    WIN64_ARTIFACT,
    WIN64_ARTIFACT_SHA256,
    WIN64_CONTRACT_SCHEMA_ID,
    WIN64_FEATURE_COUNT,
    WIN64_NAME,
    WIN64_SCHEMA_ID,
    WIN64_SIDECAR,
    WIN64_VERSION,
    copy_reviewed_candidate,
    read_sidecar,
    sha256,
)

pytestmark = requires_model_artifacts(str(WIN64_ARTIFACT), str(WIN64_SIDECAR))


def _identity() -> ModelIdentity:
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


def _make_readonly(path: Path) -> None:
    os.chmod(path, os.stat(path).st_mode & ~0o222)


def _make_writable(path: Path) -> None:
    os.chmod(path, os.stat(path).st_mode | 0o200)


class TestReadOnlyExperimentalSource:
    def test_inspection_and_hash_verification_succeed_against_readonly_source(self, tmp_path: Path):
        experiments = tmp_path / "experiments"
        copy_reviewed_candidate(experiments)
        artifact, sidecar = (
            experiments / "win64_candidate_v0.3.0.joblib",
            experiments / "win64_candidate_v0.3.0.json",
        )
        _make_readonly(artifact)
        _make_readonly(sidecar)
        try:
            registry = ModelRegistry(experiments, production=False, create=False)
            inspection = registry.inspect_exact(_identity())
            assert inspection["identity_matches"] is True
            assert inspection["is_active"] is False
            assert inspection["artifact_bound"] is True
            assert sha256(artifact) == WIN64_ARTIFACT_SHA256

            # Loading the artifact must not require write access.
            record = registry.load(WIN64_NAME, WIN64_VERSION)
            assert record is not None
        finally:
            _make_writable(artifact)
            _make_writable(sidecar)

    def test_windows_rejects_a_write_into_the_readonly_source(self, tmp_path: Path):
        if os.name != "nt":
            pytest.skip("Windows read-only attribute semantics")

        experiments = tmp_path / "experiments"
        copy_reviewed_candidate(experiments)
        sidecar = experiments / "win64_candidate_v0.3.0.json"
        artifact = experiments / "win64_candidate_v0.3.0.joblib"
        original = sidecar.read_bytes()
        _make_readonly(sidecar)
        _make_readonly(artifact)
        try:
            with pytest.raises(PermissionError):
                sidecar.write_text("{}", encoding="utf-8")
            # The bytes are untouched by the refused write.
            assert sidecar.read_bytes() == original
        finally:
            _make_writable(sidecar)
            _make_writable(artifact)

    def test_staging_writes_to_a_separate_destination(self, tmp_path: Path):
        experiments = tmp_path / "experiments"
        copy_reviewed_candidate(experiments)
        source_sidecar = experiments / "win64_candidate_v0.3.0.json"
        source_artifact = experiments / "win64_candidate_v0.3.0.joblib"
        source_bytes = source_sidecar.read_bytes()
        source_artifact_bytes = source_artifact.read_bytes()

        source = ModelRegistry(experiments, production=False, create=False)
        destination = tmp_path / "staging"
        destination.mkdir()

        result = source.stage_exact(_identity(), destination)
        assert result.ok is True
        staged_sidecar = destination / "win64_candidate_v0.3.0.json"
        staged_artifact = destination / "win64_candidate_v0.3.0.joblib"
        assert staged_sidecar.exists() and staged_artifact.exists()
        assert read_sidecar(staged_sidecar)["is_active"] is False
        assert sha256(staged_artifact) == WIN64_ARTIFACT_SHA256

        # The source is byte-identical; nothing was written into it.
        assert source_sidecar.read_bytes() == source_bytes
        assert source_artifact.read_bytes() == source_artifact_bytes

    def test_activation_never_writes_to_the_experimental_source(self, tmp_path: Path):
        experiments = tmp_path / "experiments"
        copy_reviewed_candidate(experiments)
        source_sidecar = experiments / "win64_candidate_v0.3.0.json"
        source_artifact = experiments / "win64_candidate_v0.3.0.joblib"
        source_bytes = source_sidecar.read_bytes()
        source_artifact_bytes = source_artifact.read_bytes()

        models = tmp_path / "models"
        models.mkdir()
        production = ModelRegistry(models, production=True)
        copy_reviewed_candidate(models)
        production.activate_exact(_identity())

        assert source_sidecar.read_bytes() == source_bytes
        assert source_artifact.read_bytes() == source_artifact_bytes
        # The production copy is the one that changed.
        assert read_sidecar(models / "win64_candidate_v0.3.0.json")["is_active"] is True

    def test_malformed_sidecar_is_reported_not_silently_accepted(self, tmp_path: Path):
        experiments = tmp_path / "experiments"
        copy_reviewed_candidate(experiments)
        sidecar = experiments / "win64_candidate_v0.3.0.json"
        payload = json.loads(sidecar.read_text(encoding="utf-8-sig"))
        payload["is_active"] = "true"
        sidecar.write_text(json.dumps(payload), encoding="utf-8")

        registry = ModelRegistry(experiments, production=False, create=False)
        inspection = registry.inspect_exact(_identity())
        assert inspection["identity_matches"] is False
        assert inspection["is_active"] is None
        assert any("activation metadata invalid" in m for m in inspection["mismatches"])
