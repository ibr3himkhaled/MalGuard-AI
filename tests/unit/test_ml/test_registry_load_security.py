from __future__ import annotations

import hashlib
import json
from pathlib import Path
from unittest.mock import patch

import pytest

from malguard.core.exceptions import ModelIntegrityError
from malguard.ml.registry.model_registry import ModelPathError, ModelRegistry


def test_exact_load_rejects_path_traversal_before_reading_files(tmp_path: Path) -> None:
    models = tmp_path / "models"
    models.mkdir()
    registry = ModelRegistry(models, production=True)

    with pytest.raises(ModelPathError):
        registry.load("../outside", "1.0")
    with pytest.raises(ModelPathError):
        registry.load("candidate", "../../outside")


def test_latest_load_rejects_external_sidecar_symlink(tmp_path: Path) -> None:
    models = tmp_path / "models"
    models.mkdir()
    outside = tmp_path / "outside.json"
    outside.write_text(
        json.dumps({"name": "candidate", "version": "99.0", "feature_names": []}),
        encoding="utf-8",
    )
    link = models / "candidate_v99.0.json"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are unavailable on this platform")

    registry = ModelRegistry(models, production=True)
    with pytest.raises(ModelPathError):
        registry.load("candidate", "latest")


def test_exact_load_rejects_external_symlink(tmp_path: Path) -> None:
    models = tmp_path / "models"
    models.mkdir()
    outside = tmp_path / "outside.joblib"
    outside.write_bytes(b"not a model")
    link = models / "candidate_v1.0.joblib"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are unavailable on this platform")

    (models / "candidate_v1.0.json").write_text(
        json.dumps({"name": "candidate", "version": "1.0", "feature_names": []}),
        encoding="utf-8",
    )
    registry = ModelRegistry(models, production=True)

    with pytest.raises(ModelPathError):
        registry.load("candidate", "1.0")


def test_artifact_digest_mismatch_is_rejected_before_joblib_deserialization(
    tmp_path: Path,
) -> None:
    models = tmp_path / "models"
    models.mkdir()
    artifact = models / "candidate_v1.0.joblib"
    artifact.write_bytes(b"tampered, deliberately not a joblib file")
    (models / "candidate_v1.0.json").write_text(
        json.dumps(
            {
                "name": "candidate",
                "version": "1.0",
                "feature_names": ["a", "b"],
                "provenance": {"artifact_sha256": "0" * 64},
            }
        ),
        encoding="utf-8",
    )
    registry = ModelRegistry(models, production=True)

    with patch("joblib.load") as deserialize:
        with pytest.raises(ModelIntegrityError):
            registry.load("candidate", "1.0")
        deserialize.assert_not_called()


def test_sidecar_digest_must_bind_the_exact_artifact_bytes(tmp_path: Path) -> None:
    models = tmp_path / "models"
    models.mkdir()
    artifact = models / "candidate_v1.0.joblib"
    payload = b"example model bytes"
    artifact.write_bytes(payload)
    (models / "candidate_v1.0.json").write_text(
        json.dumps(
            {
                "name": "candidate",
                "version": "1.0",
                "feature_names": [],
                "provenance": {"artifact_sha256": hashlib.sha256(payload).hexdigest()},
            }
        ),
        encoding="utf-8",
    )
    registry = ModelRegistry(models, production=True)

    with pytest.raises(Exception):
        registry.load("candidate", "1.0")
