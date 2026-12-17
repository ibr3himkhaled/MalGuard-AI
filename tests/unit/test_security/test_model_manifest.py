"""External trust-anchor checks for model artifacts."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from config.settings import settings
from malguard.core.exceptions import ModelIntegrityError
from malguard.ml.registry.model_registry import ModelRegistry


def test_external_manifest_rejects_model_and_sidecar_replacement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    model_dir = tmp_path / "models"
    model_dir.mkdir()
    registry = ModelRegistry(model_dir, production=True)
    registry.register(
        object(), "manifest-test", "1.0", "test", "universal",
        ["feature_a", "feature_b"],
        provenance={
            "dataset_manifest_digest": "a" * 64,
            "training_config": {"config_digest": "b" * 64},
            "evaluation_report": {
                "path": "evaluation.json", "dataset_identity": "split_digest:test"
            },
            "trained_at": "2026-12-17T00:00:00Z",
            "random_seed": 7,
            "feature_schema_sha256": hashlib.sha256(
                "feature_a\nfeature_b".encode("utf-8")
            ).hexdigest(),
        },
    )
    artifact = model_dir / "manifest-test_v1.0.joblib"
    sidecar = model_dir / "manifest-test_v1.0.json"
    digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
    sidecar_digest = hashlib.sha256(sidecar.read_bytes()).hexdigest()
    manifest = (json.dumps(
        {
            "schema_version": 1,
            "artifacts": {artifact.name: digest},
            "sidecars": {sidecar.name: sidecar_digest},
        },
        indent=2, sort_keys=True,
    ) + "\n").encode("utf-8")
    (model_dir / "model-manifest.json").write_bytes(manifest)
    monkeypatch.setattr(settings, "model_manifest_sha256", hashlib.sha256(manifest).hexdigest())

    metadata = json.loads(sidecar.read_text(encoding="utf-8"))
    registry._verify_artifact_integrity(artifact, metadata)

    # Replacing both the artifact and its adjacent sidecar still fails: the
    # independently pinned manifest binds both file digests.
    replacement = b"attacker-controlled model bytes"
    artifact.write_bytes(replacement)
    metadata["provenance"]["artifact_sha256"] = hashlib.sha256(replacement).hexdigest()
    metadata["feature_names"] = ["attacker-controlled"]
    sidecar.write_text(json.dumps(metadata), encoding="utf-8")
    with pytest.raises(ModelIntegrityError, match="trusted model manifest"):
        registry._verify_artifact_integrity(artifact, metadata)


def test_external_manifest_missing_entry_is_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    model_dir = tmp_path / "models"
    model_dir.mkdir()
    registry = ModelRegistry(model_dir)
    payload = b"unchanged model bytes"
    artifact = model_dir / "x_v1.joblib"
    artifact.write_bytes(payload)
    manifest = b'{"schema_version":1,"artifacts":{},"sidecars":{}}'
    (model_dir / "model-manifest.json").write_bytes(manifest)
    monkeypatch.setattr(settings, "model_manifest_sha256", hashlib.sha256(manifest).hexdigest())
    with pytest.raises(ModelIntegrityError, match="no valid digest"):
        registry._verify_external_manifest(artifact, hashlib.sha256(payload).hexdigest())



def test_external_manifest_rejects_sidecar_only_replacement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    model_dir = tmp_path / "models"
    model_dir.mkdir()
    registry = ModelRegistry(model_dir, production=True)
    registry.register(
        object(), "sidecar-test", "1.0", "test", "universal",
        ["feature_a", "feature_b"],
        provenance={
            "dataset_manifest_digest": "a" * 64,
            "training_config": {"config_digest": "b" * 64},
            "evaluation_report": {
                "path": "evaluation.json", "dataset_identity": "split_digest:test"
            },
            "trained_at": "2026-12-17T00:00:00Z",
            "random_seed": 7,
            "feature_schema_sha256": hashlib.sha256(
                "feature_a\\nfeature_b".encode("utf-8")
            ).hexdigest(),
        },
    )
    artifact = model_dir / "sidecar-test_v1.0.joblib"
    sidecar = model_dir / "sidecar-test_v1.0.json"
    artifact_digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
    sidecar_digest = hashlib.sha256(sidecar.read_bytes()).hexdigest()
    manifest = (
        json.dumps(
            {
                "schema_version": 1,
                "artifacts": {artifact.name: artifact_digest},
                "sidecars": {sidecar.name: sidecar_digest},
            },
            indent=2,
            sort_keys=True,
        )
        + "\\n"
    ).encode("utf-8")
    (model_dir / "model-manifest.json").write_bytes(manifest)
    monkeypatch.setattr(
        settings, "model_manifest_sha256", hashlib.sha256(manifest).hexdigest()
    )

    metadata = json.loads(sidecar.read_text(encoding="utf-8"))
    registry._verify_artifact_integrity(artifact, metadata)

    metadata["feature_names"] = ["tampered-feature-schema"]
    sidecar.write_text(json.dumps(metadata), encoding="utf-8")
    with pytest.raises(ModelIntegrityError, match="sidecar.*trusted model manifest"):
        registry._verify_artifact_integrity(artifact, metadata)
