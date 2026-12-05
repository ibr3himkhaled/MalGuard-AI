"""Isolated rollback simulation for the Win64 candidate.

The rollback runbook describes an operational procedure. This module proves the
*state transitions* that procedure relies on, using a temporary registry and a
byte-identical copy of the real Win64 artifact/sidecar:

1. the copied candidate starts inactive and its artifact binding verifies;
2. an approved test deployment is simulated with ``ModelRegistry.activate``;
3. discovery, active-model lookup and artifact binding are re-checked;
4. rollback is simulated with ``ModelRegistry.deactivate_all``;
5. the temporary sidecar returns to a state equal to the original one;
6. the production artifact and sidecar are byte-for-byte unchanged.

No write ever targets ``D:\\MalGuard\\models`` or ``D:\\MalGuard\\experiments``.
This is an isolated simulation, not a production rollback rehearsal.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

from malguard.ml.capability import ModelCapability
from malguard.ml.discovery import discover
from malguard.ml.engine import MLEngine
from malguard.ml.registry.model_registry import ModelRegistry
from tests.conftest import requires_model_artifacts

REPO_ROOT = Path(__file__).resolve().parents[2]

WIN64_ARTIFACT = REPO_ROOT / "experiments" / "win64_candidate_v0.3.0.joblib"
WIN64_SIDECAR = REPO_ROOT / "experiments" / "win64_candidate_v0.3.0.json"

WIN64_ARTIFACT_SHA256 = (
    "8d9e49f03a5e3c8c457b92f8d4455c186a75271a06d6e6f2db5be892615ddafa"
)
WIN64_SIDECAR_SHA256 = (
    "66585be05a73548bd6d32d064d0b38d2feb3f1699e8e29ec2a637a2df6a2630f"
)

pytestmark = requires_model_artifacts(str(WIN64_ARTIFACT), str(WIN64_SIDECAR))


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _sidecar(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def _build_temp_registry(tmp_path: Path) -> tuple[ModelRegistry, Path, Path, dict]:
    """Copy the real candidate into a temporary experiments registry."""
    experimental_dir = tmp_path / "experiments"
    experimental_dir.mkdir()
    temp_artifact = experimental_dir / WIN64_ARTIFACT.name
    temp_sidecar = experimental_dir / WIN64_SIDECAR.name
    shutil.copyfile(WIN64_ARTIFACT, temp_artifact)
    shutil.copyfile(WIN64_SIDECAR, temp_sidecar)

    original = _sidecar(temp_sidecar)
    registry = ModelRegistry(experimental_dir, production=False)
    return registry, temp_artifact, temp_sidecar, original


def test_rollback_simulation_restores_inactive_state(tmp_path: Path) -> None:
    production_artifact_before = WIN64_ARTIFACT.read_bytes()
    production_sidecar_before = WIN64_SIDECAR.read_bytes()

    registry, temp_artifact, temp_sidecar, original = _build_temp_registry(tmp_path)

    # -- Safety: the writable registry is temporary, never a production path.
    assert registry.model_dir != REPO_ROOT / "experiments"
    assert tmp_path in registry.model_dir.parents

    # -- 1. Initial state: inactive, bound, discoverable.
    assert _sha256(temp_artifact) == WIN64_ARTIFACT_SHA256
    assert registry.verify_bindings() == {temp_sidecar.name: True}
    assert registry.get_active_name("win64") is None
    assert original["is_active"] is False
    assert original["experimental"] is True
    assert original["experimental_candidate"] is True

    before_discovery = discover(
        [registry.model_dir],
        verify_digests=True,
        kinds={registry.model_dir: "experimental"},
    )
    assert [m.label for m in before_discovery.models] == [
        "win64_candidate v0.3.0"
    ]
    assert before_discovery.models[0].sidecar["is_active"] is False

    # -- 2. Approved test deployment, simulated inside the temporary registry.
    assert registry.activate("win64_candidate", "0.3.0", "win64") is True

    # -- 3. The activation is visible through every read path the runbook uses.
    assert registry.get_active_name("win64") == "win64_candidate"
    active_record = registry.get_active_for_analyzer("win64")
    assert active_record is not None
    assert active_record.name == "win64_candidate"
    assert active_record.version == "0.3.0"
    assert registry.verify_bindings() == {temp_sidecar.name: True}

    activated_sidecar = _sidecar(temp_sidecar)
    assert activated_sidecar["is_active"] is True
    assert activated_sidecar["experimental"] is True
    assert _sha256(temp_artifact) == WIN64_ARTIFACT_SHA256

    activated_capability = ModelCapability.from_sidecar(
        activated_sidecar, artifact_state="verified"
    )
    assert activated_capability.is_active is True
    assert activated_capability.is_experimental is True

    after_activation_discovery = discover(
        [registry.model_dir],
        verify_digests=True,
        kinds={registry.model_dir: "experimental"},
    )
    assert len(after_activation_discovery.models) == 1
    assert after_activation_discovery.models[0].sidecar["is_active"] is True

    # The engine sees the temporary registry state through the existing lookup.
    engine = MLEngine(registry)
    assert engine.registry.get_active_name("win64") == "win64_candidate"

    # -- 4. Rollback: deactivate every model for the target analyzer.
    registry.deactivate_all("win64")

    # -- 5. The temporary registry is inactive again, through every read path.
    assert registry.get_active_name("win64") is None
    assert registry.get_active_for_analyzer("win64") is None
    assert registry.verify_bindings() == {temp_sidecar.name: True}

    rolled_back = _sidecar(temp_sidecar)
    assert rolled_back["is_active"] is False
    assert rolled_back == original, (
        "temporary sidecar does not match the original inactive configuration"
    )

    after_rollback_discovery = discover(
        [registry.model_dir],
        verify_digests=True,
        kinds={registry.model_dir: "experimental"},
    )
    assert [m.label for m in after_rollback_discovery.models] == [
        "win64_candidate v0.3.0"
    ]
    assert after_rollback_discovery.models[0].sidecar["is_active"] is False

    # The artifact still loads with its verified binding after rollback.
    record = registry.load("win64_candidate", "0.3.0")
    assert record is not None
    assert record.provenance is not None
    assert record.provenance["artifact_sha256"] == WIN64_ARTIFACT_SHA256

    # -- 6. Production files were never modified.
    assert WIN64_ARTIFACT.read_bytes() == production_artifact_before
    assert WIN64_SIDECAR.read_bytes() == production_sidecar_before
    assert _sha256(WIN64_ARTIFACT) == WIN64_ARTIFACT_SHA256
    assert _sha256(WIN64_SIDECAR) == WIN64_SIDECAR_SHA256
    production_sidecar = _sidecar(WIN64_SIDECAR)
    assert production_sidecar["is_active"] is False
    assert production_sidecar["experimental"] is True
    assert production_sidecar["experimental_candidate"] is True


def test_activating_an_unknown_model_changes_nothing(tmp_path: Path) -> None:
    registry, _artifact, temp_sidecar, original = _build_temp_registry(tmp_path)
    assert registry.activate("win64_candidate", "9.9.9", "win64") is False
    assert registry.get_active_name("win64") is None
    assert _sidecar(temp_sidecar) == original


def test_rollback_leaves_other_analyzer_states_alone(tmp_path: Path) -> None:
    """Deactivation is scoped to the target analyzer."""
    experimental_dir = tmp_path / "experiments"
    experimental_dir.mkdir()
    shutil.copyfile(WIN64_ARTIFACT, experimental_dir / WIN64_ARTIFACT.name)
    shutil.copyfile(WIN64_SIDECAR, experimental_dir / WIN64_SIDECAR.name)

    # A second, unrelated sidecar in the same temporary registry represents a
    # different analyzer family. It is not a real model; only lifecycle scoping
    # is under test.
    other = {
        "name": "other_family",
        "version": "1.0.0",
        "model_type": "synthetic",
        "target_analyzer": "universal",
        "feature_names": [],
        "is_active": True,
        "experimental": True,
        "experimental_candidate": True,
    }
    other_path = experimental_dir / "other_family_v1.0.0.json"
    other_path.write_text(json.dumps(other, indent=2), encoding="utf-8")

    registry = ModelRegistry(experimental_dir, production=False)
    registry.activate("win64_candidate", "0.3.0", "win64")
    assert registry.get_active_name("win64") == "win64_candidate"
    assert registry.get_active_name("universal") == "other_family"

    registry.deactivate_all("win64")
    assert registry.get_active_name("win64") is None
    assert registry.get_active_name("universal") == "other_family"
    assert _sidecar(other_path)["is_active"] is True
