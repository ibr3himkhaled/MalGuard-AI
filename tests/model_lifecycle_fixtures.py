"""Shared builders for the model-lifecycle tests.

Only temporary directories are ever written. The reviewed Win64 candidate is
*copied* so its exact bytes and sidecar identity can be exercised without
touching the repository copy.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from malguard.ml.registry.model_registry import ModelRegistry

REPO_ROOT = Path(__file__).resolve().parents[1]

WIN64_NAME = "win64_candidate"
WIN64_VERSION = "0.3.0"
WIN64_ARTIFACT = REPO_ROOT / "experiments" / "win64_candidate_v0.3.0.joblib"
WIN64_SIDECAR = REPO_ROOT / "experiments" / "win64_candidate_v0.3.0.json"
WIN64_ARTIFACT_SHA256 = (
    "8d9e49f03a5e3c8c457b92f8d4455c186a75271a06d6e6f2db5be892615ddafa"
)
WIN64_SIDECAR_SHA256 = (
    "66585be05a73548bd6d32d064d0b38d2feb3f1699e8e29ec2a637a2df6a2630f"
)

#: The real candidate declares this many features. Asserted rather than assumed:
#: if the repository candidate changes, the lifecycle tests should notice.
WIN64_FEATURE_COUNT = 2568

#: ``provenance.schema_id`` is the registry's order-insensitive digest of the
#: feature-name *set* (``malguard.ml.schema.feature_schema_id``), not the
#: order-sensitive contract digest. The reviewed sidecar records both:
#:
#: * ``provenance.schema_id``              = b3c53a162dfdaeb7 (this constant)
#: * ``provenance.contract_schema_id``     = 362aac2dd40866ec
#: * ``feature_schema_sha256``             = f5ca8b04... (full ordered digest)
#:
#: Identity matching asserts the first because that is the field the registry
#: writes and reads as ``schema_id``. The contract id is asserted separately by
#: the discovery/API tests so a contract drift is still visible.
WIN64_SCHEMA_ID = "b3c53a162dfdaeb7"
WIN64_CONTRACT_SCHEMA_ID = "362aac2dd40866ec"


def sha256(path: Path) -> str:
    import hashlib

    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_sidecar(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def copy_reviewed_candidate(destination: Path) -> tuple[Path, Path]:
    """Copy the reviewed v0.3.0 artifact + sidecar into a temporary root."""
    destination.mkdir(parents=True, exist_ok=True)
    artifact = destination / WIN64_ARTIFACT.name
    sidecar = destination / WIN64_SIDECAR.name
    shutil.copyfile(WIN64_ARTIFACT, artifact)
    shutil.copyfile(WIN64_SIDECAR, sidecar)
    assert sha256(artifact) == WIN64_ARTIFACT_SHA256
    assert sha256(sidecar) == WIN64_SIDECAR_SHA256
    return artifact, sidecar


def register_synthetic(
    registry: ModelRegistry,
    *,
    name: str,
    version: str,
    target_analyzer: str,
    feature_count: int = 8,
    supported_pe_subtypes: list[str] | None = None,
    active: bool = False,
) -> Path:
    """Register a tiny bound artifact. Only lifecycle metadata is under test."""
    registry.register(
        object(),
        name,
        version,
        "synthetic",
        target_analyzer,
        [f"feature_{index}" for index in range(feature_count)],
        provenance={"worst_evidence_class": "D"},
        require_full_provenance=False,
        supported_pe_subtypes=supported_pe_subtypes,
    )
    sidecar = registry.model_dir / f"{name}_v{version}.json"
    if active:
        assert registry.activate(name, version, target_analyzer) is True
        assert read_sidecar(sidecar)["is_active"] is True
    return sidecar


def build_isolated_deployment(tmp_path: Path) -> dict[str, object]:
    """``models/`` (production-state) and ``experiments/`` (candidates).

    Production state mirrors the repository: Win32 active, ELF active, universal
    active. Experiments hold the reviewed v0.3.0 candidate plus a legacy
    ``pe``-targeted v0.1.0 and a deliberately unbound v0.2.0.
    """
    models = tmp_path / "models"
    experiments = tmp_path / "experiments"
    models.mkdir()
    experiments.mkdir()

    production = ModelRegistry(models, production=True)
    win32 = register_synthetic(
        production,
        name="win32_candidate",
        version="0.3.0",
        target_analyzer="pe",
        feature_count=373,
        supported_pe_subtypes=["win32"],
        active=True,
    )
    elf = register_synthetic(
        production,
        name="ember_elf_candidate",
        version="0.2.0",
        target_analyzer="elf",
        feature_count=2381,
        active=True,
    )
    universal = register_synthetic(
        production,
        name="universal_model",
        version="1.0",
        target_analyzer="universal",
        feature_count=64,
        active=True,
    )

    experimental = ModelRegistry(experiments, production=False)
    legacy_v1 = register_synthetic(
        experimental,
        name="win64_candidate",
        version="0.1.0",
        target_analyzer="pe",
        feature_count=373,
        supported_pe_subtypes=["win64"],
    )
    unbound_v2 = register_synthetic(
        experimental,
        name="win64_candidate",
        version="0.2.0",
        target_analyzer="pe",
        feature_count=373,
        supported_pe_subtypes=["win64"],
    )
    # Make v0.2.0 genuinely unusable for the reason the report describes: a
    # sidecar that no longer matches the artifact beside it. Never touch v0.3.0.
    meta = read_sidecar(unbound_v2)
    meta["provenance"]["artifact_sha256"] = "0" * 64
    unbound_v2.write_text(json.dumps(meta, indent=2), encoding="utf-8")

    artifact_v3, sidecar_v3 = copy_reviewed_candidate(experiments)
    assert read_sidecar(sidecar_v3)["is_active"] is False

    return {
        "models": models,
        "experiments": experiments,
        "production": production,
        "experimental": experimental,
        "win32": win32,
        "elf": elf,
        "universal": universal,
        "legacy_v1": legacy_v1,
        "unbound_v2": unbound_v2,
        "artifact_v3": artifact_v3,
        "sidecar_v3": sidecar_v3,
    }
