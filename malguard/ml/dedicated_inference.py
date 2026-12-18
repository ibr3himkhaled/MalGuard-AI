"""Capability descriptors for dedicated inference services outside the central registry.

APK (v0.3.0) inference runs through a dedicated service that is lazy-loaded
during analysis.  This module reports its configured/verified state for
dashboard presentation *without* triggering model loading -- no ``joblib.load``,
no XGBoost booster initialisation.

The capability state reported here is independent of the central route
registry: ``dedicated`` means a dedicated inference service is configured and
its artifact hash has been verified. The PowerShell candidate is now a central
``powershell`` route and is reported from the central selection instead.

Static-analysis availability is reported separately by the capability
registry and is never changed by this module.
"""

from __future__ import annotations

import hashlib
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from malguard.common.constants import (
    APK_EXTENSIONS,
    FileType,
)

#: APK candidate artifact and sidecar names.
_APK_ARTIFACT_NAME = "apk_candidate_v0.3.0.joblib"
_APK_SIDECAR_NAME = "apk_candidate_v0.3.0.json"

#: APK verified (model, sidecar) SHA-256 pairs -> human-readable profile.
#: Kept in step with malguard.mobile.apk_model_loader.VERIFIED_ARTIFACT_PROFILES.
_APK_VERIFIED_PROFILES: dict[tuple[str, str], str] = {
    (
        "ee9cd1f4250acced49ca314c2f755468fe95659e1b353d9ef99964b414c16a26",
        "d58b6061e94d9df5ab516bba1f17416942fda217a4d220884c031b7d1b1df2e9",
    ): "preserved-original",
    (
        "fef1fe358f01d2a1dbe76f9780ec2d94da7b7fb4e299b334bd3b6f200e4607b3",
        "010107af9cdecf084a2caa7b5e010bb82e3ca11de961d7c7afbefc5761e380a5",
    ): "active",
    (
        "45b2ff9a8ea7f8fd1e3e2f36d6a355b8e19dcbd8bc94ecd90fc3e4f59baecfa0",
        "108332245e34f35c747c1ba2b32140bca94cafbea99fa7fecd4c4417584bf190",
    ): "recovered",
}


def _repo_root() -> Path:
    """Repository root, robust to frozen and source layouts."""
    if getattr(sys, "frozen", False):
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
    # malguard/ml/dedicated_inference.py -> parents[2] is the repo root.
    return Path(__file__).resolve().parents[2]


def _sha256_file(path: Path) -> str | None:
    """SHA-256 of a file, or ``None`` if it cannot be read."""
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def _read_sidecar(path: Path) -> dict[str, Any] | None:
    """Parse a JSON sidecar, or ``None`` if missing or malformed."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


@dataclass(frozen=True)
class DedicatedCapability:
    """Capability reported by a dedicated inference service.

    Attributes describe the *configured* state: artifact present, hash
    verified, sidecar readable.  The model itself is not loaded -- that
    happens lazily inside the analysis pipeline.
    """

    file_type: str
    label: str
    extensions: tuple[str, ...]
    model_name: str
    model_version: str
    algorithm: str
    state: str  # "dedicated" or "partial"
    evidence_class: str | None
    enforcement_mode: str | None
    experimental: bool
    report_only: bool
    note: str
    configured: bool
    artifact_verified: bool
    configured_enforcement_mode: str | None = None


def _evidence_class(sidecar: dict[str, Any]) -> str:
    """Best-effort evidence class from a sidecar, without the full selection manager."""
    prov = sidecar.get("provenance") or {}
    worst = str(prov.get("worst_evidence_class") or "").lower()
    if worst in ("a", "b"):
        return "validated"
    if worst == "c":
        return "provisional"
    if worst == "d":
        return "INSUFFICIENT_EVIDENCE"
    vm = sidecar.get("metrics") or {}
    v = vm.get("validation") or {}
    if isinstance(v, dict) and v:
        return "provisional"
    return None


def _algorithm(sidecar: dict[str, Any]) -> str:
    """Normalise model_type to a display algorithm name."""
    model_type = str(sidecar.get("model_type") or "").lower()
    if "random_forest" in model_type:
        return "Random Forest"
    if "xgboost" in model_type:
        return "XGBoost"
    if "lightgbm" in model_type:
        return "LightGBM"
    return model_type.title() or "Unknown"


def _enforcement_mode(sidecar: dict[str, Any]) -> str:
    """The effective enforcement mode for a dedicated artifact.

    Configuration is not approval: the central decision fails closed for an
    experimental or unapproved sidecar, so this returns the mode that actually
    applies rather than the mode it requested.
    """
    from malguard.ml.enforcement import decide_enforcement

    return decide_enforcement(sidecar).effective_mode


def _apk_artifact_paths() -> tuple[Path | None, Path | None]:
    """Locate the APK artifact and sidecar in the model directory."""
    from config.settings import settings

    root = _repo_root()
    candidates: list[Path] = []
    try:
        candidates.append(Path(settings.model_path).resolve())
    except Exception:  # pragma: no cover - settings always exposes model_path
        pass
    candidates.append(root / "models")

    seen: set[Path] = set()
    unique: list[Path] = []
    for candidate in candidates:
        try:
            key = candidate.resolve()
        except OSError:
            key = candidate
        if key not in seen:
            seen.add(key)
            unique.append(candidate)

    for candidate in unique:
        art = candidate / _APK_ARTIFACT_NAME
        side = candidate / _APK_SIDECAR_NAME
        if art.is_file() and side.is_file():
            return art, side
    return None, None


def apk_model_capability():
    """The verified APK model's capability record, or ``None``.

    This is the same record the dashboard already shows for the dedicated APK
    path, expressed as a :class:`~malguard.ml.capability.ModelCapability` so the
    report's capability renderer can describe the model that actually scored
    the APK instead of claiming no capability exists.
    """
    capability = apk_capability()
    if capability is None or not capability.artifact_verified:
        return None
    _, sidecar_path = _apk_artifact_paths()
    sidecar = _read_sidecar(sidecar_path) if sidecar_path is not None else None
    if sidecar is None:
        return None
    from malguard.ml.capability import ModelCapability

    return ModelCapability.from_sidecar(sidecar, artifact_state="verified")


def apk_capability() -> DedicatedCapability | None:
    """Report APK dedicated inference capability, or ``None`` if not available.

    Verifies the artifact and sidecar hashes without loading the model.
    Returns ``None`` when the artifacts are absent or unverifiable.
    """
    artifact_path, sidecar_path = _apk_artifact_paths()

    if artifact_path is None or sidecar_path is None:
        return DedicatedCapability(
            file_type=FileType.APK.value,
            label="Android",
            extensions=tuple(sorted(APK_EXTENSIONS)),
            model_name="apk_candidate",
            model_version="0.3.0",
            algorithm="XGBoost",
            state="unavailable",
            evidence_class=None,
            enforcement_mode=None,
            experimental=True,
            report_only=False,
            note="APK ML model artifact not found; static analysis only.",
            configured=False,
            artifact_verified=False,
        )

    sidecar = _read_sidecar(sidecar_path)
    if sidecar is None:
        return DedicatedCapability(
            file_type=FileType.APK.value,
            label="Android",
            extensions=tuple(sorted(APK_EXTENSIONS)),
            model_name="apk_candidate",
            model_version="0.3.0",
            algorithm="XGBoost",
            state="unavailable",
            evidence_class=None,
            enforcement_mode=None,
            experimental=True,
            report_only=False,
            note="APK ML sidecar could not be read; static analysis only.",
            configured=False,
            artifact_verified=False,
        )

    actual_model_hash = _sha256_file(artifact_path)
    actual_sidecar_hash = _sha256_file(sidecar_path)
    artifact_verified = (
        actual_model_hash is not None
        and actual_sidecar_hash is not None
        and (actual_model_hash, actual_sidecar_hash) in _APK_VERIFIED_PROFILES
    )

    profile = (
        _APK_VERIFIED_PROFILES.get((actual_model_hash or "", actual_sidecar_hash or ""))
        if actual_model_hash and actual_sidecar_hash
        else None
    )

    version = str(sidecar.get("version", "0.3.0"))
    is_active = bool(sidecar.get("is_active", False))
    experimental = bool(sidecar.get("experimental", False))
    from malguard.ml.enforcement import decide_enforcement

    decision = decide_enforcement(sidecar)
    report_only = not decision.enforceable

    if not artifact_verified:
        return DedicatedCapability(
            file_type=FileType.APK.value,
            label="Android",
            extensions=tuple(sorted(APK_EXTENSIONS)),
            model_name="apk_candidate",
            model_version=version,
            algorithm=_algorithm(sidecar),
            state="unavailable",
            evidence_class=_evidence_class(sidecar),
            enforcement_mode=decision.effective_mode,
            experimental=experimental,
            report_only=report_only,
            note=(
                f"APK ML artifact hash did not verify (profile: {profile or 'none'}); "
                "static analysis only."
            ),
            configured=False,
            artifact_verified=False,
            configured_enforcement_mode=decision.configured_mode,
        )

    return DedicatedCapability(
        file_type=FileType.APK.value,
        label="Android",
        extensions=tuple(sorted(APK_EXTENSIONS)),
        model_name="apk_candidate",
        model_version=version,
        algorithm=_algorithm(sidecar),
        state="dedicated",
        evidence_class=_evidence_class(sidecar),
        enforcement_mode=decision.effective_mode,
        experimental=experimental,
        report_only=report_only,
        note=(
            f"Dedicated APK inference service ({profile}, experimental v{version}). "
            "ML scoring via the v0.3.0 XGBoost booster; static analysis always available."
        ),
        configured=True,
        artifact_verified=True,
        configured_enforcement_mode=decision.configured_mode,
    )


def dedicated_capabilities() -> list[DedicatedCapability]:
    """All dedicated inference capabilities, or an empty list."""
    results: list[DedicatedCapability] = []
    apk = apk_capability()
    if apk is not None:
        results.append(apk)
    return results


__all__ = [
    "DedicatedCapability",
    "apk_capability",
    "apk_model_capability",
    "dedicated_capabilities",
]
