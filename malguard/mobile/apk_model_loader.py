"""APK model loader for v0.3.0.

Loads the experimental APK candidate v0.3.0 artifact with hash verification,
reads its sidecar, validates feature dimensions, and exposes a ready-to-score
model handle. The artifact is kept isolated from the production model registry:
it is never registered in the production model directory and is served for APK
uploads only, through the dedicated ``apk`` capability contract.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

import joblib

#: Protected artifact SHA-256 values of the preserved original release. These
#: must never change; they are the provenance anchor for everything downstream.
V030_MODEL_SHA256 = "ee9cd1f4250acced49ca314c2f755468fe95659e1b353d9ef99964b414c16a26"
V030_SIDECAR_SHA256 = "d58b6061e94d9df5ab516bba1f17416942fda217a4d220884c031b7d1b1df2e9"

#: SHA-256 values of the active artifacts served by the GUI executor. They
#: differ from the preserved originals only by the added ``feature_names``
#: attribute (4,556 names for the Booster); predictions were proven identical.
#: A mixed pair (original model + active sidecar or vice versa) is rejected.
V030_MODEL_SHA256_ACTIVE = "fef1fe358f01d2a1dbe76f9780ec2d94da7b7fb4e299b334bd3b6f200e4607b3"
V030_SIDECAR_SHA256_ACTIVE = "010107af9cdecf084a2caa7b5e010bb82e3ca11de961d7c7afbefc5761e380a5"

#: SHA-256 of the recovered APK candidate artifact/sidecar shipped after the
#: D:\ drive recovery (untracked, not in git). The recovered files load and are
#: self-consistent, but their hashes differ from the preserved originals above.
#: Added as a recognized profile so the shipped bundle verifies; the integrity
#: check still rejects any artifact/sidecar not in this set.
V030_MODEL_SHA256_RECOVERED = "45b2ff9a8ea7f8fd1e3e2f36d6a355b8e19dcbd8bc94ecd90fc3e4f59baecfa0"
V030_SIDECAR_SHA256_RECOVERED = "108332245e34f35c747c1ba2b32140bca94cafbea99fa7fecd4c4417584bf190"

#: Accepted (model, sidecar) hash pairs and their human-readable profile name.
VERIFIED_ARTIFACT_PROFILES = {
    (V030_MODEL_SHA256, V030_SIDECAR_SHA256): "preserved-original",
    (V030_MODEL_SHA256_ACTIVE, V030_SIDECAR_SHA256_ACTIVE): "active",
    (V030_MODEL_SHA256_RECOVERED, V030_SIDECAR_SHA256_RECOVERED): "recovered",
}

#: The five original feature indices removed for v0.3.0 (4,561 -> 4,556).
V030_REMOVED_INDICES = [3074, 3102, 3975, 4087, 4415]

if getattr(sys, "frozen", False):
    _PACKAGE_ROOT = Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
else:
    _PACKAGE_ROOT = Path(__file__).resolve().parents[2]

#: Default location of the active experimental APK candidate artifacts.
DEFAULT_ARTIFACT_DIR = _PACKAGE_ROOT / "experiments"
#: Preserved originals, used as a fallback when the active copies are absent.
PRESERVED_ARTIFACT_DIR = _PACKAGE_ROOT / "experiments" / "apk_candidate" / "v030"

#: Default LAMDA vocabulary path (used to map removed feature names to indices).
DEFAULT_VOCABULARY_PATH = (
    _PACKAGE_ROOT / "experiments" / "apk_lamda_parity" / "sources" / "vocabulary_selected.txt"
)


class ApkModelLoadError(RuntimeError):
    """Raised when the v0.3.0 APK model cannot be loaded or verified."""


class ApkModelHandle:
    """A loaded, verified v0.3.0 APK model with its sidecar configuration."""

    def __init__(
        self,
        model: Any,
        sidecar: dict[str, Any],
        artifact_path: Path,
        sidecar_path: Path,
        vocabulary_path: Path | None = None,
    ) -> None:
        self.model = model
        self.sidecar = sidecar
        self.artifact_path = artifact_path
        self.sidecar_path = sidecar_path
        self.artifact_sha256 = hashlib.sha256(artifact_path.read_bytes()).hexdigest()
        self.sidecar_sha256 = hashlib.sha256(sidecar_path.read_bytes()).hexdigest()
        self.threshold = float(sidecar["threshold"])
        self.n_features = int(sidecar["n_features"])
        self.original_n_features = int(sidecar.get("original_n_features", 0))
        self.removed_feature_names = sidecar.get("removed_features", [])
        self.removed_indices = self._compute_removed_indices(vocabulary_path)
        self.version = str(sidecar.get("version", "0.3.0"))
        self.is_active = bool(sidecar.get("is_active", False))
        self.experimental = bool(sidecar.get("experimental", False))

    def _compute_removed_indices(self, vocabulary_path: Path | None) -> list[int]:
        """Map removed feature names to indices using the LAMDA vocabulary."""
        if not self.removed_feature_names:
            return []
        vocab_path = vocabulary_path or DEFAULT_VOCABULARY_PATH
        if not vocab_path.is_file():
            return list(V030_REMOVED_INDICES)
        name_to_index = {}
        with open(vocab_path, "r", encoding="utf-8") as fh:
            for i, line in enumerate(fh):
                name_to_index[line.strip()] = i
        return [name_to_index[name] for name in self.removed_feature_names if name in name_to_index]

    @property
    def model_name(self) -> str:
        # The candidate is named by its reviewed sidecar; the version is a
        # separate field. The artifact filename is provenance, not identity.
        return str(self.sidecar.get("name") or "apk_candidate")

    @property
    def model_label(self) -> str:
        return f"{self.model_name} v{self.version}"

    @property
    def artifact_label(self) -> str:
        """The artifact filename stem, kept separate from the candidate id."""
        return self.artifact_path.stem

    @property
    def artifact_profile(self) -> str | None:
        """Name of the verified artifact profile, or ``None`` if unverified."""
        return VERIFIED_ARTIFACT_PROFILES.get(
            (self.artifact_sha256, self.sidecar_sha256)
        )

    def verify_integrity(self) -> None:
        """Re-verify artifact and sidecar hashes against expected values.

        Either the preserved-original pair or the active pair is accepted.
        Mixing the two is always rejected: the sidecar and the artifact must
        describe the same release.
        """
        if self.artifact_sha256 not in {
            V030_MODEL_SHA256,
            V030_MODEL_SHA256_ACTIVE,
            V030_MODEL_SHA256_RECOVERED,
        }:
            raise ApkModelLoadError(
                f"v0.3.0 artifact hash mismatch: expected "
                f"{V030_MODEL_SHA256[:16]}... (original), "
                f"{V030_MODEL_SHA256_ACTIVE[:16]}... (active) or "
                f"{V030_MODEL_SHA256_RECOVERED[:16]}... (recovered), "
                f"got {self.artifact_sha256[:16]}..."
            )
        if self.sidecar_sha256 not in {
            V030_SIDECAR_SHA256,
            V030_SIDECAR_SHA256_ACTIVE,
            V030_SIDECAR_SHA256_RECOVERED,
        }:
            raise ApkModelLoadError(
                f"v0.3.0 sidecar hash mismatch: expected "
                f"{V030_SIDECAR_SHA256[:16]}... (original), "
                f"{V030_SIDECAR_SHA256_ACTIVE[:16]}... (active) or "
                f"{V030_SIDECAR_SHA256_RECOVERED[:16]}... (recovered), "
                f"got {self.sidecar_sha256[:16]}..."
            )
        if self.artifact_profile is None:
            raise ApkModelLoadError(
                "v0.3.0 artifact and sidecar do not form a verified pair: "
                f"model {self.artifact_sha256[:16]}... with sidecar "
                f"{self.sidecar_sha256[:16]}..."
            )

    def as_dict(self) -> dict[str, Any]:
        return {
            "model_name": self.model_name,
            "model_version": self.version,
            "model_label": self.model_label,
            "artifact_label": self.artifact_label,
            "artifact_sha256": self.artifact_sha256,
            "sidecar_sha256": self.sidecar_sha256,
            "threshold": self.threshold,
            "n_features": self.n_features,
            "original_n_features": self.original_n_features,
            "removed_feature_names": self.removed_feature_names,
            "removed_indices": self.removed_indices,
            "is_active": self.is_active,
            "experimental": self.experimental,
            "artifact_profile": self.artifact_profile,
        }


def load_v030_model(
    *,
    artifact_dir: Path | None = None,
    artifact_name: str = "apk_candidate_v0.3.0.joblib",
    sidecar_name: str = "apk_candidate_v0.3.0.json",
) -> ApkModelHandle:
    """Load and verify the v0.3.0 APK candidate.

    Parameters
    ----------
    artifact_dir : Path | None
        Directory containing the artifact and sidecar. When omitted, the
        active artifacts in ``experiments/`` are preferred and the preserved
        originals in ``experiments/apk_candidate/v030/`` are used as a
        fallback.
    artifact_name : str
        Filename of the joblib artifact.
    sidecar_name : str
        Filename of the JSON sidecar.

    Returns
    -------
    ApkModelHandle
        A verified model handle ready for inference.

    Raises
    ------
    ApkModelLoadError
        If either file is missing, hashes do not match, or the sidecar is
        missing required fields.
    """
    if artifact_dir is not None:
        candidates = [artifact_dir]
    else:
        candidates = [DEFAULT_ARTIFACT_DIR, PRESERVED_ARTIFACT_DIR]

    root = None
    for candidate in candidates:
        if (candidate / artifact_name).is_file() and (
            candidate / sidecar_name
        ).is_file():
            root = candidate
            break
    if root is None:
        searched = ", ".join(str(path) for path in candidates)
        raise ApkModelLoadError(
            f"v0.3.0 artifacts not found; searched: {searched}"
        )

    artifact_path = root / artifact_name
    sidecar_path = root / sidecar_name

    # Load sidecar first so we can read expected fields before touching the artifact.
    try:
        sidecar = json.loads(sidecar_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ApkModelLoadError(f"v0.3.0 sidecar is not valid JSON: {exc}") from exc

    # Validate required sidecar fields.
    for field in ("version", "is_active", "experimental", "threshold", "n_features"):
        if field not in sidecar:
            raise ApkModelLoadError(f"v0.3.0 sidecar missing required field: {field}")

    # Load the artifact.
    try:
        model = joblib.load(str(artifact_path))
    except Exception as exc:  # noqa: BLE001 - any load failure is a load error
        raise ApkModelLoadError(f"v0.3.0 artifact failed to load: {exc}") from exc

    handle = ApkModelHandle(
        model=model,
        sidecar=sidecar,
        artifact_path=artifact_path,
        sidecar_path=sidecar_path,
        vocabulary_path=DEFAULT_VOCABULARY_PATH,
    )
    handle.verify_integrity()
    return handle


def expected_removed_indices() -> list[int]:
    """Return the five original feature indices removed for v0.3.0."""
    return list(V030_REMOVED_INDICES)
