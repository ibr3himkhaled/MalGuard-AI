"""Central discovery of the dedicated APK candidate.

The APK v0.3.0 artifact is staged in ``experiments/`` (or, for a promoted
deployment, in the production model directory).  It is not a generic registry
model: it is a raw XGBoost ``Booster`` with 4,556 duplicated LAMDA feature names
and must be scored from a CSR matrix.  This module keeps that dedicated loader
but presents the candidate to :class:`~malguard.ml.model_selection.ModelSelectionManager`
as a normal, evidence-backed candidate, so route selection is central instead of
hardcoded in the executor.

Nothing here mutates an artifact or a sidecar.  The provenance block is derived
from the reviewed sidecar's own recorded facts and the artifact's actual digest;
the artifact/sidecar pair must still be one of the pinned
:data:`~malguard.mobile.apk_model_loader.VERIFIED_ARTIFACT_PROFILES`.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

#: Semantic schema id used by APK inference and diagnostics.
APK_SCHEMA_ID = "apk_lamda_v030"


def _sha256_file(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def candidate_directories(model_dir: Path | str | None = None) -> tuple[Path, ...]:
    """Where an APK candidate sidecar/artifact may live, most-specific first."""
    from config.settings import settings

    base = Path(model_dir or settings.model_path)
    directories: list[Path] = [base]
    try:
        from malguard.ml.registry.model_registry import resolve_experimental_root

        experimental = resolve_experimental_root(base)
    except (OSError, ValueError):
        experimental = None
    if experimental is not None:
        directories.extend([experimental, experimental / "apk_candidate" / "v030"])
    # The historical loader also searches the source-tree experiments directory.
    root = Path(__file__).resolve().parents[2]
    directories.extend([root / "experiments", root / "experiments" / "apk_candidate" / "v030"])
    return tuple(dict.fromkeys(path for path in directories if path.is_dir()))


def _read_sidecar(path: Path) -> dict[str, Any] | None:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    return payload if isinstance(payload, dict) else None


def _validation_metrics(sidecar: dict[str, Any]) -> dict[str, float]:
    """Real validation/external metrics recorded by the APK sidecar.

    Only fields from the validation year (``val_mcc``) and the external benign
    corpus (``fdroid_fpr``) are used.  ``test_metrics`` is deliberately never
    read: test evidence must not influence selection.
    """
    metrics: dict[str, float] = {}
    mcc = sidecar.get("val_mcc")
    if isinstance(mcc, (int, float)) and not isinstance(mcc, bool):
        metrics["mcc"] = float(mcc)
    external_fpr = sidecar.get("fdroid_fpr")
    if isinstance(external_fpr, (int, float)) and not isinstance(external_fpr, bool):
        metrics["false_positive_rate"] = float(external_fpr)
    return metrics


def _provenance(
    sidecar: dict[str, Any],
    artifact_sha256: str,
    schema_sha256: str,
    feature_count: int,
) -> dict[str, Any]:
    train_years = ",".join(str(year) for year in sidecar.get("train_years") or [])
    val_years = ",".join(str(year) for year in sidecar.get("val_years") or [])
    test_years = ",".join(str(year) for year in sidecar.get("test_years") or [])
    metrics = _validation_metrics(sidecar)
    return {
        "artifact_sha256": artifact_sha256,
        "feature_schema_sha256": schema_sha256,
        "schema_id": APK_SCHEMA_ID,
        "n_features": feature_count,
        # Training-time evidence (validation year + external benign corpus), not
        # an independently reproduced result. Evidence class C is the honest
        # classification: no independent reproduction exists.
        "worst_evidence_class": "C",
        "dataset_identity": f"lamda_android:train={train_years},val={val_years}",
        "split_description": (
            f"temporal year split: train {train_years}; validation {val_years}; "
            f"test {test_years}"
        ),
        "known_limitations": (
            "APK v0.3.0 is experimental and was not independently reproduced. "
            "Validation MCC comes from the LAMDA validation year and the external "
            "benign FPR from F-Droid; later test years have much lower recall. "
            "The sidecar's top-level model_sha256 records the preserved original "
            "artifact, but the verified active artifact differs by the added "
            "feature_names attribute; both are pinned profiles."
        ),
        "evaluation_report": {
            "dataset_identity": f"lamda_android:train={train_years},val={val_years}",
            "split_description": (
                f"temporal year split: train {train_years}; validation {val_years}"
            ),
            "validation_metrics": dict(metrics),
        },
    }


def discover_apk_candidates(model_dir: Path | str | None = None) -> list[dict[str, Any]]:
    """Registry-shaped metadata for every verified APK candidate on disk.

    The sidecar is returned unchanged apart from a derived ``provenance`` and
    ``metrics`` block and private discovery keys.  A sidecar whose artifact is
    missing, or whose (artifact, sidecar) digest pair is outside the reviewed
    profiles, is ignored -- never silently trusted.
    """
    from config.settings import settings
    from malguard.mobile.apk_model_loader import VERIFIED_ARTIFACT_PROFILES

    base = Path(model_dir or settings.model_path)
    found: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for directory in candidate_directories(model_dir):
        for sidecar_path in sorted(directory.glob("*.json")):
            sidecar = _read_sidecar(sidecar_path)
            if sidecar is None:
                continue
            if str(sidecar.get("target_analyzer") or "").strip().lower() != "apk":
                continue
            if str(sidecar.get("model_type") or "").lower() not in ("xgboost", "xgb"):
                continue
            name = str(sidecar.get("name") or "").strip()
            version = str(sidecar.get("version") or "").strip()
            features = sidecar.get("feature_names")
            if not name or not version or not isinstance(features, list) or not features:
                continue
            key = (name, version)
            if key in seen:
                continue
            artifact_path = sidecar_path.with_suffix(".joblib")
            if not artifact_path.is_file():
                continue
            artifact_sha = _sha256_file(artifact_path)
            sidecar_sha = _sha256_file(sidecar_path)
            if artifact_sha is None or sidecar_sha is None:
                continue
            profile = VERIFIED_ARTIFACT_PROFILES.get((artifact_sha, sidecar_sha))
            if profile is None:
                continue
            schema_sha = hashlib.sha256(
                "\n".join(str(item) for item in features).encode("utf-8")
            ).hexdigest()
            meta = dict(sidecar)
            meta["provenance"] = _provenance(
                sidecar, artifact_sha, schema_sha, len(features)
            )
            meta["metrics"] = {"validation": _validation_metrics(sidecar)}
            meta["_artifact_path"] = str(artifact_path)
            meta["_artifact_sha256"] = artifact_sha
            meta["_sidecar_sha256"] = sidecar_sha
            meta["_artifact_profile"] = profile
            meta["_candidate_source"] = (
                "production"
                if base and Path(directory).resolve() == base.resolve()
                else "experimental"
            )
            found.append(meta)
            seen.add(key)
    return found


__all__ = [
    "APK_SCHEMA_ID",
    "candidate_directories",
    "discover_apk_candidates",
]
