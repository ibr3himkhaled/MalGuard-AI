"""Central discovery of the dedicated PowerShell candidate.

The reviewed ``powershell_candidate v0.1.0`` pair is staged in
``experiments/exp-009-script-model`` (or in the configured experimental root of
a deployment).  The artifact is an XGBoost classifier over the dedicated
55-feature script contract, so it is presented to
:class:`~malguard.ml.model_selection.ModelSelectionManager` as the first-class
``powershell`` route rather than the legacy ``script`` analyzer family name.

Nothing here mutates an artifact or a sidecar.  Discovery accepts only the
reviewed artifact digest and the exact script schema, in order: a pair whose
artifact differs, or whose recorded feature list is not the contract, is
ignored -- never silently trusted.  The provenance block is derived from the
sidecar's own recorded facts and the artifact's actual digest.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from malguard.ml.script_schema import (
    FEATURE_COUNT,
    FEATURE_NAMES,
)
from malguard.ml.script_schema import (
    SCHEMA_ID as SCRIPT_SCHEMA_ID,
)

#: Public route and format identity served by this candidate.
POWERSHELL_ROUTE = "powershell"

#: SHA-256 of the reviewed powershell_candidate v0.1.0 artifact.
POWERSHELL_ARTIFACT_SHA256 = (
    "c362608873cf754dbbf2d73ec41167eabb6085df9b68ff8e08810bf55d6e7fc2"
)

#: The candidate's analyzer family.  The reviewed sidecar records ``script``;
#: the route presented centrally is ``powershell`` because only PowerShell
#: content is in this model's training population.
SOURCE_TARGET_ANALYZERS = frozenset({"script", "powershell"})


def _sha256_file(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def candidate_directories(model_dir: Path | str | None = None) -> tuple[Path, ...]:
    """Where a PowerShell candidate sidecar/artifact may live, most-specific first."""
    from config.settings import settings

    base = Path(model_dir or settings.model_path)
    directories: list[Path] = [base]
    try:
        from malguard.ml.registry.model_registry import resolve_experimental_root

        experimental = resolve_experimental_root(base)
    except (OSError, ValueError):
        experimental = None
    if experimental is not None:
        directories.extend([experimental, experimental / "exp-009-script-model"])
    # Only the deployment's own directories may fall back to the repository
    # checkout layout; an explicit temporary directory must not discover the
    # real reviewed pair.
    root = Path(__file__).resolve().parents[2]
    try:
        is_deployment_dir = base.resolve() in {
            Path(settings.model_path).resolve(),
            (root / "models").resolve(),
        }
    except OSError:
        is_deployment_dir = False
    if is_deployment_dir:
        directories.append(root / "experiments" / "exp-009-script-model")
    return tuple(dict.fromkeys(path for path in directories if path.is_dir()))


def _read_sidecar(path: Path) -> dict[str, Any] | None:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    return payload if isinstance(payload, dict) else None


def _numeric_metrics(sidecar: dict[str, Any]) -> dict[str, float]:
    """Real validation metrics recorded by the candidate, never test metrics."""
    recorded = sidecar.get("validation_metrics")
    if not isinstance(recorded, dict):
        return {}
    return {
        key: float(value)
        for key, value in recorded.items()
        if isinstance(value, (int, float)) and not isinstance(value, bool)
    }


def _provenance(
    sidecar: dict[str, Any], artifact_sha256: str, metrics: dict[str, float]
) -> dict[str, Any]:
    recorded = sidecar.get("provenance")
    provenance = dict(recorded) if isinstance(recorded, dict) else {}
    dataset = str(
        sidecar.get("dataset_identity")
        or provenance.get("dataset_identity")
        or ""
    )
    split = str(provenance.get("split_description") or "")
    provenance.update(
        {
            "artifact_sha256": artifact_sha256,
            "schema_id": SCRIPT_SCHEMA_ID,
            "n_features": FEATURE_COUNT,
            # Training-time evidence only: the candidate has not been
            # independently reproduced.  Evidence class C is the honest
            # classification and keeps the model provisional.
            "worst_evidence_class": "C",
            "dataset_identity": dataset,
            "known_limitations": (
                "powershell_candidate v0.1.0 is an experimental XGBoost model "
                "trained on the wwe123/Benign_and_malicious_PowerShell_scripts "
                "corpus through static lexical extraction. It has not been "
                "independently reproduced, and it scores PowerShell content "
                "only; every other script language receives static analysis "
                "without an ML verdict."
            ),
            "evaluation_report": {
                "dataset_identity": dataset,
                "split_description": split,
                "validation_metrics": dict(metrics),
            },
        }
    )
    return provenance


def discover_powershell_candidates(
    model_dir: Path | str | None = None,
) -> list[dict[str, Any]]:
    """Registry-shaped metadata for every reviewed PowerShell candidate on disk.

    The sidecar is returned unchanged apart from the route identity, a derived
    ``provenance``/``metrics`` block, and private discovery keys.  A sidecar
    whose artifact is missing, whose digest is not the reviewed artifact, or
    whose feature list/order is not the script contract is ignored.
    """
    from config.settings import settings

    base = Path(model_dir or settings.model_path)
    found: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    expected_features = [str(name) for name in FEATURE_NAMES]
    for directory in candidate_directories(model_dir):
        for sidecar_path in sorted(directory.glob("*.json")):
            sidecar = _read_sidecar(sidecar_path)
            if sidecar is None:
                continue
            target = str(sidecar.get("target_analyzer") or "").strip().lower()
            if target not in SOURCE_TARGET_ANALYZERS:
                continue
            supported = sidecar.get("supported_script_types")
            if not isinstance(supported, list) or "powershell" not in supported:
                continue
            if str(sidecar.get("model_type") or "").lower() not in (
                "xgboost",
                "xgb",
                "lightgbm",
                "random_forest",
            ):
                continue
            name = str(sidecar.get("name") or "").strip()
            version = str(sidecar.get("version") or "").strip()
            features = sidecar.get("feature_names")
            # The inactive ``script_candidate`` sidecar is the historical alias
            # of this same artifact, not a second candidate.
            if name != "powershell_candidate":
                continue
            if not name or not version or not isinstance(features, list):
                continue
            # The contract is order- and content-sensitive: a drifted pair is
            # not this candidate, whatever its filename says.
            if [str(item) for item in features] != expected_features:
                continue
            if str(sidecar.get("schema_id") or "") != SCRIPT_SCHEMA_ID:
                continue
            key = (name, version)
            if key in seen:
                continue
            # The reviewed release is staged as `<name>_v<version>.joblib`. A
            # clean checkout also carries the byte-identical experiment artifact
            # under the experiment directory's own name; accept it only because
            # the pinned digest below proves it is the same model.
            artifact_path = next(
                (
                    candidate
                    for candidate in (
                        sidecar_path.parent / f"{name}_v{version}.joblib",
                        sidecar_path.parent / "exp-009-script-model.joblib",
                    )
                    if candidate.is_file()
                ),
                None,
            )
            if artifact_path is None:
                continue
            artifact_sha = _sha256_file(artifact_path)
            if artifact_sha != POWERSHELL_ARTIFACT_SHA256:
                continue
            metrics = _numeric_metrics(sidecar)
            meta = {
                **sidecar,
                "target_analyzer": POWERSHELL_ROUTE,
                "supported_format": POWERSHELL_ROUTE,
                "provenance": _provenance(sidecar, artifact_sha, metrics),
                "metrics": {"validation": metrics},
                "_artifact_path": str(artifact_path),
                "_artifact_sha256": artifact_sha,
                "_sidecar_path": str(sidecar_path),
                "_sidecar_target_analyzer": target,
                "_candidate_source": (
                    "production"
                    if base and Path(directory).resolve() == base.resolve()
                    else "experimental"
                ),
            }
            found.append(meta)
            seen.add(key)
    return found


__all__ = [
    "POWERSHELL_ROUTE",
    "POWERSHELL_ARTIFACT_SHA256",
    "SOURCE_TARGET_ANALYZERS",
    "candidate_directories",
    "discover_powershell_candidates",
]
