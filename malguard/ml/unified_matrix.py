"""Complete route × algorithm matrix for MalGuard's three primary ML families.

The registry is candidate-driven, so an algorithm that was never trained for a
route used to disappear from the UI instead of being reported as missing. This
module is the single place that renders the full matrix: one explicit cell per
production route per primary algorithm, with the current candidate's real
evidence and a reason for every absent or unusable cell.

Nothing here trains, mutates or loads artifacts. It reads sidecars and the
persisted selection through :class:`~malguard.ml.model_selection.ModelSelectionManager`.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from malguard.ml.model_selection import (
    PRODUCTION_ROUTES,
    ROUTE_FILE_TYPES,
    SELECTION_POLICY_VERSION,
    ModelSelectionManager,
    _algorithm,
    _enforcement_mode,
    _evidence_class,
    _validation_metrics,
)
from malguard.ml.verification import load_manifest

__all__ = [
    "PRIMARY_ALGORITHMS",
    "MatrixCell",
    "MatrixReport",
    "build_matrix",
]

#: Exactly the three primary families. Legacy algorithms are reported
#: separately and are never a fourth primary family.
PRIMARY_ALGORITHMS: tuple[str, ...] = ("Random Forest", "XGBoost", "LightGBM")


@dataclass(frozen=True)
class MatrixCell:
    """One route × algorithm cell, with the real measurements and state."""

    route: str
    algorithm: str
    file_type: str
    state: str
    candidate_id: str
    candidate_name: str
    candidate_version: str
    training_status: str
    evaluation_status: str
    dataset_fingerprint: str
    split_fingerprint: str
    feature_schema_hash: str
    accuracy: float | None
    balanced_accuracy: float | None
    precision: float | None
    recall: float | None
    f1: float | None
    macro_f1: float | None
    mcc: float | None
    roc_auc: float | None
    pr_auc: float | None
    false_positive_rate: float | None
    false_negative_rate: float | None
    validation_samples: int | None
    test_samples: int | None
    artifact_sha256: str
    selected: bool
    selection_reason: str
    selected_algorithm: str | None
    enforcement_mode: str
    evidence_class: str
    ineligible_reason: str
    reason: str
    historical_version_count: int = 0
    validation_metrics: dict[str, float] = field(default_factory=dict)
    test_metrics: dict[str, float] = field(default_factory=dict)
    artifact_present: bool = True
    limitations: str = ""
    technical_availability: bool = False
    verification_status: str = "unverified"
    verification_timestamp: str | None = None
    verification_failure: str = ""
    evaluation_cohort_id: str = ""
    comparison_status: str = "insufficient_evidence"
    artifact_load_success: bool | None = None
    schema_match_success: bool | None = None
    inference_success: bool | None = None
    validation_class_distribution: dict[str, int] = field(default_factory=dict)
    dataset_identity: str = ""
    split_description: str = ""

    @property
    def identity(self) -> tuple[str, str, str]:
        return (self.route, self.algorithm, self.candidate_id)


@dataclass(frozen=True)
class MatrixReport:
    """The full matrix plus the non-primary baselines kept for rollback."""

    cells: tuple[MatrixCell, ...]
    legacy_baselines: list[str]
    policy_version: str

    def __iter__(self):
        return iter(self.cells)

    def __len__(self) -> int:
        return len(self.cells)

    def __getitem__(self, index):
        return self.cells[index]

    def summary(self) -> list[dict[str, Any]]:
        """Per-family counts derived from the cells, never from pooled metrics."""
        result: list[dict[str, Any]] = []
        for family in PRIMARY_ALGORITHMS:
            family_cells = [c for c in self.cells if c.algorithm == family]
            candidates = [c for c in family_cells if c.candidate_id]
            result.append(
                {
                    "algorithm": family,
                    "candidate_records": sum(
                        1 + c.historical_version_count
                        for c in family_cells
                        if c.candidate_id
                    ),
                    # Technical availability only: quality gates are reported
                    # separately and never reduce this coverage figure.
                    "technically_available_routes": sum(
                        1 for c in family_cells if c.technical_availability
                    ),
                    "production_routes": len(family_cells),
                    "model_route_combinations": len(candidates),
                    "compatible_routes": sum(
                        1 for c in family_cells if c.technical_availability
                    ),
                    "validated_routes": sum(
                        1 for c in candidates if c.evidence_class == "validated"
                    ),
                    "selected_routes": sum(1 for c in family_cells if c.selected),
                    "training_coverage": len(candidates),
                    "total_routes": len(family_cells),
                }
            )
        return result

    def as_dict(self) -> dict[str, Any]:
        return {
            "cells": [vars(c) for c in self.cells],
            "algorithms": self.summary(),
            "legacy_baselines": list(self.legacy_baselines),
            "policy_version": self.policy_version,
        }


def _artifact_for(base: Path, meta: dict[str, Any] | None) -> Path | None:
    """Locate a candidate's serialized artifact without loading it."""
    if not meta:
        return None
    # Discovered candidates (the APK and PowerShell pairs staged in
    # ``experiments/``) carry the exact verified location; never re-derive a
    # path inside ``base``.
    discovered = meta.get("_artifact_path")
    if discovered:
        path = Path(str(discovered))
        return path if path.is_file() else None
    name = str(meta.get("name") or "")
    version = str(meta.get("version") or "")
    if not name:
        return None
    candidates = [base / f"{name}_v{version}.joblib", base / f"{name}.joblib"]
    return next((p for p in candidates if p.is_file()), None)


def _blocked_routes() -> dict[str, str]:
    """Route -> documented dataset blocker from the latest training manifest.

    A route with no feature-ready dataset cannot yield a primary-family
    candidate. The training run records why; surfacing that reason as an
    explicit state is more truthful than a generic 'unavailable' cell.
    """
    root = Path(__file__).resolve().parents[2]
    manifest_dir = root / "experiments" / "three_algorithm_coverage"
    try:
        paths = sorted(manifest_dir.glob("run_*.json"))
        if not paths:
            return {}
        data = json.loads(paths[-1].read_text(encoding="utf-8"))
        return {
            str(item["route"]): str(item.get("reason") or "")
            for item in data.get("blocked_routes", [])
            if item.get("route")
        }
    except (OSError, ValueError, TypeError):
        return {}


def _load_sidecars(model_dir: Path) -> list[tuple[Path, dict[str, Any]]]:
    from malguard.ml.discovery import is_sidecar_name

    found: list[tuple[Path, dict[str, Any]]] = []
    for path in sorted(model_dir.glob("*.json")):
        if not is_sidecar_name(path):
            continue
        try:
            meta = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            continue
        if not isinstance(meta, dict) or not meta.get("name") or not meta.get("model_type"):
            continue
        route = str(meta.get("target_analyzer") or "").strip().lower()
        if not route:
            continue
        found.append((path, meta))
    return found


def _version_tuple(version: str) -> tuple[int, ...]:
    import re

    return tuple(int(part) for part in re.findall(r"\d+", version))


def _numeric(metrics: dict[str, float], *keys: str) -> float | None:
    for key in keys:
        value = metrics.get(key)
        if isinstance(value, (int, float)):
            return float(value)
    return None


def _test_metrics(meta: dict[str, Any]) -> dict[str, float]:
    result: dict[str, float] = {}
    sources = [
        meta.get("test_metrics"),
        (meta.get("metrics") or {}).get("test")
        if isinstance(meta.get("metrics"), dict)
        else None,
        ((meta.get("provenance") or {}).get("evaluation_report") or {}).get("test"),
    ]
    for source in sources:
        if isinstance(source, dict):
            result.update(
                {k: float(v) for k, v in source.items() if isinstance(v, (int, float))}
            )
    return result


def _provenance_text(meta: dict[str, Any] | None, *keys: str) -> str:
    if not meta:
        return ""
    prov = meta.get("provenance") or {}
    for key in keys:
        value = prov.get(key) or meta.get(key)
        if value:
            return str(value)
    return ""


def _validation_class_distribution(meta: dict[str, Any] | None) -> dict[str, int]:
    """Read the recorded validation split's class counts, never derive them."""
    if not meta:
        return {}
    provenance = meta.get("provenance") or {}
    evaluation = provenance.get("evaluation_report") or {}
    validation = (evaluation.get("split") or {}).get("validation") or {}
    result: dict[str, int] = {}
    for key in ("benign", "malicious", "total"):
        value = validation.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            result[key] = int(value)
    return result


def build_matrix(
    model_dir: Path | None = None,
    *,
    routes: tuple[str, ...] | list[str] | None = None,
) -> MatrixReport:
    """Build the complete matrix for the requested routes (all production routes by default)."""
    from config.settings import settings

    base = Path(model_dir or settings.model_dir)
    manager = ModelSelectionManager(base)
    # The inventory is discovered from the registry sidecars, with the hardcoded
    # production routes as the floor. Never derive route coverage from a frozen
    # list that would hide a newly registered route.
    route_list = (
        tuple(routes)
        if routes is not None
        else tuple(dict.fromkeys((*PRODUCTION_ROUTES, *manager.discover_routes())))
    )
    sidecars = _load_sidecars(base)
    # The reviewed APK and PowerShell pairs are dedicated candidates in
    # ``models/`` discovered by their own adapters, not generic sidecars.
    # Add them to the same matrix; skip one already registered.
    from malguard.ml.apk_candidate import discover_apk_candidates
    from malguard.ml.powershell_candidate import discover_powershell_candidates

    seen_sidecars = {
        (str(m.get("name")), str(m.get("version")), str(m.get("target_analyzer")))
        for _path, m in sidecars
    }
    for discovered in (discover_apk_candidates, discover_powershell_candidates):
        for meta in discovered(base):
            key = (
                str(meta.get("name")),
                str(meta.get("version")),
                str(meta.get("target_analyzer")),
            )
            if key in seen_sidecars:
                continue
            seen_sidecars.add(key)
            sidecars.append((Path(str(meta.get("_artifact_path"))), meta))

    selections = {route: manager.evaluate_candidates(route).selection for route in route_list}
    candidates_by_route = {
        route: manager.evaluate_candidates(route).candidates for route in route_list
    }
    blocked = _blocked_routes()
    manifest = load_manifest()
    route_cohorts: dict[str, list[str]] = {}

    grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
    legacy: set[str] = set()
    for _path, meta in sidecars:
        route = str(meta.get("target_analyzer") or "").strip().lower()
        algo = _algorithm(meta)
        if route not in route_list:
            continue
        if algo not in PRIMARY_ALGORITHMS:
            legacy.add(algo.replace("_", " ").title())
            continue
        grouped.setdefault((route, algo), []).append(meta)

    cells: list[MatrixCell] = []
    for route in route_list:
        selection = selections.get(route)
        evaluated = {c.name: c for c in candidates_by_route.get(route, ())}
        for algo in PRIMARY_ALGORITHMS:
            versions = sorted(
                grouped.get((route, algo), []),
                key=lambda m: _version_tuple(str(m.get("version") or "")),
            )
            current = versions[-1] if versions else None
            # A newer report-only version of the same family must not stand in
            # for the candidate the policy actually selected. Use the recorded
            # winner as this family's current cell when it is one of the versions.
            if selection and selection.algorithm == algo and selection.selected_candidate:
                match = next(
                    (
                        m
                        for m in versions
                        if str(m.get("name") or "") == selection.selected_candidate
                        and str(m.get("version") or "") == selection.version
                    ),
                    None,
                )
                if match is not None:
                    current = match
            name = str((current or {}).get("name") or "")
            current_version = str((current or {}).get("version") or "")
            evaluation = evaluated.get(name)
            vm = _validation_metrics(current) if current else {}
            tm = _test_metrics(current) if current else {}
            evidence = _evidence_class(current) if current else "INSUFFICIENT_EVIDENCE"
            selected = bool(
                selection
                and name
                and selection.selected_candidate == name
                and selection.version == current_version
            )
            artifact = (
                _provenance_text(current, "artifact_sha256") if current else ""
            )
            artifact_path = _artifact_for(base, current)
            limitations = _provenance_text(
                current, "known_limitations", "defects", "split_description"
            )
            dataset_fp = _provenance_text(
                current,
                "dataset_identity",
                "dataset_manifest_digest",
                "dataset_digest",
            )
            split_fp = _provenance_text(
                current, "split_description", "split_manifest_digest", "split_fingerprint"
            )
            cohort = f"{dataset_fp}|{split_fp}" if dataset_fp and split_fp else ""
            route_cohorts.setdefault(route, []).append(cohort)
            candidate_id = (
                f"{route}/{algo}/{name}@v{current.get('version', '')}"
                if current
                else ""
            )
            schema_hash = _provenance_text(
                current, "feature_schema_sha256", "schema_id"
            )
            proof = manifest.record(route, algo) if manifest else None
            artifact_load_success = bool(proof.load_success) if proof else None
            schema_match_success = bool(proof.schema_match) if proof else None
            inference_success = bool(proof.inference_success) if proof else None
            proof_ok = bool(
                proof
                and proof.candidate_id == candidate_id
                and proof.artifact_sha256 == artifact
                and proof.schema_id == schema_hash
                and proof.load_success
                and proof.schema_match
                and proof.inference_success
            )
            ineligible = evaluation.ineligible_reason if evaluation else ""
            if current is None:
                blocker = blocked.get(route)
                if blocker:
                    state = "INSUFFICIENT_DATA"
                    training_status = "INSUFFICIENT_DATA"
                    reason = blocker
                else:
                    state = "UNAVAILABLE"
                    training_status = "UNAVAILABLE"
                    reason = f"No {algo} candidate is registered for route '{route}'."
                evaluation_status = "NOT_EVALUATED"
            else:
                training_status = "TRAINED"
                if selected:
                    state = "SELECTED"
                elif evidence == "validated":
                    state = "VALIDATED"
                elif evidence == "provisional" or vm:
                    state = "TRAINED"
                else:
                    state = "INSUFFICIENT_EVIDENCE"
                evaluation_status = (
                    "VALIDATED" if evidence == "validated" else "PROVISIONAL" if vm else "UNVALIDATED"
                )
                reason = (
                    selection.selection_reason
                    if selected and selection
                    else ineligible
                    or ("Registered for this route but not selected by the automatic policy.")
                )
            eligible_note = ""
            if evaluation and not evaluation.eligible:
                eligible_note = ineligible

            cells.append(
                MatrixCell(
                    route=route,
                    algorithm=algo,
                    file_type=ROUTE_FILE_TYPES.get(route, "unknown"),
                    state=state,
                    candidate_id=candidate_id,
                    candidate_name=name,
                    candidate_version=str((current or {}).get("version") or ""),
                    training_status=training_status,
                    evaluation_status=evaluation_status,
                    dataset_fingerprint=dataset_fp,
                    split_fingerprint=split_fp,
                    feature_schema_hash=schema_hash,
                    accuracy=_numeric(vm, "accuracy"),
                    balanced_accuracy=_numeric(vm, "balanced_accuracy"),
                    precision=_numeric(vm, "precision"),
                    recall=_numeric(vm, "recall"),
                    f1=_numeric(vm, "f1"),
                    macro_f1=_numeric(vm, "macro_f1"),
                    mcc=_numeric(vm, "mcc"),
                    roc_auc=_numeric(vm, "roc_auc", "auc_roc"),
                    pr_auc=_numeric(vm, "pr_auc", "auc_pr", "average_precision"),
                    false_positive_rate=_numeric(vm, "false_positive_rate", "fpr"),
                    false_negative_rate=_numeric(vm, "false_negative_rate", "fnr"),
                    validation_samples=int(vm.get("validation_samples", vm.get("samples", 0))) or None,
                    test_samples=int(tm["test_samples"]) if "test_samples" in tm else None,
                    artifact_sha256=artifact,
                    selected=selected,
                    selection_reason=(
                        selection.selection_reason if selected and selection else ""
                    ),
                    selected_algorithm=(
                        selection.algorithm if selected and selection else None
                    ),
                    enforcement_mode=(
                        selection.enforcement_mode
                        if selected and selection
                        else _enforcement_mode(current) if current else "report_only"
                    ),
                    evidence_class=evidence,
                    ineligible_reason=eligible_note,
                    reason=reason,
                    historical_version_count=max(0, len(versions) - 1),
                    validation_metrics=vm,
                    test_metrics=tm,
                    artifact_present=artifact_path is not None,
                    limitations=limitations,
                    technical_availability=proof_ok,
                    verification_status=(
                        "verified"
                        if proof_ok
                        else "stale"
                        if proof
                        else "unverified"
                    ),
                    verification_timestamp=proof.verified_at if proof else None,
                    verification_failure=(
                        "" if proof_ok else (proof.failure_reason if proof else "no verification record")
                    ),
                    evaluation_cohort_id=cohort,
                    artifact_load_success=artifact_load_success,
                    schema_match_success=schema_match_success,
                    inference_success=inference_success,
                    validation_class_distribution=_validation_class_distribution(current),
                    dataset_identity=dataset_fp,
                    split_description=split_fp,
                )
            )

    final_cells: list[MatrixCell] = []
    for cell in cells:
        cohorts = route_cohorts.get(cell.route, [])
        if len(cohorts) == 3 and all(cohorts) and len(set(cohorts)) == 1:
            comparison_status = "comparable"
        elif any(cohorts):
            comparison_status = "incomparable"
        else:
            comparison_status = "insufficient_evidence"
        final_cells.append(replace(cell, comparison_status=comparison_status))

    return MatrixReport(
        cells=tuple(final_cells),
        legacy_baselines=sorted(legacy),
        policy_version=SELECTION_POLICY_VERSION,
    )
