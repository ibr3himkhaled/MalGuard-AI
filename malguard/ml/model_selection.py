"""Per-format AI model selection manager.

Single authoritative component for selecting the algorithm and compatible
model artifact for each production format route. Selection is deterministic,
evidence-based (validation metrics only -- never test-set, which guards
against the documented test-set selection leakage defect), and persisted to
``models/route_selections.json`` so it survives application restarts.

The manager wraps existing infrastructure -- :class:`ModelRegistry`, the
compatibility matrix in :mod:`malguard.ml.compatibility`, sidecar integrity
checks in :mod:`malguard.ml.discovery`, and the recorded validation metrics in
each sidecar -- rather than replacing it. Nothing in this module retrains,
overwrites, or deletes model artifacts, datasets, or schemas.
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from functools import cmp_to_key
from pathlib import Path
from typing import Any, Sequence

from malguard.ml.compatibility import (
    FileFormat,
    get_compatibility,
)
from malguard.ml.discovery import sidecar_violations
from malguard.ml.enforcement import decide_enforcement
from malguard.ml.pe_subtypes import parse_supported_subtypes
from malguard.ml.registry.model_registry import ModelRegistry
from malguard.ml.verification import load_manifest

__all__ = [
    "ModelSelectionManager",
    "SelectionRecord",
    "CandidateEvaluation",
    "RouteSelection",
    "SELECTION_POLICY_VERSION",
    "route_selections_path",
    "selection_history_path",
    "PE_SUBTYPE_ROUTES",
    "pe_route_for_subtype",
    "_compare_candidates",
]

SELECTION_POLICY_VERSION = "3.0.0"

logger = logging.getLogger(__name__)

#: Quality gates for automatic selection. A candidate whose recorded validation
#: evidence falls below the recall floor or above the FPR ceiling is ineligible,
#: however good its accuracy looks. ``None`` means the metric was not recorded
#: and is reported as missing rather than silently treated as passing.
MIN_SELECTION_RECALL = 0.50
MAX_SELECTION_FALSE_POSITIVE_RATE = 0.20

#: Only the three primary families may win automatic selection. Legacy
#: algorithms are kept as rollback baselines and reported separately.
PRIMARY_ALGORITHM_FAMILIES: tuple[str, ...] = ("Random Forest", "XGBoost", "LightGBM")

#: Production routes the executor serves, authoritative list.
#: ``universal`` is excluded -- it is retired from scoring.
#: ``script`` is the legacy analyzer family; the reviewed PowerShell candidate
#: is served by the first-class ``powershell`` route instead.
#: ``apk`` and ``powershell`` are central routes whose candidates are discovered
#: by :mod:`malguard.ml.apk_candidate` and
#: :mod:`malguard.ml.powershell_candidate` respectively, then served by their
#: dedicated extractor/scorer.
#: ``archive`` dispatches to its per-format routes (zip, rar, sevenzip, tar,
#: gzip).
PRODUCTION_ROUTES: tuple[str, ...] = (
    "pe",
    "pdf",
    "elf",
    "msi",
    "legacy_office",
    "legacy_word",
    "legacy_powerpoint",
    "powerpoint_ooxml",
    "docx_ooxml",
    "docm_ooxml",
    "xlsx_ooxml",
    "xlsm_ooxml",
    "zip",
    "rar",
    "sevenzip",
    "tar",
    "gzip",
    "win64",
    "apk",
    "powershell",
)

#: Map route (target_analyzer) → file type it serves, from the compatibility
#: matrix. Unknown routes map to ``UNKNOWN``.
ROUTE_FILE_TYPES: dict[str, str] = {
    "pe": FileFormat.PE.value,
    "pdf": FileFormat.PDF.value,
    "elf": FileFormat.ELF.value,
    "msi": FileFormat.MSI.value,
    "apk": FileFormat.APK.value,
    "powershell": FileFormat.SCRIPT.value,
    "script": FileFormat.SCRIPT.value,
    "archive": FileFormat.ARCHIVE.value,
    "legacy_office": FileFormat.LEGACY_OFFICE.value,
    "legacy_word": FileFormat.LEGACY_OFFICE.value,
    "legacy_powerpoint": FileFormat.LEGACY_OFFICE.value,
    "powerpoint_ooxml": FileFormat.OOXML.value,
    "docx_ooxml": FileFormat.OOXML.value,
    "docm_ooxml": FileFormat.OOXML.value,
    "xlsx_ooxml": FileFormat.OOXML.value,
    "xlsm_ooxml": FileFormat.OOXML.value,
    "zip": FileFormat.ARCHIVE.value,
    "rar": FileFormat.ARCHIVE.value,
    "sevenzip": FileFormat.ARCHIVE.value,
    "tar": FileFormat.ARCHIVE.value,
    "gzip": FileFormat.ARCHIVE.value,
    "win64": FileFormat.PE.value,
}

#: The central route that owns each detected PE subtype's candidates. Win64 has
#: its own route because ``win64_candidate`` was registered under it; Win32 and
#: .NET candidates are registered under the generic ``pe`` route. Selection for
#: an upload is always scoped to its detected subtype, so one route table can
#: hold several subtypes without one of them becoming the format default.
PE_SUBTYPE_ROUTES: dict[str, str] = {
    "win32": "pe",
    "win64": "win64",
    "dotnet": "pe",
}


def pe_route_for_subtype(subtype: str | None) -> str | None:
    """Central route that owns ``subtype``'s candidates, or ``None`` if unknown."""
    value = (subtype or "").strip().lower()
    return PE_SUBTYPE_ROUTES.get(value)


def route_selections_path(model_dir: Path | None = None) -> Path:
    """Path to the persisted per-route selection file."""
    from config.settings import settings

    base = model_dir or Path(settings.model_dir)
    return base / "route_selections.json"


def selection_history_path(model_dir: Path | None = None) -> Path:
    """Path to the append-only selection history file."""
    from config.settings import settings

    base = model_dir or Path(settings.model_dir)
    return base / "selection_history.jsonl"


@dataclass(frozen=True)
class CandidateEvaluation:
    """One candidate's evaluation for a route."""

    name: str
    version: str
    target_analyzer: str
    algorithm: str
    artifact_sha256: str | None
    schema_id: str | None
    feature_count: int
    is_active: bool
    experimental: bool | None
    report_only: bool
    status: str
    #: Validation metrics read from the sidecar (never test metrics).
    validation_metrics: dict[str, float] = field(default_factory=dict)
    #: Evidence class: "validated", "provisional", or "INSUFFICIENT_EVIDENCE".
    evidence_class: str = "INSUFFICIENT_EVIDENCE"
    #: Why the candidate is ineligible, empty when eligible.
    ineligible_reason: str = ""
    #: Whether the candidate passes capability + contract + quality gates.
    eligible: bool = False
    #: Artifact loaded, bound to the route schema, and inferred in the manifest.
    technical_available: bool = False
    #: Route-specific dataset + split identity used for a fair three-way comparison.
    cohort_id: str = ""
    #: Number of genuine validation samples behind the recorded metrics.
    validation_samples: int = 0
    #: Exact quality/contract gates this candidate fails.
    quality_gate_failures: tuple[str, ...] = ()
    #: Whether this candidate's evidence is comparable with its route rivals.
    comparison_status: str = "insufficient_evidence"
    #: Configured enforcement mode from the sidecar, and the mode that actually
    #: applies after maturity/approval gates. Both are carried so the API can
    #: show the difference instead of collapsing them into one label.
    configured_enforcement_mode: str = "report_only"
    effective_enforcement_mode: str = "report_only"
    enforcement_eligible: bool = False
    enforcement_reason: str = ""
    #: Absolute path of the verified artifact when it lives outside ``model_dir``
    #: (the APK candidate is staged in ``experiments/``). Empty for registry models.
    artifact_path: str = ""
    #: Absolute path of the sidecar that describes ``artifact_path`` when the
    #: file name does not follow the artifact's stem (PowerShell's tracked
    #: experiment artifact). Empty for registry models.
    sidecar_path: str = ""


@dataclass(frozen=True)
class SelectionRecord:
    """The persisted selection for one route."""

    route: str
    selected_candidate: str | None
    version: str | None
    algorithm: str | None
    artifact_sha256: str | None
    schema_id: str | None
    selection_policy_version: str
    selection_reason: str
    selected_at: str
    evidence_class: str
    enforcement_mode: str
    effective_enforcement_mode: str = "report_only"
    enforcement_eligible: bool = False
    enforcement_reason: str = ""
    override: dict[str, Any] | None = None
    #: "quality_pass" (Tier 1) or "provisional" (Tier 2).
    selection_tier: str = "provisional"
    #: "active" or "degraded" — degraded is never validated or approved.
    selection_status: str = "degraded"
    quality_gate_failures: tuple[str, ...] = ()
    comparison_status: str = "insufficient_evidence"

    def as_dict(self) -> dict[str, Any]:
        return {
            "route": self.route,
            "selected_candidate": self.selected_candidate,
            "version": self.version,
            "algorithm": self.algorithm,
            "artifact_sha256": self.artifact_sha256,
            "schema_id": self.schema_id,
            "selection_policy_version": self.selection_policy_version,
            "selection_reason": self.selection_reason,
            "selected_at": self.selected_at,
            "evidence_class": self.evidence_class,
            "enforcement_mode": self.enforcement_mode,
            "effective_enforcement_mode": self.effective_enforcement_mode,
            "enforcement_eligible": self.enforcement_eligible,
            "enforcement_reason": self.enforcement_reason,
            "override": self.override,
            "selection_tier": self.selection_tier,
            "selection_status": self.selection_status,
            "quality_gate_failures": list(self.quality_gate_failures),
            "comparison_status": self.comparison_status,
        }


@dataclass(frozen=True)
class RouteSelection:
    """Full per-route selection picture, including all candidates."""

    route: str
    file_type: str
    selection: SelectionRecord | None
    candidates: tuple[CandidateEvaluation, ...]
    eligible_candidates: tuple[CandidateEvaluation, ...]
    selected_index: int | None
    #: Configured mode from the winner's sidecar (kept for backward compatibility).
    enforcement_mode: str
    #: The mode that actually applies after maturity/approval gates.
    effective_enforcement_mode: str = "report_only"
    enforcement_eligible: bool = False
    enforcement_reason: str = ""


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _version_key(version: str | None) -> tuple[tuple[int, ...], str]:
    """Sortable semantic version key."""
    text = str(version or "")
    import re

    parts = tuple(int(p) for p in re.findall(r"\d+", text))
    return parts, text


def _artifact_digest(model_dir: Path, name: str, version: str) -> str | None:
    """SHA-256 of the sidecar-bound artifact, or None if not verifiable."""
    from malguard.ml.provenance import sha256_file

    sidecar = model_dir / f"{name}_v{version}.json"
    artifact = model_dir / f"{name}_v{version}.joblib"
    if not sidecar.exists() or not artifact.exists():
        return None
    try:
        meta = json.loads(sidecar.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    recorded = (meta.get("provenance") or {}).get("artifact_sha256")
    if not recorded:
        return None
    try:
        actual = sha256_file(artifact)
    except OSError:
        return None
    return actual if str(recorded).lower() == str(actual).lower() else None


def _validation_metrics(sidecar: dict[str, Any]) -> dict[str, float]:
    """Extract validation metrics from a sidecar, never test metrics.

    Looks in, in order:
    1. ``metrics.validation`` (PE win32/win64 format)
    2. ``provenance.evaluation_report.validation_metrics`` (Office OOXML format)
    3. ``provenance.evaluation_report.validation`` (MSI format)
    4. ``provenance.evaluation_report.threshold_selection.selected`` (archive format)

    Test metrics (``metrics.test_*``, ``evaluation_report.test``) are
    deliberately never returned -- they must not influence selection.
    """
    m = sidecar.get("metrics") or {}
    v = m.get("validation")
    if isinstance(v, dict):
        return {k: float(val) for k, val in v.items() if isinstance(val, (int, float))}

    prov = sidecar.get("provenance") or {}
    er = prov.get("evaluation_report") or {}
    v = er.get("validation_metrics")
    if isinstance(v, dict):
        return {k: float(val) for k, val in v.items() if isinstance(val, (int, float))}

    v = er.get("validation")
    if isinstance(v, dict):
        return {k: float(val) for k, val in v.items() if isinstance(val, (int, float))}

    ts = er.get("threshold_selection") or {}
    v = ts.get("selected")
    if isinstance(v, dict):
        return {k: float(val) for k, val in v.items() if isinstance(val, (int, float))}

    return {}


def _evidence_class(sidecar: dict[str, Any]) -> str:
    """Evidence class for selection: "validated", "provisional", or "INSUFFICIENT_EVIDENCE".

    A/B (independently reproduced / original split) → validated.
    C (training-time only) → provisional.
    D / unprovenanced → INSUFFICIENT_EVIDENCE only when there is truly no
    validation evidence at all. A candidate that has recorded validation metrics
    but no explicit evidence class is treated as provisional (some evidence,
    not independently reproduced).
    """
    prov = sidecar.get("provenance") or {}
    worst = str(prov.get("worst_evidence_class") or "").lower()
    pm = prov.get("metrics") or {}
    vm = _validation_metrics(sidecar)
    has_metrics = bool(vm)

    # Explicit worst evidence class takes precedence.
    if worst in ("a", "b"):
        return "validated"
    if worst == "c":
        return "provisional"
    if worst == "d":
        return "INSUFFICIENT_EVIDENCE"

    # No explicit class: inspect per-metric evidence classes.
    best = None
    for _name, entry in pm.items():
        if isinstance(entry, dict):
            ec = str(entry.get("evidence_class") or "").upper()
            if ec in ("A", "B"):
                best = "validated"
            elif ec == "C" and best != "validated":
                best = "provisional"
            elif ec == "D":
                best = "INSUFFICIENT_EVIDENCE"
    if best:
        return best

    # Fallback: has validation metrics → provisional; none → insufficient.
    if has_metrics:
        return "provisional"
    return "INSUFFICIENT_EVIDENCE"


def _enforcement_mode(sidecar: dict[str, Any]) -> str:
    """The configured (requested) enforcement mode from the sidecar.

    Delegates to the central decision so the recorded mode and the effective
    mode are always read from the same fail-closed eye. Configuration is not
    approval; the effective mode is recorded separately.
    """
    return decide_enforcement(sidecar).configured_mode


def _provenance_text(meta: dict[str, Any], *keys: str) -> str:
    """First non-empty provenance (or top-level) value among ``keys``."""
    prov = meta.get("provenance") or {}
    for key in keys:
        value = prov.get(key) or meta.get(key)
        if value:
            return str(value)
    return ""


def _evaluation_cohort(meta: dict[str, Any]) -> str:
    """Dataset + split identity recorded by the trainer for fair comparison."""
    dataset = _provenance_text(
        meta, "dataset_identity", "dataset_manifest_digest", "dataset_digest"
    )
    split = _provenance_text(
        meta, "split_description", "split_manifest_digest", "split_fingerprint"
    )
    return f"{dataset}|{split}" if dataset and split else ""


def _algorithm(sidecar: dict[str, Any]) -> str:
    """Normalise the model_type to one of the three supported families."""
    model_type = str(sidecar.get("model_type") or "").lower()
    if "random_forest" in model_type:
        return "Random Forest"
    if "xgboost" in model_type:
        return "XGBoost"
    if "lightgbm" in model_type:
        return "LightGBM"
    return model_type.title() or "Unknown"


def _candidate_evaluations(
    model_dir: Path, route: str, candidates: list[dict[str, Any]]
) -> tuple[CandidateEvaluation, ...]:
    """Evaluate every candidate for a route: eligibility + evidence."""
    manifest = load_manifest()

    def build(meta: dict[str, Any]) -> CandidateEvaluation:
        name = str(meta.get("name") or "")
        version = str(meta.get("version") or "")
        target = str(meta.get("target_analyzer") or route)
        algo = _algorithm(meta)
        artifact_sha = _artifact_digest(model_dir, name, version) or (
            str(meta.get("_artifact_sha256") or "") or None
        )
        artifact_path = str(meta.get("_artifact_path") or "")
        sidecar_path = str(meta.get("_sidecar_path") or "")
        schema_id = (
            (meta.get("provenance") or {}).get("schema_id")
            or meta.get("schema_id")
            or meta.get("contract_schema_id")
        )
        schema_hash = _provenance_text(
            meta, "feature_schema_sha256", "schema_id", "contract_schema_id"
        )
        recorded_sha = _provenance_text(meta, "artifact_sha256")
        candidate_id = f"{route}/{algo}/{name}@v{version}"
        proof = manifest.record(route, algo) if manifest else None
        technical_available = bool(
            proof
            and proof.candidate_id == candidate_id
            and proof.artifact_sha256 == recorded_sha
            and proof.schema_id == schema_hash
            and proof.load_success
            and proof.schema_match
            and proof.inference_success
        )
        cohort_id = _evaluation_cohort(meta)
        feature_count = len(meta.get("feature_names") or [])
        is_active = bool(meta.get("is_active"))
        experimental = meta.get("experimental")
        report_only = bool(meta.get("report_only"))
        status = str(meta.get("status") or "")

        file_type = ROUTE_FILE_TYPES.get(route, FileFormat.UNKNOWN.value)
        target = str(meta.get("target_analyzer") or route)
        compat = get_compatibility(target)
        if compat is None:
            # Target analyzer not in the compatibility matrix (e.g. "pe" for the
            # generic PE route, handled by subtype routing). Since candidates
            # are filtered to target_analyzer == route, this is a match.
            capability_ok = True
        else:
            capability_ok = bool(compat.supports(file_type))
        violations = sidecar_violations(meta)
        contract_ok = not violations

        # Eligibility: capability match + contract verified + evidence sufficient
        # + one of the three primary families.
        reasons: list[str] = []
        if algo not in PRIMARY_ALGORITHM_FAMILIES:
            reasons.append(
                f"{algo!r} is a legacy algorithm and is not eligible for automatic "
                "selection among the three primary families"
            )
        if not capability_ok:
            reasons.append(
                f"capability record for {target!r} does not cover {file_type!r}"
            )
        if not contract_ok:
            reasons.append(f"contract verification failed: {'; '.join(violations)}")

        evidence = _evidence_class(meta)
        if evidence == "INSUFFICIENT_EVIDENCE":
            reasons.append("no trustworthy evaluation evidence")
        enforcement = decide_enforcement(
            meta,
            evidence_class=evidence,
            is_active=is_active,
        )

        vm = _validation_metrics(meta)
        eligible = (
            capability_ok
            and contract_ok
            and evidence != "INSUFFICIENT_EVIDENCE"
            and algo in PRIMARY_ALGORITHM_FAMILIES
        )

        # Quality gates. Accuracy alone never qualifies a candidate: a model can
        # score well overall by missing most positives or flooding false alarms.
        # Failing these does NOT remove route coverage — such a candidate stays
        # selectable as a provisional Tier 2 winner, clearly marked as degraded.
        gate_failures: list[str] = []
        recall = vm.get("recall")
        if recall is None and (
            "false_positive_rate" in vm or "fpr" in vm
        ):
            # A candidate that records a false-positive rate but no validation
            # recall has not measured the gate it must clear. This is APK v0.3.0
            # today: it records validation MCC and the F-Droid benign FPR only.
            gate_failures.append(
                "validation recall is not recorded, so the recall quality gate "
                "cannot be passed"
            )
            eligible = False
        elif isinstance(recall, (int, float)) and float(recall) < MIN_SELECTION_RECALL:
            gate_failures.append(
                f"validation recall {recall:.4f} is below the required "
                f"{MIN_SELECTION_RECALL:.2f}"
            )
            eligible = False
        fpr = vm.get("false_positive_rate", vm.get("fpr"))
        if isinstance(fpr, (int, float)) and float(fpr) > MAX_SELECTION_FALSE_POSITIVE_RATE:
            gate_failures.append(
                f"validation false-positive rate {fpr:.4f} exceeds the allowed "
                f"{MAX_SELECTION_FALSE_POSITIVE_RATE:.2f}"
            )
            eligible = False
        reasons.extend(gate_failures)

        samples = vm.get("validation_samples", vm.get("samples", 0))
        validation_samples = int(samples) if isinstance(samples, (int, float)) else 0

        return CandidateEvaluation(
            name=name,
            version=version,
            target_analyzer=target,
            algorithm=algo,
            artifact_sha256=artifact_sha,
            schema_id=schema_id,
            feature_count=feature_count,
            is_active=is_active,
            experimental=experimental,
            report_only=report_only,
            status=status,
            validation_metrics=vm,
            evidence_class=evidence,
            ineligible_reason="; ".join(reasons),
            eligible=eligible,
            technical_available=technical_available,
            cohort_id=cohort_id,
            validation_samples=validation_samples,
            quality_gate_failures=tuple(gate_failures),
            configured_enforcement_mode=enforcement.configured_mode,
            effective_enforcement_mode=enforcement.effective_mode,
            enforcement_eligible=enforcement.enforceable,
            enforcement_reason=enforcement.reason,
            artifact_path=artifact_path,
            sidecar_path=sidecar_path,
        )

    return tuple(build(m) for m in candidates)


#: Higher-is-better metrics, in documented ranking order.
_HIGHER_BETTER_METRICS = (
    "mcc",
    "macro_f1",
    "balanced_accuracy",
    "recall",
    "precision",
    "pr_auc",
    "average_precision",
    "auc_pr",
    "roc_auc",
    "auc_roc",
    "accuracy",
    "f1",
)
#: Lower-is-better metrics, ranked after the primary quality measures.
_LOWER_BETTER_METRICS = (
    "false_positive_rate",
    "fpr",
    "false_negative_rate",
)


def _compare_candidates(
    a: CandidateEvaluation,
    b: CandidateEvaluation,
) -> int:
    """Total order over candidates for one route: negative when ``a`` wins.

    Policy v3, applied independently per route:

    1. Tier: a candidate passing every quality gate (Tier 1) outranks one that
       fails a gate (Tier 2), whatever its raw MCC.
    2. Comparable route cohorts before incomparable or unevidenced ones.
    3. Evidence class: validated > provisional > insufficient.
    4. Evidence adequacy: more recorded validation samples wins; a bare high MCC
       on a tiny or defective split cannot outrank stronger evidence.
    5. MCC → macro F1 → balanced accuracy → recall → precision → PR-AUC →
       ROC-AUC → accuracy → F1, then lower FPR/FNR.
    6. Active before inactive, then semantic version, then name, then version.

    Test-set metrics are never read. Missing metrics sort below recorded ones.
    """
    if a.eligible != b.eligible:
        return -1 if a.eligible else 1

    comparison_rank = {"comparable": 2, "incomparable": 1, "insufficient_evidence": 0}
    ra, rb = comparison_rank.get(a.comparison_status, 0), comparison_rank.get(b.comparison_status, 0)
    if ra != rb:
        return -1 if ra > rb else 1

    evidence_rank = {"validated": 2, "provisional": 1, "INSUFFICIENT_EVIDENCE": 0}
    ra, rb = evidence_rank.get(a.evidence_class, 0), evidence_rank.get(b.evidence_class, 0)
    if ra != rb:
        return -1 if ra > rb else 1

    if a.validation_samples != b.validation_samples:
        return -1 if a.validation_samples > b.validation_samples else 1

    for key in _HIGHER_BETTER_METRICS:
        va = float(a.validation_metrics.get(key, float("-inf")))
        vb = float(b.validation_metrics.get(key, float("-inf")))
        if va != vb:
            return -1 if va > vb else 1
    for key in _LOWER_BETTER_METRICS:
        va = float(a.validation_metrics.get(key, float("inf")))
        vb = float(b.validation_metrics.get(key, float("inf")))
        if va != vb:
            return -1 if va < vb else 1

    if a.is_active != b.is_active:
        return -1 if a.is_active else 1
    ka, kb = _version_key(a.version), _version_key(b.version)
    if ka != kb:
        return -1 if ka > kb else 1
    if a.name != b.name:
        return -1 if a.name < b.name else 1
    if a.version != b.version:
        return -1 if a.version < b.version else 1
    return 0


# Backwards-compatible name used by the earlier policy tests and callers.
_compare = _compare_candidates


def _restore_recorded(
    route: str,
    payload: dict[str, Any] | None,
    candidates: tuple[CandidateEvaluation, ...],
) -> tuple[SelectionRecord | None, CandidateEvaluation | None]:
    """Recover a persisted selection that is still safe to act on.

    A recorded decision is authoritative for inference, but only while its
    candidate still exists, the recording uses the current policy, and the
    candidate is either still eligible or was an explicit administrator
    override. Anything else falls back to the automatic winner so new evidence
    can never be masked by a stale file.
    """
    if not payload or not isinstance(payload, dict):
        return None, None
    fields = SelectionRecord.__dataclass_fields__
    # ``route`` is the mapping key on disk, not a value inside the record.
    values = {**payload, "route": route}
    try:
        record = SelectionRecord(**{k: v for k, v in values.items() if k in fields})
    except TypeError:
        return None, None
    if isinstance(record.quality_gate_failures, list):
        record = replace(record, quality_gate_failures=tuple(record.quality_gate_failures))
    if record.selection_policy_version != SELECTION_POLICY_VERSION:
        return None, None
    if not record.selected_candidate or not record.version:
        return None, None
    match = next(
        (
            c
            for c in candidates
            if c.name == record.selected_candidate and c.version == record.version
        ),
        None,
    )
    if match is None:
        return None, None
    # Governance can change without a new selection being recorded. Refresh the
    # effective mode from the current candidate record so a stale persisted
    # ``full_enforcement`` can never outlive a withdrawn approval.
    record = replace(
        record,
        effective_enforcement_mode=match.effective_enforcement_mode,
        enforcement_eligible=match.enforcement_eligible,
        enforcement_reason=match.enforcement_reason,
    )
    if not record.override and not match.eligible:
        # A provisional winner is legitimate when a primary-family artifact was
        # verified executable; it is never validated or approved. Legacy
        # baselines remain ineligible for automatic selection.
        if not (
            record.selection_tier == "provisional"
            and match.technical_available
            and match.algorithm in PRIMARY_ALGORITHM_FAMILIES
        ):
            return None, None
    return record, match


def _route_comparison_status(candidates: tuple[CandidateEvaluation, ...]) -> str:
    """Whether a route's three families were evaluated on the same split."""
    cohorts_by_family: dict[str, set[str]] = {}
    for candidate in candidates:
        if candidate.cohort_id:
            cohorts_by_family.setdefault(candidate.algorithm, set()).add(
                candidate.cohort_id
            )
    if any(
        len(cohorts_by_family.get(family, ())) != 1
        for family in PRIMARY_ALGORITHM_FAMILIES
    ):
        return "insufficient_evidence"
    distinct = {next(iter(cohorts_by_family[f])) for f in PRIMARY_ALGORITHM_FAMILIES}
    return "comparable" if len(distinct) == 1 else "incomparable"


class ModelSelectionManager:
    """Select the best eligible model candidate for each production route.

    All state is derived from sidecars on disk plus the persisted selection
    file. Nothing here mutates model artifacts, datasets, or schemas.
    """

    def __init__(
        self,
        model_dir: Path | None = None,
        *,
        registry: ModelRegistry | None = None,
        extra_model_dirs: Sequence[Path] | None = None,
    ) -> None:
        from config.settings import settings

        self.model_dir = Path(model_dir or settings.model_dir)
        self.registry = registry or ModelRegistry(self.model_dir)
        #: Additional sidecar directories that hold candidates the router can
        #: name (the experimental registry in a real deployment). Selection must
        #: consider the same pool, or an experiments-only candidate would be
        #: routed but never selected.
        self.extra_model_dirs = tuple(
            dict.fromkeys(
                Path(path)
                for path in (extra_model_dirs or ())
                if Path(path) != self.model_dir
            )
        )
        self._route_cache: dict[str, RouteSelection] = {}

    # ---------------------------------------------------------------- discovery

    def discover_routes(self) -> tuple[str, ...]:
        """Authoritative production route inventory, discovered from the registry.

        The configured routes are the floor, never the ceiling: every route with
        a registered candidate sidecar is added, so a newly trained format cannot
        silently disappear from the matrix. Contracts that are not registry
        routes (``universal``, ``archive``, ``script``) are excluded. ``apk``
        and ``powershell`` are first-class routes discovered by
        :mod:`malguard.ml.apk_candidate` and
        :mod:`malguard.ml.powershell_candidate`, both resolved from
        ``models/``.
        """
        excluded = {"universal", "archive", "script"}
        discovered: set[str] = set(PRODUCTION_ROUTES)
        for meta_path in sorted(self.model_dir.glob("*.json")):
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                continue
            if not isinstance(meta, dict):
                continue
            route = str(meta.get("target_analyzer") or "").strip().lower()
            if route and route not in excluded:
                discovered.add(route)
        return tuple(sorted(discovered))

    def discover_candidates(self, route: str) -> list[dict[str, Any]]:
        """All sidecars whose ``target_analyzer`` matches ``route``.

        Read directly from the model directory (never unpickling artifacts),
        filtered to well-shaped sidecars with matching target_analyzer.
        ``apk`` and ``powershell`` delegate to their reviewed discovery
        adapters, which read their dedicated pairs from ``models/``.
        """
        if route == "apk":
            from malguard.ml.apk_candidate import discover_apk_candidates

            return discover_apk_candidates(self.model_dir)
        if route == "powershell":
            from malguard.ml.powershell_candidate import (
                discover_powershell_candidates,
            )

            return discover_powershell_candidates(self.model_dir)
        found: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()
        # Only PE routes are served from two registries: the subtype router
        # already scans both, and a candidate staged in experiments must be
        # selectable. Other formats keep resolving from the production
        # directory alone, as the engine that loads them does.
        directories = (
            (self.model_dir, *self.extra_model_dirs)
            if route in ("pe", "win64")
            else (self.model_dir,)
        )
        for directory in directories:
            for meta_path in sorted(directory.glob("*.json")):
                try:
                    meta = json.loads(meta_path.read_text(encoding="utf-8"))
                except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                    continue
                if not isinstance(meta, dict):
                    continue
                if str(meta.get("target_analyzer") or "").strip().lower() != route:
                    continue
                # Name shape must look like a registry sidecar.
                stem = meta_path.stem
                import re

                if not re.match(
                    r"^[A-Za-z0-9][A-Za-z0-9_]*_v[0-9][0-9A-Za-z.]*$", stem
                ):
                    continue
                key = (str(meta.get("name") or ""), str(meta.get("version") or ""))
                if key in seen:
                    continue
                seen.add(key)
                if directory != self.model_dir:
                    meta = dict(meta)
                    meta["_artifact_path"] = str(meta_path.with_suffix(".joblib"))
                    recorded = (meta.get("provenance") or {}).get("artifact_sha256")
                    if recorded:
                        meta["_artifact_sha256"] = str(recorded)
                found.append(meta)
        found.sort(key=lambda m: (str(m.get("name") or ""), str(m.get("version") or "")))
        return found

    # ---------------------------------------------------------------- evaluation

    def evaluate_candidates(
        self, route: str, *, subtype: str | None = None
    ) -> RouteSelection:
        """Evaluate every candidate for ``route`` and pick exactly one winner.

        With ``subtype`` set, the pool is narrowed to candidates that declare
        that PE subtype and the selection is persisted under ``route/subtype``.
        That keeps a PE upload's winner tied to the architecture actually
        detected, instead of letting the generic ``pe`` route's default model
        answer every PE. Tier 1 candidates pass every quality gate; when none do,
        the best technically executable candidate is selected provisionally so the
        route keeps analysis coverage without claiming validation. Results are
        cached per instance and the automatic winner is persisted for inference.
        """
        subtype_key = (subtype or "").strip().lower()
        selection_key = f"{route}/{subtype_key}" if subtype_key else route
        if selection_key in self._route_cache:
            return self._route_cache[selection_key]

        meta_list = self.discover_candidates(route)
        if subtype_key:
            meta_list = [
                meta
                for meta in meta_list
                if subtype_key
                in {
                    parsed.value
                    for parsed in parse_supported_subtypes(
                        meta.get("supported_pe_subtypes")
                        or (meta.get("provenance") or {}).get("supported_pe_subtypes")
                    )
                }
            ]
        candidates = _candidate_evaluations(self.model_dir, route, meta_list)
        # Legacy baselines are never automatic winners (design contract). Among
        # the three primary families only, manifest-verified artifacts compete
        # when verification evidence exists; otherwise sidecar evidence is used.
        primary = tuple(
            c for c in candidates if c.algorithm in PRIMARY_ALGORITHM_FAMILIES
        )
        verified = tuple(c for c in primary if c.technical_available)
        pool = verified or primary
        comparison_status = _route_comparison_status(pool)
        pool = tuple(
            replace(c, comparison_status=comparison_status) for c in pool
        )
        candidates = tuple(
            replace(c, comparison_status=comparison_status) for c in candidates
        )
        ranked = sorted(pool, key=cmp_to_key(_compare_candidates))
        recorded, recorded_candidate = _restore_recorded(
            selection_key, self._load_persisted().get(selection_key), candidates
        )
        winner = recorded_candidate or (ranked[0] if ranked else None)

        # Enforcement mode from the winner's sidecar, or "report_only" default
        # when no candidate is selected (safe: nothing is enforced).
        enforcement_mode = "report_only"
        if winner is not None:
            meta = next(
                (
                    m
                    for m in meta_list
                    if str(m.get("name")) == winner.name
                    and str(m.get("version")) == winner.version
                ),
                None,
            )
            if meta is not None:
                enforcement_mode = _enforcement_mode(meta)

        selection: SelectionRecord | None = recorded
        if winner is not None and selection is None:
            tier = "quality_pass" if winner.eligible else "provisional"
            status = "active" if tier == "quality_pass" else "degraded"
            selection = SelectionRecord(
                route=selection_key,
                selected_candidate=winner.name,
                version=winner.version,
                algorithm=winner.algorithm,
                artifact_sha256=winner.artifact_sha256,
                schema_id=winner.schema_id,
                selection_policy_version=SELECTION_POLICY_VERSION,
                selection_reason=self._selection_reason(
                    winner, tuple(ranked), comparison_status
                ),
                selected_at=_utc_now(),
                evidence_class=winner.evidence_class,
                enforcement_mode=enforcement_mode,
                effective_enforcement_mode=winner.effective_enforcement_mode,
                enforcement_eligible=winner.enforcement_eligible,
                enforcement_reason=winner.enforcement_reason,
                override=None,
                selection_tier=tier,
                selection_status=status,
                quality_gate_failures=winner.quality_gate_failures,
                comparison_status=comparison_status,
            )
            payload = self._load_persisted()
            payload[selection_key] = selection.as_dict()
            self._save_persisted(payload)

        result = RouteSelection(
            route=route,
            file_type=ROUTE_FILE_TYPES.get(route, FileFormat.UNKNOWN.value),
            selection=selection,
            candidates=candidates,
            eligible_candidates=tuple(ranked),
            selected_index=(
                next(
                    (i for i, c in enumerate(ranked) if c.name == winner.name and c.version == winner.version),
                    None,
                )
                if winner
                else None
            ),
            enforcement_mode=enforcement_mode,
            effective_enforcement_mode=(
                winner.effective_enforcement_mode if winner is not None else "report_only"
            ),
            enforcement_eligible=(
                winner.enforcement_eligible if winner is not None else False
            ),
            enforcement_reason=(
                winner.enforcement_reason if winner is not None else "no candidate selected"
            ),
        )
        self._route_cache[selection_key] = result
        return result

    def _selection_reason(
        self,
        winner: CandidateEvaluation,
        ranked: tuple[CandidateEvaluation, ...],
        comparison_status: str = "insufficient_evidence",
    ) -> str:
        """Human-readable, non-overclaiming explanation of the automatic winner."""
        vm = winner.validation_metrics
        parts: list[str] = []
        for label, key in (
            ("MCC", "mcc"),
            ("recall", "recall"),
            ("FPR", "false_positive_rate"),
            ("precision", "precision"),
            ("PR-AUC", "pr_auc"),
            ("ROC-AUC", "roc_auc"),
        ):
            if key in vm:
                parts.append(f"{label} {float(vm[key]):.4f}")
        metric_text = ", ".join(parts) if parts else "recorded validation evidence"
        tier_text = (
            "Tier 1 quality-pass"
            if winner.eligible
            else "Tier 2 provisional (quality gate not passed)"
        )
        if len(ranked) == 1:
            basis = (
                f"automatic {tier_text} selection of the only executable "
                f"same-route candidate ({metric_text}); ranked by tier, comparable "
                "evidence, evidence strength, MCC then recall/FPR/precision/AUC"
            )
        else:
            basis = (
                f"automatic {tier_text} winner among {len(ranked)} executable "
                f"same-route candidates ({metric_text}); ranked by tier, comparable "
                "evidence, evidence strength, MCC then recall/FPR/precision/AUC"
            )
        if comparison_status != "comparable":
            basis += (
                "; insufficient evidence to establish a genuine performance "
                "winner because the route's candidates lack a common recorded "
                "dataset and split"
            )
        if winner.quality_gate_failures:
            basis += "; failed gates: " + "; ".join(winner.quality_gate_failures)
        if not winner.eligible:
            if not any(c.eligible for c in ranked):
                basis += "; insufficient evidence of a quality-passing winner"
            basis += (
                ". This selection is degraded and provisional; it is not "
                "validated or approved"
            )
        return basis

    def recalculate_all(self) -> dict[str, SelectionRecord | None]:
        """Recompute and persist the automatic winner for every production route."""
        self._route_cache.clear()
        return {
            route: self.evaluate_candidates(route).selection
            for route in PRODUCTION_ROUTES
        }

    # ---------------------------------------------------------------- public API

    def get_route_selection(
        self, route: str, *, subtype: str | None = None
    ) -> SelectionRecord | None:
        """Current persisted selection for ``route`` (or a PE subtype), or ``None``."""
        result = self.evaluate_candidates(route, subtype=subtype)
        return result.selection

    def get_available_candidates(
        self, route: str, *, subtype: str | None = None
    ) -> tuple[CandidateEvaluation, ...]:
        """All candidates discovered for ``route`` (eligible and ineligible)."""
        return self.evaluate_candidates(route, subtype=subtype).candidates

    def get_eligible_candidates(self, route: str) -> tuple[CandidateEvaluation, ...]:
        """Eligible candidates for ``route``, ranked best first."""
        return self.evaluate_candidates(route).eligible_candidates

    def explain_selection(self, route: str) -> dict[str, Any]:
        """Selection explanation for ``route``: reason, evidence, candidates."""
        result = self.evaluate_candidates(route)
        if result.selection is None:
            return {
                "route": route,
                "status": "unavailable",
                "reason": "no eligible candidate for this route",
                "candidates": [
                    {
                        "label": f"{c.name} v{c.version}",
                        "algorithm": c.algorithm,
                        "evidence_class": c.evidence_class,
                        "ineligible_reason": c.ineligible_reason,
                    }
                    for c in result.candidates
                ],
            }
        sel = result.selection
        return {
            "route": route,
            "status": "selected",
            "selected_candidate": sel.selected_candidate,
            "version": sel.version,
            "algorithm": sel.algorithm,
            "selection_reason": sel.selection_reason,
            "evidence_class": sel.evidence_class,
            "selected_at": sel.selected_at,
            "policy_version": sel.selection_policy_version,
            "candidates": [
                {
                    "label": f"{c.name} v{c.version}",
                    "algorithm": c.algorithm,
                    "evidence_class": c.evidence_class,
                    "eligible": c.eligible,
                    "validation_metrics": c.validation_metrics,
                    "ineligible_reason": c.ineligible_reason,
                }
                for c in result.candidates
            ],
        }

    def get_selection_history(self, route: str | None = None) -> list[dict[str, Any]]:
        """Append-only selection history, optionally filtered by route."""
        path = selection_history_path(self.model_dir)
        if not path.exists():
            return []
        records: list[dict[str, Any]] = []
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if route is not None and rec.get("route") != route:
                continue
            records.append(rec)
        records.sort(key=lambda r: str(r.get("selected_at") or ""))
        return records

    # ---------------------------------------------------------------- persistence

    def _load_persisted(self) -> dict[str, Any]:
        path = route_selections_path(self.model_dir)
        if not path.exists():
            return {}
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return {}

    def _save_persisted(self, payload: dict[str, Any]) -> None:
        path = route_selections_path(self.model_dir)
        tmp = path.with_suffix(path.suffix + ".tmp")
        try:
            tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            os.replace(tmp, path)
        except OSError:
            # A read-only deployment mounts models/ ``:ro``. The computed
            # selection is still correct for this request; only the cache write
            # is unavailable, so serve it from memory instead of failing the
            # bootstrap/inference path.
            logger.warning("selection store is not writable at %s", path)

    def _append_history(self, record: dict[str, Any]) -> None:
        path = selection_history_path(self.model_dir)
        line = json.dumps(record, sort_keys=True) + "\n"
        tmp = path.with_suffix(path.suffix + ".tmp")
        mode = "a" if path.exists() else "w"
        with tmp.open(mode, encoding="utf-8") as fh:
            if mode == "a" and path.exists():
                existing = path.read_text(encoding="utf-8")
                fh.write(existing)
            fh.write(line)
        os.replace(tmp, path)

    def activate_selection(
        self,
        route: str,
        candidate_name: str,
        candidate_version: str,
        *,
        actor: str | None = None,
        override: bool = False,
    ) -> SelectionRecord:
        """Persist a selection for ``route`` (automatic or admin override).

        Writes the selection file atomically and appends to history. Raises
        ``ValueError`` if the candidate does not exist for the route.
        """
        result = self.evaluate_candidates(route)
        by_label = {
            f"{c.name} v{c.version}": c for c in result.candidates
        }
        label = f"{candidate_name} v{candidate_version}"
        if label not in by_label:
            raise ValueError(
                f"candidate {label!r} not found for route {route!r}"
            )
        cand = by_label[label]

        meta = next(
            (
                m
                for m in self.discover_candidates(route)
                if str(m.get("name")) == candidate_name
                and str(m.get("version")) == candidate_version
            ),
            None,
        )
        enforcement_mode = _enforcement_mode(meta) if meta else "report_only"

        selection = SelectionRecord(
            route=route,
            selected_candidate=candidate_name,
            version=candidate_version,
            algorithm=cand.algorithm,
            artifact_sha256=cand.artifact_sha256,
            schema_id=cand.schema_id,
            selection_policy_version=SELECTION_POLICY_VERSION,
            selection_reason=(
                "administrator override" if override else cand.ineligible_reason
                or self._selection_reason(cand, result.eligible_candidates)
            ),
            selected_at=_utc_now(),
            evidence_class=cand.evidence_class,
            enforcement_mode=enforcement_mode,
            effective_enforcement_mode=cand.effective_enforcement_mode,
            enforcement_eligible=cand.enforcement_eligible,
            enforcement_reason=cand.enforcement_reason,
            override={"actor": actor, "override": bool(override)}
            if override
            else None,
        )

        payload = self._load_persisted()
        payload[route] = selection.as_dict()
        self._save_persisted(payload)

        self._append_history(
            {
                "route": route,
                "selected_candidate": candidate_name,
                "version": candidate_version,
                "algorithm": cand.algorithm,
                "actor": actor,
                "override": bool(override),
                "selected_at": selection.selected_at,
                "reason": selection.selection_reason,
            }
        )

        self._route_cache.pop(route, None)
        return selection

    def resolve_for_inference(
        self, route: str, *, subtype: str | None = None
    ) -> dict[str, Any] | None:
        """Return the selected candidate's inference parameters for ``route``.

        ``subtype`` scopes PE resolution to the detected architecture, so a
        Win64 upload cannot resolve the generic route's Win32 default.

        Returns ``{"model_name", "model_version", "target_analyzer",
        "artifact_sha256", "schema_id", "algorithm", "evidence_class",
        "enforcement_mode", "selection_policy_version", "selection_reason",
        "is_active"}`` or ``None`` when no eligible candidate exists. Callers
        treat ``None`` as "withhold ML" -- no silent activation. ``is_active``
        lets the invocation gate fail closed even for a recorded selection.
        """
        sel = self.get_route_selection(route, subtype=subtype)
        if sel is None:
            return None
        match = next(
            (
                c
                for c in self.get_available_candidates(route, subtype=subtype)
                if c.name == sel.selected_candidate and c.version == sel.version
            ),
            None,
        )
        return {
            "model_name": sel.selected_candidate,
            "model_version": sel.version,
            "target_analyzer": route,
            "artifact_sha256": sel.artifact_sha256,
            "artifact_path": (match.artifact_path if match else ""),
            "sidecar_path": (match.sidecar_path if match else ""),
            "schema_id": sel.schema_id,
            "algorithm": sel.algorithm,
            "evidence_class": sel.evidence_class,
            # ``enforcement_mode`` stays the configured value for compatibility;
            # the effective decision is explicit alongside it.
            "enforcement_mode": sel.enforcement_mode,
            "configured_enforcement_mode": (
                match.configured_enforcement_mode if match else sel.enforcement_mode
            ),
            "effective_enforcement_mode": (
                match.effective_enforcement_mode if match else "report_only"
            ),
            "enforcement_eligible": bool(match.enforcement_eligible) if match else False,
            "enforcement_reason": (
                match.enforcement_reason if match else "no selected candidate record"
            ),
            "selection_policy_version": sel.selection_policy_version,
            "selection_reason": sel.selection_reason,
            "selection_tier": sel.selection_tier,
            "selection_status": sel.selection_status,
            "comparison_status": sel.comparison_status,
            "quality_gate_failures": list(sel.quality_gate_failures),
            "is_active": bool(match.is_active) if match else False,
        }
