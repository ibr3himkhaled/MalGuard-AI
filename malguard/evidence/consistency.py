"""Cross-stage consistency engine (M13 WS-B).

A read-only, versioned, bounded checker that inspects one finished
:class:`~malguard.common.types.AnalysisResult` -- its stage fields, its M11
decision trace and its evidence envelope -- for *contradictions between
records*: one stage outcome asserting something another record denies.

What it is not:

* It is not a validation stage. It never changes a verdict, a score, a
  status or any evidence: explanations and diagnostics never affect verdict
  construction. A finding is a statement about the recorded history only.
* It is not a duplicate framework. Every check consumes contracts that
  M10 (structural validation, extraction envelope) and M11 (trace, evidence
  envelope) already own; this module defines no new evidence format.
* It is not a failure policy. ``violation`` findings are contract
  contradictions that should not be possible; ``warning`` findings mark
  missing evidence and documented degradations an operator may want to see.
  Neither severity touches the analysis outcome.

Determinism: the same result object always produces the same findings tuple,
in a fixed check order, bounded by ``MAX_FINDINGS`` with an explicit flag
when the cap truncated the scan. Details never carry feature values, file
contents or secrets -- status values and stage names only.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from malguard.common.constants import AnalysisStatus

#: Version of this consistency contract. Findings reference the versions of
#: the contracts they inspect (trace_version, envelope_version) -- those are
#: not defined here.
CONSISTENCY_VERSION = "1"

#: Hard cap on findings per result. The list is deterministic (fixed check
#: order), so a cap hit truncates the *tail* of the unfiltered result set.
MAX_FINDINGS = 20

#: Hard cap on any free-text detail string.
MAX_DETAIL = 300

COMPLETED = "completed"
FAILED = "failed"

STATUS_VALUES = frozenset(
    {status.value for status in AnalysisStatus.__members__.values()}
)

STRUCTURAL_DEGRADED_STATUSES = frozenset(
    {"not_checked", "indeterminate", "unsupported"}
)


def _detail(value: Any) -> str:
    text = str(value)
    return text if len(text) <= MAX_DETAIL else text[:MAX_DETAIL]


@dataclass(frozen=True)
class ConsistencyFinding:
    """One contradiction or noteworthy absence between stage records."""

    severity: str  # "violation" or "warning"
    code: str
    detail: str

    def as_dict(self) -> dict[str, Any]:
        return {"severity": self.severity, "code": self.code, "detail": self.detail}

    @classmethod
    def from_dict(cls, data: Any) -> ConsistencyFinding | None:
        if not isinstance(data, dict):
            return None
        severity = data.get("severity")
        code = data.get("code")
        if severity not in ("violation", "warning") or not isinstance(code, str):
            return None
        if not code or not code.strip():
            return None
        return cls(
            severity=severity,
            code=code,
            detail=_detail(data.get("detail", "")),
        )


@dataclass(frozen=True)
class ConsistencyReport:
    """Bounded, versioned findings from one consistency pass."""

    consistency_version: str = CONSISTENCY_VERSION
    findings: tuple[ConsistencyFinding, ...] = ()
    #: True when the scan produced more findings than the cap allowed: the
    #: report never silently hides what it found, including its own bounds.
    findings_truncated: bool = False
    checked_at_stage_state: dict[str, Any] = field(default_factory=dict)

    @property
    def violation_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "violation")

    @property
    def warning_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "warning")

    def as_dict(self) -> dict[str, Any]:
        return {
            "consistency_version": CONSISTENCY_VERSION,
            "findings": [f.as_dict() for f in self.findings],
            "findings_truncated": self.findings_truncated,
            "violation_count": self.violation_count,
            "warning_count": self.warning_count,
            "checked_at_stage_state": dict(self.checked_at_stage_state),
        }

    @classmethod
    def from_dict(cls, data: Any) -> ConsistencyReport | None:
        """Rebuild from :meth:`as_dict`. ``None`` when absent or malformed:
        lost diagnostics are never fabricated into a clean report."""
        if not isinstance(data, dict):
            return None
        try:
            findings: list[ConsistencyFinding] = []
            for raw in data.get("findings", []):
                finding = ConsistencyFinding.from_dict(raw)
                if finding is None:
                    return None
                if len(findings) >= MAX_FINDINGS:
                    break
                findings.append(finding)
            state = data.get("checked_at_stage_state")
            if state is not None and not isinstance(state, dict):
                return None
            return cls(
                findings=tuple(findings),
                findings_truncated=bool(data.get("findings_truncated", False)),
                checked_at_stage_state=state or {},
            )
        except (TypeError, ValueError):
            return None


class _Collector:
    """Deterministic, bounded append-only finding buffer."""

    def __init__(self) -> None:
        self.findings: list[ConsistencyFinding] = []
        self.truncated = False

    def violation(self, code: str, detail: str) -> None:
        self._add("violation", code, detail)

    def warning(self, code: str, detail: str) -> None:
        self._add("warning", code, detail)

    def _add(self, severity: str, code: str, detail: str) -> None:
        if len(self.findings) >= MAX_FINDINGS:
            self.truncated = True
            return
        self.findings.append(
            ConsistencyFinding(
                severity=severity, code=code, detail=_detail(detail)
            )
        )


def _trace_of(result: Any, collector: _Collector) -> Any:
    """Rebuild the decision trace from the result's serialized copy."""
    from malguard.evidence.trace import DecisionTrace

    data = result.analysis_trace
    if data is None:
        return None
    trace = DecisionTrace.from_dict(data)
    if trace is None:
        collector.warning(
            "trace_unreadable",
            "serialized decision trace could not be rebuilt; its facts are "
            "treated as not recorded",
        )
    return trace


def _sections_of(result: Any, collector: _Collector) -> dict[str, dict[str, Any]]:
    """Read the evidence envelope's recorded section contents, if any."""
    from malguard.evidence.envelope import AnalysisEvidence

    data = result.analysis_evidence
    if data is None:
        return {}
    envelope = AnalysisEvidence.from_dict(data)
    if envelope is None:
        collector.warning(
            "evidence_unreadable",
            "serialized evidence envelope could not be rebuilt; its sections "
            "are treated as not recorded",
        )
        return {}
    return {
        name: content
        for name in ("structural", "extraction")
        if (content := getattr(envelope, name)) is not None
    }


def check_consistency(
    result: Any, analysis_id: str | None = None
) -> ConsistencyReport:
    """Check one finished result's records for cross-stage contradictions.

    Read-only: the result and every object reachable from it are inspected,
    never mutated. ``analysis_id`` may be supplied by a caller that knows the
    identifier the result is stored under; a trace built for a different
    analysis is a hard violation, because that is exactly how stale evidence
    gets reused.
    """
    from malguard.evidence.trace import EventKind, TraceStage

    collector = _Collector()
    status = getattr(result, "status", None)
    if status not in STATUS_VALUES:
        collector.violation(
            "status_unknown",
            f"result status {status!r} is not one of the known analysis "
            "outcomes",
        )
    is_failed = status == FAILED
    is_completed = status == COMPLETED
    ml_result = getattr(result, "ml_result", None)
    ml_error = getattr(result, "ml_error", None)
    is_malicious = getattr(result, "is_malicious", None)
    features = getattr(result, "features", None) or {}
    risk_score = getattr(getattr(result, "risk_result", None), "score", 0.0)
    structural = getattr(result, "structural_validation", None)
    extraction = getattr(result, "extraction_provenance", None)

    if is_failed:
        if ml_result is not None:
            collector.violation(
                "failed_with_inference",
                "a failed analysis carries an inference result; the pipeline "
                "must not attach model output to a failed run",
            )
        if features:
            collector.violation(
                "failed_with_features",
                "a failed analysis carries a feature dict; failed results "
                "must carry no extracted input vector",
            )
    else:
        if is_malicious is not None and ml_result is None:
            collector.violation(
                "maliciousness_without_model",
                "the record asserts a malware/benign split while no inference "
                "result exists to ground it",
            )
        if ml_result is None and ml_error is None:
            collector.violation(
                "inference_outcome_missing",
                "a completed analysis has neither an inference result nor a "
                "recorded inference error; one of the two is the contract",
            )
        if risk_score > 0.0 and not features:
            collector.violation(
                "score_without_features",
                "a positive risk score is recorded for a result with no "
                "extracted features the score could be computed from",
            )

    # -- decision trace -------------------------------------------------------
    trace = _trace_of(result, collector)
    if trace is not None:
        if analysis_id is not None and trace.analysis_id != analysis_id:
            collector.violation(
                "stale_trace",
                "the attached decision trace is recorded under a different "
                "analysis identifier",
            )
        for event in trace.events:
            if event.stage is TraceStage.ANALYSIS and event.kind is EventKind.FAILED:
                error_kind = event.details.get("error_kind")
                if error_kind and is_completed:
                    collector.violation(
                        "failed_analysis_recorded_completed",
                        "the trace records an analysis-stage failure while "
                        "the result claims a completed status",
                    )
            if (
                event.stage is TraceStage.ML_PREDICTION
                and event.kind is EventKind.COMPLETED
                and not is_failed
            ):
                if ml_result is None:
                    collector.violation(
                        "ml_completed_without_result",
                        "the trace claims an ML prediction completed while "
                        "the result carries no inference outcome",
                    )
            if (
                event.stage is TraceStage.VERDICT
                and event.kind is EventKind.COMPLETED
            ):
                recorded = event.details.get("verdict")
                if recorded is not None and recorded != result.verdict:
                    collector.violation(
                        "verdict_event_mismatch",
                        "the trace's recorded verdict disagrees with the "
                        "result's own verdict arithmetic",
                    )
        if trace.truncated:
            collector.warning(
                "trace_truncated",
                "the decision trace hit its event cap; earlier micro-history "
                "was dropped explicitly",
            )

    # -- evidence envelope ----------------------------------------------------
    sections = _sections_of(result, collector)
    if sections and analysis_id is not None:
        envelope_id = (getattr(result, "analysis_evidence", {}) or {}).get(
            "analysis_id"
        )
        if isinstance(envelope_id, str) and envelope_id != analysis_id:
            collector.violation(
                "stale_evidence",
                "the attached evidence envelope is bound to a different "
                "analysis identifier",
            )
    if "structural" in sections and structural is not None:
        if sections["structural"] != structural:
            collector.violation(
                "evidence_section_divergence",
                "the structural evidence section differs from the result's "
                "own structural record; one of the two copies is stale or "
                "not from this analysis",
            )
    if "extraction" in sections and extraction is not None:
        if sections["extraction"] != extraction:
            collector.violation(
                "evidence_section_divergence",
                "the extraction evidence section differs from the result's "
                "own extraction provenance record",
            )

    # -- extraction envelope status -------------------------------------------
    if isinstance(extraction, dict):
        status_name = extraction.get("status")
        claims_complete = status_name == "complete"
        policy_or_missing = bool(
            extraction.get("defaulted_names")
            or extraction.get("unavailable_names")
            or extraction.get("default_value_names")
            or extraction.get("contract_default_value_names")
        )
        observed = bool(extraction.get("observed_names"))
        if claims_complete and (policy_or_missing or not observed):
            collector.violation(
                "extraction_overstated",
                "the extraction envelope claims complete status while "
                "recording policy-filled, missing or unobserved contract "
                "keys",
            )

    # -- structural status description ----------------------------------------
    if isinstance(structural, dict):
        structural_status = structural.get("status")
        if is_completed and structural_status in STRUCTURAL_DEGRADED_STATUSES:
            collector.warning(
                "structural_not_validated",
                "the analysis completed while structural validation stands at "
                f"'{structural_status}'; ML-withheld/risk-only outcomes in "
                "this state are documented behavior, not verdict evidence",
            )

    # -- informational warnings (documented degradations, bounded) ------------
    if is_completed and not trace and not is_failed:
        collector.warning(
            "trace_absent_for_completed",
            "a completed analysis is attached no decision trace (legacy or "
            "in-flight record): its history is not recorded, not lost",
        )
    if is_completed and result.analysis_evidence is None:
        collector.warning(
            "evidence_absent_for_completed",
            "a completed analysis is attached no evidence envelope: sections "
            "were either not produced or not recorded",
        )
    if is_completed and not features:
        collector.warning(
            "completed_without_features",
            "the analysis completed with an empty feature dict; no model "
            "input was extracted",
        )
    diagnostics = getattr(result, "feature_diagnostics", None)
    if isinstance(diagnostics, dict) and diagnostics.get("diagnostics_failed"):
        collector.warning(
            "diagnostics_failed",
            "feature diagnostics generation failed on this run; the analysis "
            "outcome is unaffected by construction",
        )
    if is_completed and ml_result is None and ml_error is not None:
        collector.warning(
            "ml_withheld_static_only",
            "inference was withheld but static analysis completed; the risk "
            "score, if any, is based on static indicators only",
        )
    if isinstance(extraction, dict) and (
        extraction.get("default_value_names")
        or extraction.get("contract_default_value_names")
    ):
        collector.warning(
            "extraction_policy_fills",
            "some feature values in the model input were policy fills rather "
            "than measurements; the extraction envelope names them",
        )
    return ConsistencyReport(
        findings=tuple(collector.findings),
        findings_truncated=collector.truncated,
        checked_at_stage_state={
            "status": status if isinstance(status, str) else "",
            "ml_result_present": ml_result is not None,
            "trace_present": result.analysis_trace is not None,
            "evidence_present": result.analysis_evidence is not None,
            "structural_present": structural is not None,
            "extraction_present": extraction is not None,
        },
    )


def consistency_payload(result: Any, analysis_id: str | None = None) -> dict[str, Any]:
    """Bound the report for a single result (executor helper)."""
    return check_consistency(result, analysis_id).as_dict()
