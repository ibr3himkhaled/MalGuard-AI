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
from malguard.common.versions import version_supported

#: Version of this consistency contract. Findings reference the versions of
#: the contracts they inspect (trace_version, envelope_version) -- those are
#: not defined here.
CONSISTENCY_VERSION = "1"

#: Hard cap on findings per result. The list is deterministic (fixed check
#: order), so a cap hit truncates the *tail* of the unfiltered result set.
MAX_FINDINGS = 20

#: Hard cap on any free-text detail string.
MAX_DETAIL = 300

#: Hard cap on the number of provenance entries one check inspects. The
#: check is read-only and runs on every analysis, so the work it does must
#: not grow with a hostile payload. A list above the cap is inspected only
#: up to the cap, and the overflow is reported explicitly
#: (``provenance_list_overflow``) rather than being silently ignored or
#: silently dropped (M14 WS-K).
MAX_INSPECTED_NAMES = 4096

COMPLETED = "completed"
FAILED = "failed"

#: Sentinel distinguishing "the record carries no identity field at all" from
#: "the record carries a value this contract classifies as missing".
_UNSET = object()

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
        lost diagnostics are never fabricated into a clean report.

        A report that declares a *different* consistency version is refused
        (M14 WS-F): its findings were produced by a contract this build
        does not know, and re-stamping them with the current version would
        be a silent reinterpretation. A report that declares no version is
        a legacy record and is read as before.
        """
        if not isinstance(data, dict):
            return None
        if not version_supported(data, "consistency_version", CONSISTENCY_VERSION):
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


def _check_extraction_integrity(
    extraction: dict, features: Any, collector: _Collector
) -> None:
    """Check the extraction envelope's own internal integrity (M14 WS-G).

    The envelope is a *record*: it states, per feature name, what happened
    to the value that entered the model input. Four properties must hold for
    such a record to be trustworthy, and each of them can only break through
    mutation, truncation in transit or a producer bug -- never through an
    honest run:

    1. every recorded count equals the length of the list it counts;
    2. no provenance list repeats a name (a repeated name is either a
       duplicate producer bug or a tampered record);
    3. a name claimed as produced is also claimed as observed -- provenance
       for a value the envelope says does not exist is meaningless;
    4. the envelope's observed names are the vector's names -- a divergence
       means the envelope describes a *different* extraction than the one
       whose features reached inference (the cross-execution contamination
       shape).

    Property 4 compares the envelope's names with the feature vector's names.
    It is reported as a **warning**, not a violation: an envelope that does
    not enumerate every produced name is an under-reporting (a legacy or
    partial record, a producer that merged features after building the
    envelope), not a contradiction the operator can act on as a hard
    integrity failure. The direction that *is* a contradiction -- the
    envelope naming a value the vector does not carry -- is reported in the
    same warning with its own detail, because the envelope and the vector
    are two records of one extraction and a disagreement between them means
    one of them is not from this analysis.

    Details carry counts only -- never a feature name, never a value.
    """
    count_fields = (
        ("observed_count", "observed_names"),
        ("default_value_count", "default_value_names"),
        ("contract_default_value_count", "contract_default_value_names"),
    )
    for count_key, list_key in count_fields:
        if count_key not in extraction:
            continue
        names = extraction.get(list_key)
        if not isinstance(names, list) or not isinstance(
            extraction.get(count_key), int
        ):
            # A malformed field is the producer's business; the extraction
            # record's own deserialization rejects it. Here it only means
            # there is nothing comparable to check.
            continue
        if len(names) != extraction[count_key]:
            collector.violation(
                "extraction_count_mismatch",
                f"the extraction envelope's {count_key} disagrees with the "
                f"number of names in {list_key}; the record cannot be read "
                "as an accurate account of the extraction",
            )

    for list_key in (
        "observed_names",
        "defaulted_names",
        "unavailable_names",
        "default_value_names",
        "contract_default_value_names",
    ):
        names = extraction.get(list_key)
        if not isinstance(names, list):
            continue
        if len(names) > MAX_INSPECTED_NAMES:
            # Explicit and observable: the tail was not inspected because
            # inspecting it would make the checker's cost unbounded.
            collector.warning(
                "provenance_list_overflow",
                f"the extraction envelope's {list_key} exceeds the "
                "inspection bound; only its head was checked, so a defect "
                "in the tail would not be reported by this pass",
            )
            names = names[:MAX_INSPECTED_NAMES]
        if len(set(names)) != len(names):
            collector.violation(
                "duplicate_provenance_names",
                f"the extraction envelope repeats a name in {list_key}; a "
                "duplicated provenance entry cannot be counted, ordered or "
                "reconciled with the feature vector",
            )

    observed_names = extraction.get("observed_names")
    if isinstance(observed_names, list):
        if len(observed_names) > MAX_INSPECTED_NAMES:
            observed_names = observed_names[:MAX_INSPECTED_NAMES]
        observed_set = {str(name) for name in observed_names}
        for list_key in ("default_value_names", "contract_default_value_names"):
            names = extraction.get(list_key)
            if not isinstance(names, list):
                continue
            inspected = names[:MAX_INSPECTED_NAMES]
            outside = [
                str(name) for name in inspected if str(name) not in observed_set
            ]
            if outside:
                collector.violation(
                    "provenance_outside_observed",
                    f"the extraction envelope records {len(outside)} "
                    f"policy-filled name(s) in {list_key} that the envelope "
                    "does not list as observed; provenance for a value the "
                    "record says does not exist is not evidence",
                )

    if isinstance(observed_names, list) and observed_names and features:
        feature_names = {
            str(name)
            for name in list(features)[:MAX_INSPECTED_NAMES]
        }
        observed_set = {str(name) for name in observed_names}
        if observed_set != feature_names:
            missing = len(feature_names - observed_set)
            extra = len(observed_set - feature_names)
            collector.warning(
                "extraction_features_unaccounted",
                "the extraction envelope's observed names and the feature "
                f"vector disagree ({missing} feature name(s) the envelope "
                f"does not mention, {extra} provenance name(s) with no "
                "feature); the envelope and the vector are two records of "
                "one extraction, so one of them is not from this analysis",
            )


def _identity_findings(
    result: Any, collector: _Collector
) -> tuple[str, str]:
    """Check the execution identity every identity-bearing record declares (M15 WS-E).

    The decision trace and the evidence envelope bind themselves to one
    execution by embedding ``analysis_id``; the pipeline was built to embed
    exactly one and only one, so what these records now *claim* is checked
    against what the record set can prove:

    1. ``missing_required_execution_identity`` (violation) -- a record that
       declares its contract version (so it claims to follow the contract
       family that has always included identity) but carries no
       ``analysis_id``. Honest producers have never emitted this shape.
    2. ``legacy_identity_unavailable`` (warning) -- a record with neither a
       version declaration nor an identity: pre-version-shape data where the
       absence is the documented legacy state, not evidence of tampering.
    3. ``invalid_execution_identity`` (violation) -- something is present but
       it is not a well-formed identifier (wrong type, empty, oversized,
       control characters). Never normalized into a different identity.
    4. ``execution_identity_mismatch`` (violation) -- a trace and an envelope
       that both carry well-formed ids but name *different executions*,
       regardless of whether either happens to match the caller's reference.

    Details never echo an identity value: only shapes, types and lengths.
    Returns the identity states for ``checked_at_stage_state``.
    """
    from malguard.evidence.identity import (
        INVALID,
        MISSING,
        VALID,
        execution_identity_state,
    )

    trace_data = result.analysis_trace
    envelope_data = result.analysis_evidence
    trace_id: str = ""
    envelope_id: str = ""
    trace_state = "not_a_record"
    envelope_state = "not_a_record"

    for label, data, version_key in (
        ("decision trace", trace_data, "trace_version"),
        ("evidence envelope", envelope_data, "evidence_version"),
    ):
        if data is None:
            state = ""
        elif not isinstance(data, dict):
            state = "not_a_record"
        else:
            declares = data.get(version_key) is not None
            raw = data.get("analysis_id", _UNSET)
            if raw is _UNSET:
                if declares:
                    collector.violation(
                        "missing_required_execution_identity",
                        f"the {label} declares contract "
                        f"'{version_key}' but carries no execution "
                        "identity; no honest producer has ever emitted "
                        "this record shape",
                    )
                else:
                    collector.warning(
                        "legacy_identity_unavailable",
                        f"the {label} carries neither a contract version "
                        "nor an execution identity; treated as legacy "
                        "data, and the identity it described (if any) is "
                        "represented as unavailable, not inferred",
                    )
                state = MISSING
            else:
                assessment = execution_identity_state(raw)
                if assessment.state == INVALID:
                    collector.violation(
                        "invalid_execution_identity",
                        f"the {label}'s identity is malformed: "
                        f"{assessment.detail}",
                    )
                elif assessment.state == VALID:
                    if label == "decision trace":
                        trace_id = raw
                    else:
                        envelope_id = raw
                state = assessment.state
        if label == "decision trace":
            trace_state = state
        else:
            envelope_state = state

    if (
        trace_id
        and envelope_id
        and trace_id != envelope_id
    ):
        collector.violation(
            "execution_identity_mismatch",
            "the decision trace and the evidence envelope name "
            "different executions; at least one of them does not "
            "belong to this analysis",
        )
    return trace_state, envelope_state


def _ml_record_findings(
    result: Any, trace: Any, ml_result: Any, collector: _Collector
) -> None:
    """One prediction, one serving policy, one trace story.

    The persisted governance block, the result's own ML fields and the
    decision trace are three records of the same decision. Any disagreement
    means one of them is stale or not from this run -- there is no field where
    two of them may legitimately differ. A model can be advisory without being
    ``report_only`` (experimental, effectively report-only), so the checks
    compare the facts rather than inferring one from another.
    """
    if ml_result is None:
        return

    governance = getattr(result, "ml_governance", None)
    if isinstance(governance, dict):
        expected = {
            "report_only": ml_result.report_only,
            "enforcement_eligible": ml_result.enforcement_eligible,
            "calibration_status": ml_result.calibration_status,
            "shadow_prediction": ml_result.shadow_prediction,
        }
        disagreeing = [
            key
            for key, value in expected.items()
            if key in governance and governance.get(key) != value
        ]
        if disagreeing:
            collector.violation(
                "ml_governance_divergence",
                "the persisted ML serving policy disagrees with the result's "
                f"own governance fields ({', '.join(sorted(disagreeing))}); "
                "one of the two is stale or not from this analysis",
            )

    if trace is None:
        return
    from malguard.evidence.trace import EventKind, TraceStage

    event = next(
        (
            event
            for event in reversed(trace.events)
            if event.stage is TraceStage.ML_PREDICTION
            and event.kind is EventKind.COMPLETED
        ),
        None,
    )
    if event is None:
        return
    details = event.details
    if (
        "prediction" in details
        and details.get("prediction") != ml_result.effective_prediction
    ):
        collector.violation(
            "ml_prediction_divergence",
            "the trace records a different model answer than the result "
            "carries; at least one of them is not from this analysis",
        )
    status_facts = {
        "prediction_status": (
            "advisory" if ml_result.prediction_is_advisory else "enforced"
        ),
        "report_only": ml_result.report_only,
        "enforcement_eligible": ml_result.enforcement_eligible,
        "calibration_status": ml_result.calibration_status,
    }
    disagreeing = [
        key
        for key, value in status_facts.items()
        if key in details and details.get(key) != value
    ]
    if disagreeing:
        collector.violation(
            "ml_prediction_status_mismatch",
            "the trace's ML governance facts disagree with the result "
            f"({', '.join(sorted(disagreeing))}); a prediction cannot be "
            "advisory in one record and enforced in the other",
        )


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

    # -- ML records: result, policy and trace are one decision ---------------
    _ml_record_findings(result, trace, ml_result, collector)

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

    # -- execution identity binding (M15 WS-E) --------------------------------
    trace_identity_state, envelope_identity_state = _identity_findings(
        result, collector
    )

    # -- extraction envelope status -------------------------------------------
    if isinstance(extraction, dict):
        status_name = extraction.get("status")
        claims_complete = status_name == "complete"
        # ``COMPLETE`` is defined by the extraction contract as "every contract
        # key is present, and no required key was default-filled". Optional
        # keys that are present but policy-filled are recorded separately and
        # are allowed (optional PE-contract defaults such as overlay_* on a
        # file without an overlay are the shipped example). Only a missing key
        # or an extraction error contradicts the claim and is an overstatement.
        missing_or_error = bool(
            extraction.get("defaulted_names")
            or extraction.get("unavailable_names")
            or extraction.get("extraction_error")
        )
        observed = bool(extraction.get("observed_names"))
        if claims_complete and (missing_or_error or not observed):
            collector.violation(
                "extraction_overstated",
                "the extraction envelope claims complete status while "
                "recording missing contract keys or an extraction error",
            )
        _check_extraction_integrity(extraction, features, collector)

    # -- model input contract ------------------------------------------------
    if isinstance(extraction, dict) and ml_result is not None:
        extraction_contract = extraction.get("contract_id")
        model_contract = getattr(ml_result, "feature_schema_id", None)
        feature_count = getattr(ml_result, "feature_count", None)
        observed_count = extraction.get("observed_count")
        if (
            extraction_contract
            and model_contract
            and extraction_contract == model_contract
            and isinstance(feature_count, int)
            and isinstance(observed_count, int)
            and feature_count != observed_count
        ):
            # Compared only when both records name the same contract. The APK
            # model consumes a 4,556-feature LAMDA contract while the generic
            # extraction envelope records a 231-feature one; those are two
            # different representations, not a contradiction.
            collector.violation(
                "model_input_contract_divergence",
                "the extraction envelope and the model claim the same feature "
                f"contract but declare different feature counts "
                f"({observed_count} observed, {feature_count} model inputs)",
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
    if (
        isinstance(diagnostics, dict)
        and not diagnostics.get("diagnostics_failed")
        and isinstance(extraction, dict)
    ):
        diag_contract = diagnostics.get("contract_id")
        extraction_contract = extraction.get("contract_id")
        # Only compare when both records claim the same contract: formats that
        # score a second, format-specific vector (archives, OOXML, legacy
        # PowerPoint) have diagnostics about that vector and an extraction
        # envelope about the primary analyzer's vector; different contracts
        # are expected, not contradictions.
        if diag_contract and extraction_contract and str(diag_contract) == str(extraction_contract):
            diag_status = diagnostics.get("model_input_status")
            extraction_status = extraction.get("status")
            if (
                isinstance(diag_status, str)
                and diag_status not in {"", "unknown"}
                and isinstance(extraction_status, str)
                and extraction_status
                and diag_status != extraction_status
            ):
                collector.violation(
                    "diagnostics_status_mismatch",
                    "feature diagnostics and the extraction envelope claim the "
                    f"same contract but disagree on model-input status "
                    f"({diag_status!r} vs {extraction_status!r})",
                )
            diag_observed = diagnostics.get("observed_count")
            extraction_observed = extraction.get("observed_count")
            if (
                isinstance(diag_observed, int)
                and not isinstance(diag_observed, bool)
                and isinstance(extraction_observed, int)
                and not isinstance(extraction_observed, bool)
                and diag_observed != extraction_observed
            ):
                collector.violation(
                    "diagnostics_observed_count_mismatch",
                    "feature diagnostics and the extraction envelope claim the "
                    f"same contract but disagree on observed feature count "
                    f"({diag_observed} vs {extraction_observed})",
                )
        policy_count = diagnostics.get("policy_filled_count")
        measured_count = diagnostics.get("measured_count")
        observed_count = diagnostics.get("observed_count")
        if (
            isinstance(policy_count, int)
            and not isinstance(policy_count, bool)
            and isinstance(measured_count, int)
            and not isinstance(measured_count, bool)
            and isinstance(observed_count, int)
            and not isinstance(observed_count, bool)
            and (
                min(policy_count, measured_count) < 0
                or measured_count + policy_count > observed_count
            )
        ):
            collector.violation(
                "diagnostics_count_contradiction",
                "feature diagnostics counts cannot be reconciled with the "
                "observed feature count",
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
            "some extracted values were policy fills rather than measurements; "
            "the extraction envelope names them and its contract identity says "
            "whether they are model inputs",
        )

    # -- language identity ----------------------------------------------------
    # The primary content language and the ML routing language must be the same
    # fact. The deobfuscation decoder language is deliberately not compared:
    # it answers a different question (which decoder table ran).
    language = getattr(result, "language_metadata", None)
    if isinstance(language, dict):
        primary = language.get("primary_language")
        governance = getattr(result, "ml_governance", None)
        routed = None
        if isinstance(governance, dict) and isinstance(
            governance.get("inference"), dict
        ):
            routed = governance["inference"].get("detected_language")
        if primary and routed and primary != routed:
            collector.violation(
                "language_primary_mismatch",
                f"primary language '{primary}' disagrees with the ML routing "
                f"language '{routed}'; one of the two records is wrong",
            )
        decoded = language.get("decoded_content_language")
        deob = getattr(result, "deobfuscation", None)
        if (
            decoded
            and isinstance(deob, dict)
            and deob.get("decoded_usable_text") is False
        ):
            collector.violation(
                "decoded_language_without_usable_text",
                "a decoded-content language was assigned although the decoded "
                "bytes are not usable text",
            )

    # -- coverage/completion contradictions -----------------------------------
    from malguard.common.analysis_state import coverage_from_result

    coverage = coverage_from_result(result)
    if isinstance(coverage, dict):
        completed = coverage.get("engines_completed")
        configured = coverage.get("engines_configured_total")
        if (
            coverage.get("engine_execution") == "full"
            and isinstance(completed, int)
            and isinstance(configured, int)
            and completed != configured
        ):
            collector.violation(
                "coverage_completion_contradiction",
                f"engine execution is 'full' but {completed} of {configured} "
                "applicable configured engines completed",
            )
        core = coverage.get("core_analysis")
        if isinstance(core, dict):
            core_complete = core.get("complete")
            core_status = core.get("status")
            if isinstance(core_complete, bool) and core_status in {
                "complete",
                "partial",
                "unknown",
            }:
                if core_complete != (core_status == "complete"):
                    collector.violation(
                        "coverage_core_contradiction",
                        f"core analysis status '{core_status}' disagrees with "
                        f"complete={core_complete}",
                    )
            if (
                "analysis_complete" in coverage
                and isinstance(core_complete, bool)
                and bool(coverage.get("analysis_complete")) != core_complete
            ):
                collector.violation(
                    "coverage_core_contradiction",
                    "analysis_complete disagrees with core_analysis.complete",
                )
            if core_complete is True and (
                coverage.get("static_extraction") not in {None, "complete"}
                or coverage.get("structural_validation")
                not in {None, "validated"}
            ):
                collector.violation(
                    "coverage_core_contradiction",
                    "core analysis is complete while extraction or structural "
                    "validation is incomplete",
                )
        optional = coverage.get("optional_enrichment")
        if isinstance(optional, dict):
            opt_completed = optional.get("engines_completed")
            opt_configured = optional.get("engines_configured_total")
            if (
                optional.get("engine_execution") == "full"
                and isinstance(opt_completed, int)
                and isinstance(opt_configured, int)
                and opt_completed != opt_configured
            ):
                collector.violation(
                    "coverage_completion_contradiction",
                    f"optional enrichment execution is 'full' but "
                    f"{opt_completed} of {opt_configured} applicable configured "
                    "optional engines completed",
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
            # M15 WS-E: what the embedded identities looked like to the
            # identity contract. Shapes only, never values.
            "trace_identity_state": trace_identity_state,
            "envelope_identity_state": envelope_identity_state,
        },
    )


def consistency_payload(result: Any, analysis_id: str | None = None) -> dict[str, Any]:
    """Bound the report for a single result (executor helper)."""
    return check_consistency(result, analysis_id).as_dict()
