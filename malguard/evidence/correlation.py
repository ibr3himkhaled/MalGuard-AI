"""Static + ML evidence correlation (report-only).

Cross-checks evidence the Static Analyzer and the ML Analyzer already produced
and states whether they support each other, disagree, or cannot be correlated.
It reads one finished :class:`~malguard.common.types.AnalysisResult`; it never
touches the risk score, the verdict, an eligibility flag or any stored record.
The summary is derived at presentation time, so historical analyses gain it
without a migration and old records still render.

What it is not
--------------
* Not a fusion score. It never adds the ML score to static risk and never
  adjusts any weight. ``risk_score_modified`` is always ``False``.
* Not independent corroboration. A static feature and the same byte pattern fed
  to the model are the *same* characteristic, not two witnesses; the summary
  says so instead of claiming agreement.
* Not a verdict. A low advisory ML score never erases a static finding, and a
  high advisory score is never promoted to a malicious verdict.
* Not an abstention-to-benign conversion. An out-of-domain or withheld ML
  result is reported as such, never as a benign prediction.

Determinism: the same result object always yields the same summary.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from malguard.common.constants import EVIDENCE_MODEL_SIGNAL
from malguard.common.display import static_analysis

#: Version of this correlation contract.
CORRELATION_VERSION = "1"

#: Fixed report-only mode marker; the correlation never enforces anything.
MODE_REPORT_ONLY = "report_only"

SUPPORTING = "supporting"
CONFLICTING = "conflicting"
ML_ABSTAINED = "ml_abstained"
ML_UNAVAILABLE = "ml_unavailable"
STATIC_INCOMPLETE = "static_incomplete"
INSUFFICIENT = "insufficient_evidence"
NOT_APPLICABLE = "not_applicable"

#: Static states in which the static analyzer produced a usable result.
_COMPLETE_STATIC_STATES = frozenset({"findings", "completed_empty"})

#: Substrings that mark a *deliberate* ML refusal (as opposed to a crash): the
#: model existed but declined to score this input.
_REFUSAL_MARKERS = (
    "validated domain",
    "not validated",
    "inactive",
    "no eligible",
    "no usable threshold",
    "withheld",
    "outside",
)

_SUSPICIOUS_SEVERITIES = frozenset({"medium", "high", "critical"})

_LIMITATION_REPORT_ONLY = (
    "The ML result is advisory/report-only: it is shown for context and did not "
    "contribute to the risk score or the verdict."
)
_LIMITATION_SAME_EVIDENCE = (
    "Static indicators and ML features can describe the same file characteristic; "
    "this correlation does not claim they are independent evidence."
)


@dataclass(frozen=True)
class EvidenceCorrelation:
    """The correlation summary for one analysis. Presentation-only."""

    status: str
    summary: str
    static_evidence_available: bool
    ml_result_available: bool
    risk_score_modified: bool
    static_findings: tuple[dict[str, Any], ...]
    ml: dict[str, Any] | None
    limitations: tuple[str, ...]
    version: str = CORRELATION_VERSION
    mode: str = MODE_REPORT_ONLY

    def as_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "mode": self.mode,
            "status": self.status,
            "summary": self.summary,
            "static_evidence_available": self.static_evidence_available,
            "ml_result_available": self.ml_result_available,
            "risk_score_modified": self.risk_score_modified,
            "static_findings": [dict(f) for f in self.static_findings],
            "ml": dict(self.ml) if self.ml is not None else None,
            "limitations": list(self.limitations),
        }


def _static_findings(result: Any) -> list[dict[str, Any]]:
    """Static-indicator findings from the risk breakdown, ML signals excluded.

    Excluding ``model_signal`` factors is the duplicate-evidence safeguard: when
    a model is enforced, its opinion already appears as a risk factor, and
    re-listing it here would present one opinion as two pieces of evidence.
    """
    breakdown = getattr(getattr(result, "risk_result", None), "breakdown", None) or []
    findings: list[dict[str, Any]] = []
    for finding in breakdown:
        if getattr(finding, "evidence", None) == EVIDENCE_MODEL_SIGNAL:
            continue
        severity = getattr(finding, "severity", None)
        severity_value = getattr(severity, "value", severity)
        findings.append(
            {
                "factor_name": str(getattr(finding, "factor_name", "")),
                "severity": str(severity_value or ""),
                "category": str(getattr(finding, "category", "")),
            }
        )
    return findings


def _ml_detail(ml: Any) -> dict[str, Any]:
    return {
        "model_name": ml.model_name,
        "model_version": ml.model_version,
        "predicted_class": (
            "malicious"
            if ml.effective_prediction == 1
            else "benign"
            if ml.effective_prediction == 0
            else None
        ),
        "prediction_status": "advisory" if ml.prediction_is_advisory else "enforced",
        "confidence": ml.confidence,
        "threshold": ml.threshold,
        "calibration_status": ml.calibration_status,
    }


def _ml_positive(ml: Any) -> bool:
    """Whether the advisory ML result points at the malicious class."""
    if ml.effective_prediction == 1:
        return True
    confidence = getattr(ml, "confidence", None)
    threshold = getattr(ml, "threshold", None)
    return confidence is not None and threshold is not None and confidence >= threshold


def correlate(result: Any) -> EvidenceCorrelation:
    """Build the correlation summary for ``result`` (never mutates it)."""
    status = str(getattr(result, "status", "") or "")
    file_type = str(getattr(result, "file_type", "") or "").lower()
    static_status, _static_reason = static_analysis(result)
    static_available = static_status in _COMPLETE_STATIC_STATES
    findings = _static_findings(result)
    static_suspicious = any(f["severity"] in _SUSPICIOUS_SEVERITIES for f in findings)
    ml = getattr(result, "ml_result", None)
    ml_error = getattr(result, "ml_error", None)
    ml_available = ml is not None and getattr(ml, "confidence", None) is not None
    ml_detail = _ml_detail(ml) if ml is not None else None

    limitations: list[str] = [_LIMITATION_SAME_EVIDENCE]
    if file_type in {"pe", "pdf"}:
        limitations.append(
            "If the model abstained or the input was outside its validated domain, "
            "the disagreement is about coverage, not about the file."
        )

    def _build(status_value: str, summary: str, *, ml_avail: bool) -> EvidenceCorrelation:
        lims = list(limitations)
        if ml is not None and ml.prediction_is_advisory:
            lims.append(_LIMITATION_REPORT_ONLY)
        return EvidenceCorrelation(
            status=status_value,
            summary=summary,
            static_evidence_available=static_available,
            ml_result_available=ml_avail,
            risk_score_modified=False,
            static_findings=tuple(findings),
            ml=ml_detail,
            limitations=tuple(lims),
        )

    # 1. No finished analysis to correlate yet.
    if status not in {"completed", "failed"}:
        return _build(
            NOT_APPLICABLE,
            "Static/ML correlation is not applicable: the analysis has not finished "
            f"({status or 'unknown'}).",
            ml_avail=False,
        )

    # 2. Static analysis did not complete: ML cannot stand in for it. This
    #    covers a failed analysis too -- its static evidence is incomplete.
    if not static_available:
        return _build(
            STATIC_INCOMPLETE,
            "Static analysis did not complete, so its findings cannot be correlated "
            "with the ML result. The ML result is not evidence that no threats exist.",
            ml_avail=ml_available,
        )

    # 3. ML did not provide a usable prediction.
    if not ml_available:
        refusal = bool(ml_error) and any(marker in str(ml_error) for marker in _REFUSAL_MARKERS)
        if refusal:
            return _build(
                ML_ABSTAINED,
                "The model did not score this file (it abstained or the input was "
                "outside its validated domain), so there is no ML result to compare. "
                "The static findings stand unchanged.",
                ml_avail=False,
            )
        return _build(
            ML_UNAVAILABLE,
            "No usable ML result was produced for this file, so static and ML "
            "evidence could not be compared. The static findings stand unchanged.",
            ml_avail=False,
        )

    # 4. Both present: compare direction.
    if not getattr(ml, "model_name", None):
        return _build(
            INSUFFICIENT,
            "Both analyzers produced output, but the ML model identity is not "
            "recorded, so their outputs cannot be reliably attributed and compared.",
            ml_avail=True,
        )
    ml_positive = _ml_positive(ml)
    if static_suspicious and ml_positive:
        return _build(
            SUPPORTING,
            "Static indicators and the advisory ML result both point toward "
            "suspicious/malicious content; they are consistent. This is not "
            "independent proof.",
            ml_avail=True,
        )
    if not static_suspicious and not ml_positive:
        return _build(
            SUPPORTING,
            "Static indicators are limited and the advisory ML result does not point "
            "at malicious content; the two are consistent.",
            ml_avail=True,
        )
    if static_suspicious and not ml_positive:
        return _build(
            CONFLICTING,
            "Static analysis reports suspicious findings while the advisory ML result "
            "is low. The static findings are preserved and are not downgraded by the "
            "ML result.",
            ml_avail=True,
        )
    # not static_suspicious and ml_positive
    return _build(
        CONFLICTING,
        "The advisory ML result points at malicious content while static analysis "
        "found no strong indicators. The ML result is advisory only and does not "
        "raise the verdict on its own.",
        ml_avail=True,
    )
