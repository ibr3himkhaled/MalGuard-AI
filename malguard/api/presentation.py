"""Single builder for the analysis presentation contract.

Milestone M6 requires the API, the dashboard and the PDF to agree on the
detection result, the risk score, the model identity and the explanation. The
API and the dashboard previously each assembled their own
:class:`AnalysisResponse` and had already drifted: the dashboard copy omitted
``schema_id``, the risk ``score_basis`` and the explanation provenance, so the
same analysis could render differently depending on which route served it.

Both surfaces now call :func:`build_analysis_response`, so divergence is a
structural impossibility rather than a review item.
"""

from __future__ import annotations

import re

from malguard.api.schemas import (
    AnalysisResponse,
    LocalExplanationSchema,
    RiskFindingSchema,
)
from malguard.common.display import (
    selection_status_label,
    static_analysis,
    static_analysis_label,
)
from malguard.common.redaction import redact_paths
from malguard.common.types import AnalysisResult
from malguard.evidence.correlation import correlate
from malguard.evidence.findings import finding_id_for
from malguard.ml.pe_subtypes import subtype_label
from malguard.ml.threshold import is_calibrated


def _severity_value(finding) -> str:
    severity = finding.severity
    return severity.value if hasattr(severity, "value") else str(severity)


def _local_explanation(ml) -> LocalExplanationSchema | None:
    if ml is None or ml.local_explanation is None:
        return None
    payload = ml.local_explanation
    if not isinstance(payload, dict):
        payload = payload.as_dict()
    return LocalExplanationSchema(**payload)


def _predicted_class(ml) -> str | None:
    """Name the class the model actually predicted.

    Report-only rows store ``prediction=0`` as a non-enforcing placeholder, so
    reading that field directly would show "benign" beside a malicious-class
    probability above the threshold. :attr:`MLResult.effective_prediction`
    selects the recorded would-be class for report-only serving and never
    guesses a class when that answer is absent.
    """
    if ml is None:
        return None
    predicted = ml.effective_prediction
    if predicted is None:
        return None
    return "malicious" if predicted == 1 else "benign"


def _prediction_status(ml) -> str | None:
    if ml is None:
        return None
    return "advisory" if ml.prediction_is_advisory else "enforced"


#: The script service's own language-abstention statuses. A language refusal is
#: a compatibility decision, not an execution failure.
SCRIPT_LANGUAGE_REFUSAL_STATUSES = frozenset(
    {
        "unsupported_language",
        "unknown_language",
        "ambiguous_language",
    }
)

_SCRIPT_REFUSAL_STATUSES = SCRIPT_LANGUAGE_REFUSAL_STATUSES | {"model_inactive"}

#: The service's fixed prefix for a deliberate script abstention. Used only for
#: records written before the structured status was persisted.
_SCRIPT_SKIP_PATTERN = re.compile(r"PowerShell AI inference skipped:\s*([a-z_]+)")


def _script_refusal_status(text: str | None) -> str | None:
    if not isinstance(text, str):
        return None
    match = _SCRIPT_SKIP_PATTERN.search(text)
    if match is None:
        return None
    status = match.group(1)
    return status if status in _SCRIPT_REFUSAL_STATUSES else None


def _ml_inference_status(result: AnalysisResult) -> str | None:
    """One structured ML state for the API and every renderer.

    The executor persists the service's own status alongside the prediction
    (``ml_governance.inference``) and in the ML trace event. Records written
    before that existed are classified from the service's fixed-prefix
    abstention message, never from arbitrary error prose. A withheld run is not
    an inference failure; keeping that distinction in one field is the point.
    """
    if result.ml_result is not None:
        return "predicted"

    governance = result.ml_governance
    if isinstance(governance, dict):
        inference = governance.get("inference")
        if isinstance(inference, dict):
            status = inference.get("inference_status")
            if isinstance(status, str) and status:
                return status

    trace = result.analysis_trace
    if isinstance(trace, dict):
        for event in trace.get("events") or []:
            if not isinstance(event, dict) or event.get("stage") != "ml_prediction":
                continue
            details = event.get("details")
            if isinstance(details, dict):
                status = details.get("inference_status")
                if isinstance(status, str) and status:
                    return status
            kind = str(event.get("kind") or "")
            if kind == "unavailable":
                return "inference_error"
            if kind == "not_run":
                return "not_run"
            if kind == "withheld":
                message = (
                    details.get("ml_error") if isinstance(details, dict) else None
                )
                return _script_refusal_status(
                    message if isinstance(message, str) else result.ml_error
                ) or "withheld"

    return _script_refusal_status(result.ml_error)


def _confidence_semantics(ml) -> str | None:
    """Say which class the score belongs to, and whether it is calibrated.

    ``ml.confidence`` is the estimator's positive-class score. For a model whose
    positive class is malware that is the malicious-class score even when the
    prediction is benign; without this sentence a reader can read it backwards.
    """
    if ml is None:
        return None
    text = (
        "probability of the malicious class (the model's positive class); "
        "it is not a threat-severity score"
    )
    if not is_calibrated(ml.calibration_status):
        text += (
            "; the value is an uncalibrated model score, not a real-world "
            "likelihood"
        )
    return text


def _recorded_selection(result: AnalysisResult) -> dict | None:
    """The selection block persisted alongside the prediction, if any.

    A withheld run has no ``ml_result`` but still records which candidate the
    selection layer named; reading it from the governance payload keeps the two
    facts (selected vs executed) independent after a reload.
    """
    governance = result.ml_governance
    if not isinstance(governance, dict):
        return None
    selection = governance.get("selection")
    return selection if isinstance(selection, dict) else None


def build_analysis_response(analysis_id: str, result: AnalysisResult) -> AnalysisResponse:
    ml = result.ml_result
    risk = result.risk_result
    static_status, static_reason = static_analysis(result)
    selection = _recorded_selection(result)
    is_pe = result.file_type == "pe"

    response = AnalysisResponse(
        analysis_id=analysis_id,
        status=result.status,
        verdict=result.verdict,
        file_name=result.file_name,
        file_type=result.file_type,
        file_size=result.file_size,
        sha256=result.sha256,
        is_malicious=result.is_malicious,
        # ``RiskResult.score`` is a plain float for M6 back-compatibility and
        # holds 0.0 for an unscored analysis. ``AnalysisResult.is_scored`` is
        # the flag that distinguishes a measured zero, and it is what decides
        # whether a score is reported at all. Passing ``risk.score``
        # unconditionally would turn "never scored" into "scored zero" for
        # every queued, failed and format-unsupported result.
        risk_score=risk.score if result.is_scored else None,
        is_scored=result.is_scored,
        # Static-analysis state is derived from extraction provenance, not from
        # the risk score: a zero score is also what an unscored run returns.
        static_analysis_status=static_status,
        static_analysis_reason=static_reason,
        static_analysis_label=static_analysis_label(static_status),
        risk_level=risk.level,
        risk_score_basis=risk.score_basis,
        ml_prediction=ml.effective_prediction if ml else None,
        ml_stored_prediction=ml.prediction if ml else None,
        ml_confidence=ml.confidence if ml else None,
        ml_predicted_class=_predicted_class(ml),
        ml_prediction_status=_prediction_status(ml),
        ml_inference_status=_ml_inference_status(result),
        ml_confidence_semantics=_confidence_semantics(ml),
        ml_threshold=ml.threshold if ml else None,
        ml_threshold_source=ml.threshold_source if ml else None,
        ml_calibration_status=ml.calibration_status if ml else None,
        ml_enforcement_eligible=ml.enforcement_eligible if ml else None,
        ml_enforcement_reason=ml.enforcement_reason if ml else None,
        ml_configured_enforcement_mode=(
            ml.configured_enforcement_mode if ml else None
        ),
        ml_effective_enforcement_mode=ml.effective_enforcement_mode if ml else None,
        ml_experimental=ml.experimental if ml else None,
        verdict_reason=result.verdict_reason,
        model_name=ml.model_name if ml else None,
        model_version=ml.model_version if ml else None,
        ml_fallback=dict(ml.fallback) if ml and getattr(ml, "fallback", None) else None,
        feature_schema_id=ml.feature_schema_id if ml else None,
        schema_id=ml.schema_id if ml else None,
        breakdown=[
            RiskFindingSchema(
                factor_name=f.factor_name,
                contribution=f.contribution,
                description=f.description,
                severity=_severity_value(f),
                category=f.category,
                evidence=f.evidence,
                finding_id=finding_id_for(f.factor_name),
            )
            for f in risk.breakdown
        ],
        feature_importance=ml.feature_importance if ml else {},
        feature_importance_kind=ml.feature_importance_kind if ml else "unknown",
        feature_importance_scope=ml.feature_importance_scope if ml else "global",
        local_explanation=_local_explanation(ml),
        explanation=result.explanation,
        created_at=result.started_at.isoformat(),
        completed_at=result.completed_at.isoformat() if result.completed_at else None,
        error=result.error,
        ml_error=result.ml_error,
        pe_subtype=result.pe_subtype,
        pe_subtype_label=(
            subtype_label(result.pe_subtype)
            if is_pe and result.pe_subtype
            else None
        ),
        ml_selected_model=(selection or {}).get("selected_model"),
        ml_selected_version=(selection or {}).get("selected_version"),
        ml_selection_route=(selection or {}).get("route") or None,
        ml_selection_status=selection_status_label(selection),
        ml_selection_reason=(selection or {}).get("reason") or None,
        # Kept for API compatibility; no supported format populates it.
        format_details=None,
        # PE-only Authenticode evidence, produced once during extraction and
        # carried on the result. Absent for non-PE files and legacy records.
        authenticode=(
            result.authenticode if result.file_type == "pe" else None
        ),
        # M11 observability: pass the already-bounded, already-versioned
        # payloads through. An absent field stays None; nothing is synthesized
        # here, and none of these can change the verdict above.
        evidence=result.analysis_evidence,
        decision_trace=result.analysis_trace,
        feature_diagnostics=result.feature_diagnostics,
        consistency_report=result.consistency_report,
        # Static + ML evidence correlation. Presentation-only: derived here from
        # the existing result, never written back, never a scoring input.
        evidence_correlation=correlate(result).as_dict(),
        deobfuscation=(
            getattr(result, "deobfuscation", None)
            or (
                (result.analysis_evidence or {}).get("deobfuscation")
                if isinstance(result.analysis_evidence, dict)
                else None
            )
        ),
    )
    # Redact host paths in every public string field (file name, explanation,
    # error text, breakdown evidence), not only the observability payloads.
    return AnalysisResponse.model_validate(redact_paths(response.model_dump()))
