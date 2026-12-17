"""One vocabulary for language, completion and coverage semantics.

The backend, the persisted record, the API, the dashboard and the PDF all have
to say the same thing about:

* which language the submitted file is written in,
* which interpreter it invokes,
* whether the workflow finished versus whether every inspection stage was
  complete, and
* what a coverage ratio actually covers.

The values are derived from facts already recorded on an
:class:`~malguard.common.types.AnalysisResult`. Nothing here re-scores, re-runs
or rewrites evidence: legacy records get an explicitly *derived* presentation
value and never an invented measurement.
"""

from __future__ import annotations

import re
from typing import Any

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


def ml_inference_status(result: Any) -> str | None:
    """One structured ML state for the API, dashboard, report and PDF.

    The executor persists the service's own status alongside the prediction
    (``ml_governance.inference``) and in the ML trace event. Records written
    before that existed are classified from the service's fixed-prefix
    abstention message, never from arbitrary error prose. A withheld run is not
    an inference failure; keeping that distinction in one field is the point.
    """
    if getattr(result, "ml_result", None) is not None:
        return "predicted"

    governance = getattr(result, "ml_governance", None)
    if isinstance(governance, dict):
        inference = governance.get("inference")
        if isinstance(inference, dict):
            status = inference.get("inference_status")
            if isinstance(status, str) and status:
                return status

    trace = getattr(result, "analysis_trace", None)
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
                    message if isinstance(message, str) else getattr(result, "ml_error", None)
                ) or "withheld"

    return _script_refusal_status(getattr(result, "ml_error", None))

PRIMARY_LANGUAGE_SOURCE_CONTENT = "script_content_classifier"
PRIMARY_LANGUAGE_SOURCE_LEGACY = "legacy_ml_routing_metadata"
PRIMARY_LANGUAGE_SOURCE_NONE = "not_recorded"

#: What the deobfuscation language field has always meant. It names the decoder
#: table that was selected, not the language of the uploaded file.
DEOBFUSCATION_LANGUAGE_MEANING = (
    "deobfuscation engine language selection (a decoder-table heuristic); it "
    "does not identify the primary file language"
)

_WORKFLOW_MEANINGS = {
    "completed": "the applicable processing pipeline terminated and its final state was persisted",
    "failed": (
        "the processing pipeline terminated with an error; no final analysis "
        "state was produced"
    ),
    "processing": "the processing pipeline is still running",
    "queued": "the analysis has not started",
}

STRUCTURAL_MEANING = (
    "the submitted input passed (or failed) its format's structural checks; "
    "independent of how many features were extracted"
)
EXTRACTION_MEANING = (
    "how completely the applicable static feature groups were measured; a "
    "completed workflow can legitimately have partial extraction"
)
ML_MEANING = (
    "whether a compatible model executed; unsupported language, an inactive "
    "model and an intentional withholding are compatibility states, not "
    "inference failures"
)
ANALYSIS_COMPLETE_MEANING = (
    "engine execution full, static extraction complete and structural "
    "validation passed; ML compatibility is deliberately not part of this flag"
)
OVERALL_MEANING = (
    "whether engine execution, static extraction, structural validation and ML "
    "together represent the intended inspection scope"
)

ML_COVERAGE_BY_STATUS = {
    "predicted": "executed",
    "unsupported_language": "withheld_unsupported_language",
    "unknown_language": "withheld_unsupported_language",
    "ambiguous_language": "withheld_unsupported_language",
    "withheld": "withheld",
    "model_inactive": "withheld",
    "inference_error": "unavailable",
    "unavailable": "unavailable",
    "not_run": "not_run",
}


def ml_coverage_state(status: str | None) -> str:
    """Map one structured ML status to a coverage state (never a guess)."""
    if not status:
        return "unknown"
    return ML_COVERAGE_BY_STATUS.get(status, "unknown")


def _deobfuscation(result: Any) -> dict[str, Any] | None:
    deob = getattr(result, "deobfuscation", None)
    if isinstance(deob, dict):
        return deob
    evidence = getattr(result, "analysis_evidence", None)
    if isinstance(evidence, dict) and isinstance(evidence.get("deobfuscation"), dict):
        return evidence["deobfuscation"]
    return None


def build_language_metadata(result: Any) -> dict[str, Any]:
    """Three language facts, kept apart.

    New records carry ``AnalysisResult.language_metadata`` produced from the
    content classifier and the verified-invocation scan. Legacy records never
    recorded those, so the primary language is derived from the persisted ML
    routing metadata and marked as derived; embedded interpreters stay
    ``None`` ("not recorded") rather than being guessed from prose.
    """
    deob = _deobfuscation(result)
    stored = getattr(result, "language_metadata", None)
    if isinstance(stored, dict) and stored.get("primary_language"):
        meta = dict(stored)
    else:
        governance = getattr(result, "ml_governance", None)
        inference: dict[str, Any] = {}
        if isinstance(governance, dict):
            candidate = governance.get("inference")
            if isinstance(candidate, dict):
                inference = candidate
        primary = inference.get("detected_language")
        meta = {
            "primary_language": primary,
            "primary_language_source": (
                PRIMARY_LANGUAGE_SOURCE_LEGACY if primary else PRIMARY_LANGUAGE_SOURCE_NONE
            ),
            "primary_language_confidence": None,
            "primary_language_evidence": None,
            "embedded_interpreters": None,
            "embedded_interpreters_source": "not_recorded",
            "decoded_content_language": None,
            "decoded_content_language_reason": "not_recorded",
        }

    if deob is not None:
        if deob.get("decoded"):
            if deob.get("decoded_usable_text") is False:
                meta["decoded_content_language_reason"] = "decoded_bytes_not_usable_text"
        elif meta.get("decoded_content_language_reason") in (None, "not_recorded"):
            meta["decoded_content_language_reason"] = "no_decode"
        meta["deobfuscation_detected_language"] = deob.get("detected_language")
        meta["deobfuscation_detected_language_meaning"] = DEOBFUSCATION_LANGUAGE_MEANING
    else:
        meta.setdefault("deobfuscation_detected_language", None)
        meta.setdefault("deobfuscation_detected_language_meaning", None)
    if meta.get("embedded_interpreters") is None:
        meta.setdefault("embedded_interpreters_source", "not_recorded")
    return meta


def coverage_from_result(result: Any) -> dict[str, Any] | None:
    evidence = getattr(result, "analysis_evidence", None)
    if not isinstance(evidence, dict):
        return None
    security = evidence.get("security_intelligence")
    if not isinstance(security, dict):
        return None
    extended = security.get("extended_risk")
    if not isinstance(extended, dict):
        return None
    coverage = extended.get("coverage")
    return dict(coverage) if isinstance(coverage, dict) else None


def _excluded_counts(coverage: dict[str, Any]) -> dict[str, int]:
    counts = coverage.get("engines_excluded_counts")
    if isinstance(counts, dict):
        return {str(k): int(v) for k, v in counts.items() if isinstance(v, (int, float))}
    excluded = coverage.get("engines_excluded")
    if isinstance(excluded, dict):
        counted: dict[str, int] = {}
        for status in excluded.values():
            key = str(status)
            counted[key] = counted.get(key, 0) + 1
        return counted
    return {}


def build_completion(result: Any, ml_status: str | None) -> dict[str, Any]:
    """Name each completion dimension and never collapse them.

    Legacy records lack the newer coverage keys, so the engine numerator and
    denominator are read from the stored counts and the ratio is derived from
    them. Missing facts stay ``unknown``; a workflow that finished is never
    allowed to imply that every inspection stage was complete.
    """
    status = str(getattr(result, "status", "") or "unknown")
    structural_record = getattr(result, "structural_validation", None)
    extraction_record = getattr(result, "extraction_provenance", None)
    coverage = coverage_from_result(result) or {}

    structural = (
        str(structural_record.get("status"))
        if isinstance(structural_record, dict) and structural_record.get("status")
        else str(coverage.get("structural_validation") or "not_checked")
    )
    extraction = (
        str(extraction_record.get("status"))
        if isinstance(extraction_record, dict) and extraction_record.get("status")
        else str(coverage.get("static_extraction") or "unknown")
    )
    extraction_reason = None
    if isinstance(extraction_record, dict):
        extraction_reason = extraction_record.get("extraction_error")
        if extraction == "partial" and not extraction_reason:
            defaulted = extraction_record.get("defaulted_names") or []
            if defaulted:
                extraction_reason = (
                    "feature groups not measured: " + ", ".join(str(n) for n in defaulted[:8])
                )
            else:
                fills = (
                    extraction_record.get("default_value_names")
                    or extraction_record.get("contract_default_value_names")
                    or []
                )
                if fills:
                    extraction_reason = (
                        "feature values policy-filled rather than measured: "
                        + ", ".join(str(n) for n in fills[:8])
                    )

    completed = coverage.get("engines_completed")
    configured = coverage.get("engines_configured_total")
    total = coverage.get("engines_total")
    completed = int(completed) if isinstance(completed, (int, float)) else None
    configured = int(configured) if isinstance(configured, (int, float)) else None
    total = int(total) if isinstance(total, (int, float)) else None
    ratio = coverage.get("engine_execution_ratio")
    if not isinstance(ratio, (int, float)):
        ratio = (
            completed / configured
            if completed is not None and configured not in (None, 0)
            else None
        )
    engine_execution = (
        str(coverage.get("engine_execution"))
        if coverage.get("engine_execution")
        else "unknown"
    )
    if engine_execution == "full" and ratio is not None and ratio < 1.0:
        # A stored legacy label is not trusted over its own counts.
        engine_execution = "partial"
    engine_meaning = coverage.get("engine_execution_meaning") or (
        f"{completed if completed is not None else 'unknown'} of "
        f"{configured if configured is not None else 'unknown'} applicable and "
        "configured security engines completed; unsupported, not-applicable, "
        "not-configured and disabled engines are excluded from the denominator "
        "and reported separately"
    )

    ml_coverage = str(coverage.get("ml_coverage") or ml_coverage_state(ml_status))

    known_engine = completed is not None and configured is not None
    if engine_execution == "full" and extraction == "complete" and structural == "validated":
        if ml_coverage == "executed":
            overall = "complete"
        else:
            overall = "partial"
    elif known_engine or extraction != "unknown" or structural != "not_checked":
        overall = "partial"
    else:
        overall = "unknown"

    basis = (
        f"engine execution {engine_execution}"
        + (f" ({completed}/{configured} applicable and configured)" if known_engine else "")
        + f"; static extraction {extraction}; structural validation {structural}; "
        f"ML {ml_coverage}"
    )
    analysis_complete = bool(
        engine_execution == "full" and extraction == "complete" and structural == "validated"
    )
    if str(getattr(result, "file_type", "") or "").strip().lower() == "archive":
        basis += "; archive member contents not inspected (metadata-only walk)"
        if overall == "complete":
            overall = "partial"
        analysis_complete = False
    return {
        "workflow_status": status,
        "workflow_status_meaning": _WORKFLOW_MEANINGS.get(status, "unrecognised workflow state"),
        "structural_validation": structural,
        "structural_validation_meaning": STRUCTURAL_MEANING,
        "static_extraction": extraction,
        "static_extraction_meaning": EXTRACTION_MEANING,
        "static_extraction_reason": extraction_reason,
        "ml_status": ml_status,
        "ml_status_meaning": ML_MEANING,
        "ml_coverage": ml_coverage,
        "engine_execution": engine_execution,
        "engine_execution_ratio": ratio,
        "engines_completed": completed,
        "engines_configured_total": configured,
        "engines_total": total,
        "engines_excluded": _excluded_counts(coverage),
        "engine_states": (
            dict(coverage["engine_states"])
            if isinstance(coverage.get("engine_states"), dict)
            else None
        ),
        "engine_execution_meaning": engine_meaning,
        "overall_evidence_completeness": overall,
        "overall_evidence_completeness_basis": basis,
        "analysis_complete": analysis_complete,
        "analysis_complete_meaning": ANALYSIS_COMPLETE_MEANING,
        "overall_evidence_completeness_meaning": OVERALL_MEANING,
    }
