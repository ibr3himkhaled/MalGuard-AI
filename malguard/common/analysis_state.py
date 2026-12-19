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


def ml_inference_reason(result: Any) -> str | None:
    """Structured reason recorded with the ML inference state, if any."""
    governance = getattr(result, "ml_governance", None)
    if isinstance(governance, dict):
        inference = governance.get("inference")
        if isinstance(inference, dict):
            reason = inference.get("reason")
            if isinstance(reason, str) and reason:
                return reason
    trace = getattr(result, "analysis_trace", None)
    if isinstance(trace, dict):
        for event in trace.get("events") or []:
            if not isinstance(event, dict) or event.get("stage") != "ml_prediction":
                continue
            details = event.get("details")
            if isinstance(details, dict):
                reason = details.get("reason")
                if isinstance(reason, str) and reason:
                    return reason
    return None


def _core_engine_names(file_type: str | None) -> tuple[str, ...] | None:
    try:
        from malguard.security_intelligence.models import (
            CORE_ENGINE_INVENTORY,
            applicable_engines,
        )
    except Exception:  # pragma: no cover - defensive import boundary
        return None
    if file_type is None:
        return CORE_ENGINE_INVENTORY
    inventory = applicable_engines(file_type)
    return tuple(name for name in inventory if name in CORE_ENGINE_INVENTORY)


def derive_core_analysis(
    *,
    extraction_status: str | None,
    model_input_status: str | None,
    structural_status: str | None,
    ml_coverage: str | None,
    ml_status: str | None = None,
    ml_reason: str | None = None,
    core_engine_states: dict[str, str] | None = None,
    file_type: str | None = None,
    archive_member_inspection_complete: bool | None = None,
) -> dict[str, Any]:
    """Derive core-analysis completeness from required work only.

    Core work is applicable built-in engines, static extraction, structural
    validation and ML execution/failure status. Optional enrichment engines
    never appear in this denominator.
    """
    extraction = str(extraction_status or "unknown")
    model_input = str(model_input_status or "unknown")
    structural = str(structural_status or "not_checked")
    ml_cov = str(ml_coverage or ml_coverage_state(ml_status))

    engine_states_out: dict[str, str] | None = None
    configured_total: int | None = None
    completed_count: int | None = None
    engine_incomplete: dict[str, str] = {}
    if core_engine_states is not None:
        allowed = set(_core_engine_names(file_type) or ())
        states = {
            str(name): str(status)
            for name, status in core_engine_states.items()
            if not allowed or str(name) in allowed
        }
        engine_states_out = states
        configured = {
            name: status
            for name, status in states.items()
            if status not in {"unsupported_input", "not_applicable"}
        }
        configured_total = len(configured)
        completed_count = sum(
            1 for status in configured.values() if status in COMPLETED_ENGINE_STATUSES
        )
        engine_incomplete = {
            name: status
            for name, status in configured.items()
            if status not in COMPLETED_ENGINE_STATUSES
        }

    ml_failure = False
    ml_failure_label: str | None = None
    if ml_status in {"inference_error", "unavailable"} or ml_cov == "unavailable":
        ml_failure = True
        ml_failure_label = ml_reason or ml_status or "unavailable"
    elif ml_status == "not_run" or ml_cov == "not_run":
        ml_failure = True
        ml_failure_label = ml_status or "not_run"
    elif str(ml_reason or "") == "artifact_unavailable":
        ml_failure = True
        ml_failure_label = "artifact_unavailable"

    is_archive = str(file_type or "").strip().lower() == "archive"
    # An archive is only incomplete for its members when the bounded inspection
    # did not cover them: a completed walk within budget is the whole job this
    # build does for an archive.
    archive_members_incomplete = (
        is_archive and archive_member_inspection_complete is not True
    )
    known_facts = bool(
        extraction != "unknown"
        or structural != "not_checked"
        or (engine_states_out is not None and bool(engine_states_out))
        or ml_cov not in {"unknown", ""}
        or ml_status
        or ml_reason
    )

    reasons: list[str] = []
    if extraction == "unknown":
        if known_facts:
            reasons.append("static_extraction:not_recorded")
    elif extraction != "complete":
        reasons.append(f"static_extraction:{extraction}")
    if model_input in {"partial", "failed"}:
        reasons.append(f"model_input:{model_input}")
    if structural == "not_checked":
        if known_facts:
            reasons.append("structural_validation:not_checked")
    elif structural != "validated":
        reasons.append(f"structural_validation:{structural}")
    for name, status in sorted(engine_incomplete.items()):
        reasons.append(f"core_engine:{name}={status}")
    if core_engine_states is not None and configured_total == 0:
        reasons.append("core_engine:none_recorded")
    if ml_failure:
        reasons.append(f"ml:{ml_failure_label}")
    if archive_members_incomplete:
        reasons.append("archive_member_contents_not_inspected")

    engine_ok = core_engine_states is None or (
        (configured_total or 0) > 0 and completed_count == configured_total
    )
    complete = bool(
        extraction == "complete"
        and structural == "validated"
        and model_input not in {"partial", "failed"}
        and engine_ok
        and not ml_failure
        and not archive_members_incomplete
    )
    if complete:
        status = "complete"
    elif not known_facts:
        status = "unknown"
    else:
        status = "partial"

    parts: list[str] = []
    if configured_total is not None:
        parts.append(
            f"core engine execution {completed_count}/{configured_total} "
            "required core engines completed"
        )
    else:
        parts.append("core engine execution not recorded")
    parts.append(
        f"static extraction {extraction}; model input {model_input}; "
        f"structural validation {structural}; ML {ml_cov}"
    )
    if ml_reason:
        parts.append(f"ML reason {ml_reason}")
    if archive_members_incomplete:
        parts.append("archive member contents not inspected (metadata-only walk)")
    elif is_archive:
        parts.append("archive members inspected within budget (head reads only)")
    return {
        "status": status,
        "complete": complete,
        "label": CORE_STATUS_LABELS.get(status, "Analysis Unknown"),
        "meaning": CORE_ANALYSIS_MEANING,
        "basis": "; ".join(parts),
        "static_extraction": extraction,
        "model_input": model_input,
        "structural_validation": structural,
        "ml_coverage": ml_cov,
        "ml_status": str(ml_status) if ml_status else None,
        "ml_reason": str(ml_reason) if ml_reason else None,
        "engines_completed": completed_count,
        "engines_total": len(engine_states_out) if engine_states_out is not None else None,
        "engines_configured_total": configured_total,
        "engine_states": engine_states_out,
        "incomplete_reasons": reasons,
        "archive_metadata_only": archive_members_incomplete,
    }


def derive_optional_enrichment(
    optional_engine_states: dict[str, str] | None,
) -> dict[str, Any]:
    """Derive optional-enrichment coverage with its own statuses/denominator."""
    try:
        from malguard.security_intelligence.models import (
            ENGINE_DEPENDENCIES,
            OPTIONAL_ENGINE_INVENTORY,
        )
    except Exception:  # pragma: no cover - defensive import boundary
        OPTIONAL_ENGINE_INVENTORY = ("yara", "capa", "attck", "misp")
        ENGINE_DEPENDENCIES = {"attck": "capa"}
    dependencies = dict(ENGINE_DEPENDENCIES)
    if optional_engine_states is None:
        return {
            "status": "unknown",
            "complete": False,
            "label": OPTIONAL_STATUS_LABELS["unknown"],
            "meaning": OPTIONAL_ENRICHMENT_MEANING,
            "basis": "optional enrichment status not recorded",
            "engine_execution": "unknown",
            "engine_execution_ratio": None,
            "engines_completed": None,
            "engines_total": None,
            "engines_configured_total": None,
            "engines_excluded": {},
            "engines_excluded_counts": {},
            "engine_states": None,
            "status_counts": {},
            "dependencies": dependencies,
            "engine_execution_meaning": (
                "optional enrichment was not recorded for this analysis"
            ),
        }

    allowed = set(OPTIONAL_ENGINE_INVENTORY)
    states = {
        str(name): str(status)
        for name, status in optional_engine_states.items()
        if str(name) in allowed
    }
    excluded = {
        name: status
        for name, status in states.items()
        if status in OPTIONAL_EXCLUDED_STATUSES
    }
    configured = {
        name: status
        for name, status in states.items()
        if status not in OPTIONAL_EXCLUDED_STATUSES
    }
    excluded_counts: dict[str, int] = {}
    for status in excluded.values():
        excluded_counts[status] = excluded_counts.get(status, 0) + 1
    status_counts: dict[str, int] = {}
    for status in states.values():
        status_counts[status] = status_counts.get(status, 0) + 1
    total = len(states)
    configured_total = len(configured)
    completed = sum(
        1 for status in configured.values() if status in COMPLETED_ENGINE_STATUSES
    )
    if configured_total == 0:
        engine_state = "none"
        ratio = 0.0
        if total == 0:
            status = "unknown"
        elif all(
            s in {"unsupported_input", "not_applicable"} for s in states.values()
        ):
            status = "not_applicable"
        elif any(s == "not_configured" for s in states.values()):
            status = "not_configured"
        elif any(s == "disabled" for s in states.values()):
            status = "disabled"
        else:
            status = "not_applicable"
    else:
        ratio = completed / configured_total
        if ratio == 1.0:
            engine_state = "full"
            status = "complete"
        elif ratio >= 0.5:
            engine_state = "partial"
            status = "partial"
        elif ratio > 0:
            engine_state = "minimal"
            status = "partial"
        else:
            engine_state = "none"
            status = "unavailable"

    basis = (
        f"optional engine execution {engine_state} "
        f"({completed} of {configured_total} applicable and configured optional "
        "engines completed)"
        + (
            f"; excluded from denominator: {len(excluded)} "
            f"({', '.join(sorted(excluded))})"
            if excluded
            else ""
        )
    )
    return {
        "status": status,
        "complete": status == "complete",
        "label": OPTIONAL_STATUS_LABELS.get(status, "Optional Enrichment Unknown"),
        "meaning": OPTIONAL_ENRICHMENT_MEANING,
        "basis": basis,
        "engine_execution": engine_state,
        "engine_execution_ratio": ratio,
        "engines_completed": completed,
        "engines_total": total,
        "engines_configured_total": configured_total,
        "engines_excluded": excluded,
        "engines_excluded_counts": excluded_counts,
        "engine_states": states,
        "status_counts": status_counts,
        "dependencies": dependencies,
        "engine_execution_meaning": (
            f"{completed} of {configured_total} applicable and configured "
            "optional engines completed; disabled, unconfigured, unsupported "
            "and not-applicable engines are excluded from the denominator and "
            "reported separately; unavailable engines, timeouts, errors, "
            "size/resource-limit skips and dependency skips remain in the "
            "denominator and are never counted as completed or as no findings"
        ),
    }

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
    "core analysis complete: applicable built-in engines (IOC extraction and "
    "deobfuscation where applicable) completed, static feature extraction "
    "completed, structural validation passed, model inference did not fail or "
    "require a missing artifact, and archive scope (when applicable) was fully "
    "inspected; optional YARA/CAPA/MISP/ATT&CK enrichment is reported "
    "separately and never controls this flag"
)
CORE_ANALYSIS_MEANING = ANALYSIS_COMPLETE_MEANING
OPTIONAL_ENRICHMENT_MEANING = (
    "optional enrichment coverage across YARA, CAPA, MISP and dependent "
    "ATT&CK mapping; unavailable, disabled, unconfigured, unsupported and "
    "not-applicable engines are reported with their own statuses and never "
    "affect core analysis completeness"
)
OVERALL_MEANING = (
    "legacy combined view of engine execution, static extraction, structural "
    "validation and ML; core analysis completeness and optional enrichment "
    "coverage are the separated authoritative dimensions"
)

CORE_STATUS_LABELS = {
    "complete": "Analysis Complete",
    "partial": "Analysis Incomplete",
    "unknown": "Analysis Unknown",
}
OPTIONAL_STATUS_LABELS = {
    "complete": "Optional Enrichment Complete",
    "partial": "Optional Enrichment Partial",
    "unavailable": "Optional Enrichment Unavailable",
    "not_applicable": "Optional Enrichment Not Applicable",
    "disabled": "Optional Enrichment Disabled",
    "not_configured": "Optional Enrichment Not Configured",
    "unknown": "Optional Enrichment Unknown",
}
COMPLETED_ENGINE_STATUSES = frozenset(
    {"completed_with_findings", "completed_no_findings"}
)
OPTIONAL_EXCLUDED_STATUSES = frozenset(
    {"unsupported_input", "not_applicable", "not_configured", "disabled"}
)

ML_COVERAGE_BY_STATUS = {
    "predicted": "executed",
    # A language this build has no model for is not a withheld model: there is
    # no candidate that could have been used. "Withheld" describes a model that
    # exists and was not applied, so the two states must not share a name.
    "unsupported_language": "not_applicable_no_model",
    # A language the classifier could not determine is a different fact again:
    # something was expected to decide it and did not.
    "unknown_language": "withheld_language_undetermined",
    "ambiguous_language": "withheld_language_undetermined",
    "withheld": "withheld",
    "model_inactive": "withheld",
    "inference_error": "unavailable",
    "unavailable": "unavailable",
    "not_run": "not_run",
}


#: How each coverage state reads on a page. A raw token is a database value,
#: not something a person should have to decode beside a verdict.
ML_COVERAGE_LABELS = {
    "executed": "Model scored the file",
    "not_applicable_no_model": "No model for this language in this build",
    "withheld_language_undetermined": "Language could not be determined",
    "withheld": "Model withheld",
    "unavailable": "Model unavailable",
    "not_run": "Model did not run",
    "unknown": "Model coverage not recorded",
}


def ml_coverage_label(state: str | None) -> str:
    return ML_COVERAGE_LABELS.get(str(state or "unknown"), "Model coverage not recorded")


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
    stored_core = coverage.get("core_analysis")
    if not isinstance(stored_core, dict):
        stored_core = None

    structural = (
        str(structural_record.get("status"))
        if isinstance(structural_record, dict) and structural_record.get("status")
        else str(
            coverage.get("structural_validation")
            or (stored_core or {}).get("structural_validation")
            or "not_checked"
        )
    )
    extraction = (
        str(extraction_record.get("status"))
        if isinstance(extraction_record, dict) and extraction_record.get("status")
        else str(
            coverage.get("static_extraction")
            or (stored_core or {}).get("static_extraction")
            or "unknown"
        )
    )
    not_applicable: list[str] = []
    if isinstance(extraction_record, dict):
        not_applicable = [
            str(name) for name in (extraction_record.get("not_applicable_names") or [])
        ][:8]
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

    ml_coverage = str(
        coverage.get("ml_coverage")
        or (stored_core or {}).get("ml_coverage")
        or ml_coverage_state(ml_status)
    )
    ml_reason = ml_inference_reason(result)
    if not ml_reason and stored_core is not None:
        stored_reason = stored_core.get("ml_reason")
        if isinstance(stored_reason, str) and stored_reason:
            ml_reason = stored_reason
    stored_ml_status = (stored_core or {}).get("ml_status")
    if not ml_status and isinstance(stored_ml_status, str) and stored_ml_status:
        ml_status = stored_ml_status
    if stored_core is not None and isinstance(stored_core.get("engine_states"), dict):
        core_engine_states = dict(stored_core["engine_states"])
    elif isinstance(coverage.get("engine_states"), dict):
        core_engine_states = dict(coverage["engine_states"])
    else:
        core_engine_states = None
    diagnostics_record = getattr(result, "feature_diagnostics", None)
    model_input = coverage.get("model_input") or (stored_core or {}).get("model_input")
    if not isinstance(model_input, str) or not model_input:
        if isinstance(diagnostics_record, dict) and diagnostics_record.get(
            "model_input_status"
        ):
            model_input = str(diagnostics_record["model_input_status"])
        else:
            model_input = extraction
    # The archive member-walk verdict travels in the same coverage envelope the
    # rest of this function reads. Omitting it here made the recomputed
    # completion contradict the in-run one for the same analysis.
    _inspection = coverage.get("archive_member_inspection")
    archive_members_complete = (
        bool(_inspection.get("complete")) if isinstance(_inspection, dict) else None
    )
    if archive_members_complete is None:
        stored_inspection = (stored_core or {}).get("archive_member_inspection")
        if isinstance(stored_inspection, dict):
            archive_members_complete = bool(stored_inspection.get("complete"))
    core_analysis = derive_core_analysis(
        extraction_status=extraction,
        model_input_status=model_input,
        structural_status=structural,
        ml_coverage=ml_coverage,
        ml_status=ml_status,
        ml_reason=ml_reason,
        core_engine_states=core_engine_states,
        file_type=str(getattr(result, "file_type", "") or "") or None,
        archive_member_inspection_complete=archive_members_complete,
    )
    if status in {"failed", "queued", "processing"} and core_analysis["complete"]:
        core_analysis = {
            **core_analysis,
            "status": "partial",
            "complete": False,
            "label": CORE_STATUS_LABELS["partial"],
            "incomplete_reasons": [
                *core_analysis["incomplete_reasons"],
                f"workflow:{status}",
            ],
        }
    if not coverage and core_analysis["complete"]:
        # Without a recorded security-intelligence coverage envelope the core
        # engine work is unverified; never promote missing evidence to complete.
        core_analysis = {
            **core_analysis,
            "status": "unknown",
            "complete": False,
            "label": CORE_STATUS_LABELS["unknown"],
            "incomplete_reasons": [
                *core_analysis["incomplete_reasons"],
                "coverage:not_recorded",
            ],
        }
    stored_optional = coverage.get("optional_enrichment")
    if isinstance(stored_optional, dict):
        optional_enrichment = dict(stored_optional)
    elif isinstance(coverage.get("engine_states"), dict):
        optional_enrichment = derive_optional_enrichment(
            dict(coverage["engine_states"])
        )
    else:
        optional_enrichment = derive_optional_enrichment(None)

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

    # A complete evidence envelope cannot describe a queued, processing or
    # failed workflow. Keep the dimensions consistent while a worker is still
    # running (or after it failed): the caller receives a partial result rather
    # than a presentation-time validation error.
    if status in {"failed", "queued", "processing"} and overall == "complete":
        overall = "partial"

    basis = (
        f"engine execution {engine_execution}"
        + (f" ({completed}/{configured} applicable and configured)" if known_engine else "")
        + f"; static extraction {extraction}; structural validation {structural}; "
        f"ML {ml_coverage}"
    )
    # analysis_complete is the core-analysis verdict for every format. The
    # archive-specific downgrade that used to live here predates bounded member
    # inspection: it forced every archive to incomplete and contradicted a
    # core_analysis that had just come back complete, which the response schema
    # refuses and the API answered with a 500.
    analysis_complete = bool(core_analysis["complete"])
    if not analysis_complete and overall == "complete":
        # Overall evidence completeness cannot exceed the core analysis it is
        # built from: an archive whose member walk was not recorded is not a
        # complete evidence envelope, whatever its engines report.
        overall = "partial"
    return {
        "workflow_status": status,
        "workflow_status_meaning": _WORKFLOW_MEANINGS.get(status, "unrecognised workflow state"),
        "structural_validation": structural,
        "structural_validation_meaning": STRUCTURAL_MEANING,
        "static_extraction": extraction,
        "static_extraction_meaning": EXTRACTION_MEANING,
        "static_extraction_reason": extraction_reason,
        "static_extraction_not_applicable": not_applicable,
        "ml_status": ml_status,
        "ml_status_meaning": ML_MEANING,
        "ml_coverage": ml_coverage,
        "ml_coverage_label": ml_coverage_label(ml_coverage),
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
        "core_analysis": core_analysis,
        "optional_enrichment": optional_enrichment,
        "overall_evidence_completeness": overall,
        "overall_evidence_completeness_basis": basis,
        "analysis_complete": analysis_complete,
        "analysis_complete_meaning": CORE_ANALYSIS_MEANING,
        "overall_evidence_completeness_meaning": OVERALL_MEANING,
    }
