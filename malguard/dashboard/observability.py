"""Render-safe shaping of the observability payloads (M14 WS-L).

The detail page renders four optional payloads that the pipeline produces:
the evidence envelope, the decision trace, the feature diagnostics and the
consistency report. Each is optional, each is versioned, and each can
arrive in a shape the template does not expect:

* a record written by an older build (a field that did not exist yet);
* a truncated or externally supplied serialization;
* a payload whose top level is not even a mapping.

A template that reads ``result.evidence.sections.extraction.recorded``
raises ``UndefinedError`` on such a payload -- the detail page answers 500
and the operator sees nothing at all, which is exactly the page whose job
is to show what was recorded.

The functions here shape the payloads for rendering. They **invent
nothing**:

* a section that was not recorded stays "not recorded";
* a missing list stays empty (which renders as "none", not as a claim);
* a missing count stays ``0`` -- and the template's own wording already
  says the diagnostics are heuristic observations that do not change the
  verdict;
* a payload that is not a mapping at all becomes ``None``, so the template
  skips its panel entirely rather than rendering an empty one.

The API response is deliberately **not** shaped this way: it passes the
producer's payloads through untouched (the M11 contract), and a consumer
that wants the raw payload keeps it.
"""

from __future__ import annotations

from typing import Any

from malguard.evidence.diagnostics import MAX_LISTED_NAMES

#: Names carried per issue. Equal to the producer's own bound so a rendered
#: list can never be longer than the recorded one.
MAX_DIAGNOSTIC_NAMES = MAX_LISTED_NAMES

#: The evidence sections the template reads.
EVIDENCE_SECTIONS = (
    "structural",
    "extraction",
    "observations",
    "diagnostics",
    "inference",
    "risk",
    "verdict",
)


def render_safe_evidence(evidence: Any) -> dict[str, Any] | None:
    """Shape an evidence envelope for rendering. ``None`` when there is
    nothing renderable."""
    if not isinstance(evidence, dict):
        return None
    raw_sections = evidence.get("sections")
    if not isinstance(raw_sections, dict):
        raw_sections = {}
    sections: dict[str, Any] = {}
    for name in EVIDENCE_SECTIONS:
        entry = raw_sections.get(name)
        recorded = isinstance(entry, dict) and entry.get("recorded") is True
        content = entry.get("content") if isinstance(entry, dict) else None
        sections[name] = {
            "recorded": recorded,
            "content": content if isinstance(content, dict) else {},
        }
    return {
        "evidence_version": str(evidence.get("evidence_version", "")),
        "analysis_id": str(evidence.get("analysis_id", "")),
        "sections": sections,
    }


def render_safe_trace(trace: Any) -> dict[str, Any] | None:
    """Shape a decision trace for rendering. ``None`` when there is nothing
    renderable."""
    if not isinstance(trace, dict):
        return None
    raw_events = trace.get("events")
    events: list[dict[str, Any]] = []
    if isinstance(raw_events, list):
        for raw in raw_events:
            if not isinstance(raw, dict):
                continue
            details = raw.get("details")
            events.append(
                {
                    "stage": str(raw.get("stage", "")),
                    "kind": str(raw.get("kind", "")),
                    "details": details if isinstance(details, dict) else {},
                }
            )
    return {
        "trace_version": str(trace.get("trace_version", "")),
        "analysis_id": str(trace.get("analysis_id", "")),
        "truncated": bool(trace.get("truncated", False)),
        "events": events,
    }


def _diag_count(diagnostics: dict[str, Any], key: str, default: int = 0) -> int:
    """One non-negative count, or ``default`` when the payload has no number.

    ``bool`` is an ``int`` in Python and is never a count here.
    """
    value = diagnostics.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    return int(value)


def _diag_optional_count(diagnostics: dict[str, Any], key: str) -> int | None:
    """Like :func:`_diag_count`, but ``None`` stays ``None``.

    ``measured_count`` is ``None`` when no contract was supplied, which is a
    different statement from a measured zero; the panel keys its wording off
    that difference.
    """
    value = diagnostics.get(key)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return int(value)


def _diag_names(diagnostics: dict[str, Any], key: str) -> list[str]:
    """A bounded list of affected feature names. Absence is an empty list."""
    value = diagnostics.get(key)
    if not isinstance(value, list):
        return []
    return [str(name) for name in value[:MAX_DIAGNOSTIC_NAMES]]


def render_safe_diagnostics(diagnostics: Any) -> dict[str, Any] | None:
    """Shape a feature-diagnostics report for rendering. ``None`` when there
    is nothing renderable.

    The counts and the bounded name lists are carried through: a warning
    that names the affected features is only useful if the names survive
    shaping, and "0 missing" must be readable rather than implied.
    """
    if not isinstance(diagnostics, dict):
        return None
    raw_warnings = diagnostics.get("warnings")
    warnings = [
        str(warning) for warning in raw_warnings
    ] if isinstance(raw_warnings, list) else []
    return {
        "diagnostics_version": str(diagnostics.get("diagnostics_version", "")),
        "observed_count": _diag_count(diagnostics, "observed_count"),
        "measured_count": _diag_optional_count(diagnostics, "measured_count"),
        "contract_id": str(diagnostics.get("contract_id") or ""),
        "expected_count": _diag_count(diagnostics, "expected_count"),
        "missing_required_count": _diag_count(diagnostics, "missing_required_count"),
        "missing_required_names": _diag_names(diagnostics, "missing_required_names"),
        "unexpected_count": _diag_count(diagnostics, "unexpected_count"),
        "unexpected_names": _diag_names(diagnostics, "unexpected_names"),
        "policy_filled_count": _diag_count(diagnostics, "policy_filled_count"),
        "policy_filled_names": _diag_names(diagnostics, "policy_filled_names"),
        "type_mismatch_count": _diag_count(diagnostics, "type_mismatch_count"),
        "type_mismatch_names": _diag_names(diagnostics, "type_mismatch_names"),
        "model_input_status": str(diagnostics.get("model_input_status") or ""),
        "warnings": warnings,
        "diagnostics_failed": bool(diagnostics.get("diagnostics_failed", False)),
    }


def render_safe_consistency(report: Any) -> dict[str, Any] | None:
    """Shape a consistency report for rendering. ``None`` when there is
    nothing renderable."""
    if not isinstance(report, dict):
        return None
    raw_findings = report.get("findings")
    findings: list[dict[str, Any]] = []
    if isinstance(raw_findings, list):
        for raw in raw_findings:
            if not isinstance(raw, dict):
                continue
            findings.append(
                {
                    "severity": str(raw.get("severity", "")),
                    "code": str(raw.get("code", "")),
                    "detail": str(raw.get("detail", "")),
                }
            )
    return {
        "consistency_version": str(report.get("consistency_version", "")),
        "violation_count": int(report.get("violation_count", 0) or 0),
        "warning_count": int(report.get("warning_count", 0) or 0),
        "findings_truncated": bool(report.get("findings_truncated", False)),
        "findings": findings,
    }
