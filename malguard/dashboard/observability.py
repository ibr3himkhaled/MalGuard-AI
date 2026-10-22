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

#: The evidence sections the template reads.
EVIDENCE_SECTIONS = (
    "structural",
    "extraction",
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


def render_safe_diagnostics(diagnostics: Any) -> dict[str, Any] | None:
    """Shape a feature-diagnostics report for rendering. ``None`` when there
    is nothing renderable."""
    if not isinstance(diagnostics, dict):
        return None
    raw_warnings = diagnostics.get("warnings")
    warnings = [
        str(warning) for warning in raw_warnings
    ] if isinstance(raw_warnings, list) else []
    return {
        "diagnostics_version": str(diagnostics.get("diagnostics_version", "")),
        "observed_count": int(diagnostics.get("observed_count", 0) or 0),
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
