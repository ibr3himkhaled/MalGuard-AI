"""User-facing wording for machine outcome values.

The API and the database keep the machine spellings (``low_risk`` and so on);
only the label shown to a reader is changed here. Every presentation surface
that renders an outcome imports this module, so a stored value cannot be
spelled one way in the API, another in the dashboard and a third in the PDF.
"""

from __future__ import annotations

import math
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover - import for typing only
    from malguard.common.types import AnalysisResult

OUTCOME_LABELS = {
    "malicious": "Malicious",
    "suspicious": "Suspicious",
    "low_risk": "Low Risk",
    "benign": "Benign",
    "inconclusive": "Inconclusive",
    "failed": "Failed",
}

#: How much static analysis actually happened, in the order the evidence
#: supports it. ``findings`` renders the breakdown table; the other four are a
#: sentence plus, for ``incomplete``, the extractor's own reason.
STATIC_ANALYSIS_LABELS = {
    "findings": None,
    "completed_empty": "Static analysis completed — no risk findings recorded.",
    "incomplete": "Static analysis incomplete",
    "not_performed": "Static analysis not performed",
    "unavailable": "Static analysis evidence unavailable",
}


def outcome_label(value: object) -> str:
    """Human label for an outcome, never the raw enum spelling."""
    raw = str(value or "")
    label = OUTCOME_LABELS.get(raw.lower())
    if label is not None:
        return label
    return raw.replace("_", " ").strip().capitalize()


#: File types whose machine spelling is not what a reader should see. A narrow
#: table cell renders ``LEGACY_OFFICE`` by breaking mid-word; the label keeps the
#: same word readable and the wrap happens between words.
FILE_TYPE_LABELS = {
    "legacy_office": "Legacy Office",
    "ooxml": "OOXML",
}


def file_type_label(value: object) -> str:
    """Human label for a routed file type, never a mid-word break."""
    raw = str(value or "").strip()
    label = FILE_TYPE_LABELS.get(raw.lower())
    if label is not None:
        return label
    return raw.replace("_", " ").upper() if "_" in raw else raw.upper()


def static_analysis_label(status: str | None) -> str | None:
    return STATIC_ANALYSIS_LABELS.get(str(status or ""))


def selection_status_label(selection: dict | None) -> str | None:
    """Plain-language selection evidence state, or ``None`` when unrecorded.

    Mirrors the frontend's route-level wording, but for one analysis. Selection
    evidence is a different dimension from execution: a quality-approved model
    can still be withheld, and a report-only model can score without being
    quality-approved.
    """
    if not isinstance(selection, dict) or not selection.get("selected_model"):
        return None
    gates = selection.get("quality_gate_failures") or []
    status = str(selection.get("selection_status") or "")
    if status == "unavailable":
        return "Technically unavailable"
    if gates or status == "degraded":
        return "Degraded (provisional)"
    tier = selection.get("selection_tier")
    if tier == "provisional":
        return "Provisional"
    comparison = selection.get("comparison_status")
    if comparison and comparison != "comparable":
        return "Insufficient evaluation evidence"
    if tier == "quality_pass" and comparison == "comparable":
        return "Quality-approved"
    return "Provisional"


def format_score_percent(value: float | None, digits: int = 1) -> str:
    """Format a 0..1 model score as a percentage without flattening tiny values.

    ``0.0000078`` is a real measurement, not zero: one decimal place would
    print ``0.0%`` and read as "no signal". Below 0.1% the value keeps two
    significant digits instead.
    """
    if value is None:
        return "—"
    try:
        scaled = float(value) * 100.0
    except (TypeError, ValueError):
        return "—"
    if not math.isfinite(scaled):
        return "—"
    if scaled == 0.0:
        return "0.0%"
    magnitude = abs(scaled)
    if magnitude >= 0.1:
        return f"{scaled:.{max(0, digits)}f}%"
    decimals = min(12, max(1, 1 - math.floor(math.log10(magnitude))))
    return f"{scaled:.{decimals}f}%"


def _recorded_structural(result: "AnalysisResult") -> tuple[str | None, str | None]:
    """Recorded structural status/reason, or ``(None, None)`` when absent."""
    evidence = result.analysis_evidence
    if not isinstance(evidence, dict):
        return None, None
    sections = evidence.get("sections")
    if not isinstance(sections, dict):
        return None, None
    entry = sections.get("structural")
    if not isinstance(entry, dict) or entry.get("recorded") is not True:
        return None, None
    content = entry.get("content")
    if not isinstance(content, dict):
        return None, None
    return str(content.get("status") or ""), content.get("reason")


def static_analysis(result: "AnalysisResult") -> tuple[str, str | None]:
    """Classify the static-analysis evidence recorded on ``result``.

    ``risk_score == 0`` is deliberately not used as evidence: a zero score is
    also what an unscored run returns. The extraction provenance is the
    authority for whether features were read, and a populated breakdown always
    wins so real findings are never hidden.

    A recorded structural result that is not ``validated`` also makes the
    analysis incomplete: extraction can finish while the package structure was
    never verified, and that must not read as a completed assessment.
    """
    if result.risk_result.breakdown:
        return "findings", None

    status = str(result.status or "")
    if status == "failed":
        return "incomplete", result.error or (
            "the analysis failed before static findings were recorded"
        )
    if status != "completed":
        return "not_performed", (
            "the analysis has not completed, so no static result exists yet"
        )

    content = None
    evidence = result.analysis_evidence
    if isinstance(evidence, dict):
        sections = evidence.get("sections")
        if isinstance(sections, dict):
            extraction = sections.get("extraction")
            if isinstance(extraction, dict):
                candidate = extraction.get("content")
                if isinstance(candidate, dict):
                    content = candidate
    if content is None and isinstance(result.extraction_provenance, dict):
        content = result.extraction_provenance
    if content is None:
        return "unavailable", "no extraction provenance was recorded for this analysis"

    extraction_status = str(content.get("status") or "")
    if extraction_status != "complete":
        reason = content.get("extraction_error") or (
            f"feature extraction reported '{extraction_status or 'no status'}'"
        )
        return "incomplete", str(reason)

    structural_status, structural_reason = _recorded_structural(result)
    if structural_status is not None and structural_status != "validated":
        reason = structural_reason or (
            f"structural validation reported '{structural_status or 'no status'}'"
        )
        return "incomplete", str(reason)

    # Extraction completed and produced no scoring findings. This is a valid
    # empty result even when the risk engine had nothing to add up.
    return "completed_empty", None
