"""User-facing wording for machine outcome values.

The API and the database keep the machine spellings (``low_risk`` and so on);
only the label shown to a reader is changed here. Every presentation surface
that renders an outcome imports this module, so a stored value cannot be
spelled one way in the API, another in the dashboard and a third in the PDF.
"""

from __future__ import annotations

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


def static_analysis_label(status: str | None) -> str | None:
    return STATIC_ANALYSIS_LABELS.get(str(status or ""))


def static_analysis(result: "AnalysisResult") -> tuple[str, str | None]:
    """Classify the static-analysis evidence recorded on ``result``.

    ``risk_score == 0`` is deliberately not used as evidence: a zero score is
    also what an unscored run returns. The extraction provenance is the
    authority for whether features were read, and a populated breakdown always
    wins so real findings are never hidden.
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

    # Extraction completed and produced no scoring findings. This is a valid
    # empty result even when the risk engine had nothing to add up.
    return "completed_empty", None
