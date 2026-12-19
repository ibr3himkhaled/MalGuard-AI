"""Completeness must mean "everything this build can do for this format".

A script language with no model is not an incomplete analysis: the static
evidence is the whole evidence set that exists for it. A real failure is still
partial, and a format that read complete before this change still reads complete.
"""

from __future__ import annotations

from malguard.security_intelligence.risk_engine import ExtendedRiskEngine

def _full_engines(file_type: str) -> dict[str, str]:
    """Every applicable engine completed, so only the model dimension varies."""
    from malguard.security_intelligence.models import applicable_engines

    return {name: "completed_no_findings" for name in applicable_engines(file_type)}


def _coverage(status: str | None, *, file_type: str = "script", extraction="complete",
              structural="validated", engine_statuses=None):
    return ExtendedRiskEngine()._determine_coverage(
        engine_statuses if engine_statuses is not None else _full_engines(file_type),
        extraction={"status": extraction},
        structural={"status": structural},
        has_evidence=True,
        has_baseline_factors=True,
        evidence_score=1.0,
        file_type=file_type,
        model_state="withheld" if status else None,
        ml_inference_status=status,
    )


def test_a_language_without_a_model_can_read_complete() -> None:
    coverage = _coverage("unsupported_language")

    assert coverage["overall_evidence_completeness"] == "complete"
    assert coverage["model_not_applicable"] is True
    basis = coverage["overall_evidence_completeness_basis"]
    assert "no model for the detected language" in basis
    assert "static evidence" in basis


def test_a_model_withheld_for_another_reason_is_still_partial() -> None:
    for status in ("withheld", "model_inactive", "unavailable", "inference_error"):
        coverage = _coverage(status)
        assert coverage["overall_evidence_completeness"] == "partial", status
        assert coverage["model_not_applicable"] is False, status


def test_a_real_failure_still_reads_partial() -> None:
    # An engine that errored, a failed extraction, an invalid structure: each of
    # these is something that went wrong, not something skipped for the format.
    assert _coverage(
        "unsupported_language",
        engine_statuses={**_full_engines("script"), "deobfuscator": "error"},
    )["overall_evidence_completeness"] == "partial"
    assert _coverage("unsupported_language", extraction="failed")[
        "overall_evidence_completeness"
    ] == "partial"
    assert _coverage("unsupported_language", structural="invalid")[
        "overall_evidence_completeness"
    ] == "partial"


def test_a_format_with_a_model_is_unchanged() -> None:
    coverage = _coverage("predicted", file_type="pe")

    assert coverage["overall_evidence_completeness"] == "complete"
    assert coverage["model_not_applicable"] is False


def test_the_api_accepts_complete_for_a_language_with_no_model() -> None:
    """The completion schema must allow what the coverage rule now produces.

    The schema used to require ml_coverage == "executed" for a complete
    overall badge. Once a language with no model counts as complete coverage,
    the schema has to accept that state - and still refuse "withheld", which is
    a model that exists and was not applied.
    """
    import pytest

    from malguard.api.schemas import CompletionSummary

    common = dict(
        workflow_status="completed",
        workflow_status_meaning="",
        structural_validation="validated",
        structural_validation_meaning="",
        static_extraction="complete",
        static_extraction_meaning="",
        ml_status="unsupported_language",
        ml_status_meaning="",
        engine_execution="full",
        engines_completed=3,
        engines_configured_total=3,
        engine_execution_meaning="",
        overall_evidence_completeness="complete",
        overall_evidence_completeness_basis="",
        analysis_complete=True,
        analysis_complete_meaning="",
    )
    accepted = CompletionSummary(ml_coverage="not_applicable_no_model", **common)
    assert accepted.overall_evidence_completeness == "complete"

    with pytest.raises(ValueError):
        CompletionSummary(ml_coverage="withheld", **common)
