"""An uninspected legacy Office file is not a clean low-risk result.

Two recorded facts are different: "the structure was invalid" (a completed
inspection that demonstrated a defect) and "the structure could not be read"
(no inspection). Only the second is a coverage gap, and it keeps a zero static
score from being reported as uncomplicated Low Risk while the numeric score is
preserved. A macro project that is present but cannot be inspected is the same
kind of gap.
"""

from __future__ import annotations

from datetime import datetime, timezone

from malguard.common.types import AnalysisResult, MLResult, RiskResult
from malguard.risk.outcome import (
    INCONCLUSIVE,
    LOW_RISK,
    SUSPICIOUS,
    determine_system_outcome,
)
from malguard.validation.legacy_office import content_coverage_gap


def _ml(prediction: int = 0) -> MLResult:
    return MLResult(
        prediction=prediction,
        confidence=0.76,
        model_name="legacy_powerpoint_xgboost_unified_candidate",
        model_version="1.0.0",
        enforcement_eligible=False,
        effective_enforcement_mode="report_only",
        enforcement_reason="model is declared report_only",
        report_only=True,
        governance_applied=True,
    )


def _risk(level: str = "low", score: float = 0.0) -> RiskResult:
    return RiskResult(
        score=score,
        level=level,
        breakdown=[],
        score_basis="static analysis indicators only",
    )


def _outcome(structural: dict | None, deobfuscation: dict | None = None):
    gap = content_coverage_gap(structural, deobfuscation)
    return determine_system_outcome(
        status="completed",
        risk_result=_risk(),
        ml_result=_ml(),
        content_gap=gap,
        content_gap_finding="Legacy Office content not fully inspected",
    )


def test_indeterminate_structure_cannot_present_as_low_risk() -> None:
    outcome = _outcome({"status": "indeterminate", "reason": "directory unreadable"})

    assert outcome.outcome == INCONCLUSIVE
    assert outcome.outcome != LOW_RISK
    assert "Legacy Office content not fully inspected" in outcome.findings


def test_uninspected_vba_project_cannot_present_as_low_risk() -> None:
    outcome = _outcome(
        {"status": "validated"},
        {
            "status": "failed",
            "errors": ["vba inspection incomplete: VBA parser library is unavailable"],
        },
    )

    assert outcome.outcome == INCONCLUSIVE
    assert "Legacy Office content not fully inspected" in outcome.findings


def test_demonstrated_invalid_structure_keeps_the_existing_policy() -> None:
    """INVALID is a completed inspection; it is not a coverage gap."""
    assert _outcome({"status": "invalid"}).outcome == LOW_RISK


def test_a_suspicious_static_result_is_not_downgraded() -> None:
    gap = content_coverage_gap({"status": "indeterminate", "reason": "truncated"})
    outcome = determine_system_outcome(
        status="completed",
        risk_result=_risk("medium", 42.0),
        ml_result=_ml(),
        content_gap=gap,
        content_gap_finding="Legacy Office content not fully inspected",
    )

    assert outcome.outcome == SUSPICIOUS


def test_derived_verdict_uses_the_recorded_legacy_gap() -> None:
    analysis = AnalysisResult(
        file_name="sample.ppt",
        file_type="legacy_office",
        sha256="0" * 64,
        file_size=1031168,
        is_malicious=None,
        ml_result=_ml(),
        risk_result=_risk(),
        explanation="",
        features={},
        started_at=datetime.now(timezone.utc),
        structural_validation={
            "status": "indeterminate",
            "reason": "the compound-file directory could not be walked",
        },
    )

    assert analysis.verdict == INCONCLUSIVE
    assert analysis.risk_result.score == 0.0
