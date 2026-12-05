"""Extended risk is advisory; only ``determine_system_outcome`` decides."""

from __future__ import annotations

import pytest

from malguard.common.types import RiskResult
from malguard.risk.outcome import INCONCLUSIVE, determine_system_outcome
from malguard.security_intelligence.risk_engine import ExtendedRiskEngine


@pytest.mark.parametrize(
    ("baseline", "expected"),
    [(0.0, "informational"), (10.0, "low"), (50.0, "medium"), (90.0, "high")],
)
def test_extended_severity_is_a_risk_band(baseline: float, expected: str) -> None:
    assessment = ExtendedRiskEngine().assess(
        {},
        None,
        baseline_risk_result=RiskResult(score=baseline, level="low"),
    )

    assert assessment.severity == expected
    assert not hasattr(assessment, "verdict")


def test_high_extended_score_does_not_create_a_system_outcome() -> None:
    baseline = RiskResult(score=60.0, level="low")
    assessment = ExtendedRiskEngine().assess({}, None, baseline_risk_result=baseline)

    # Well above the old 25-point "benign-looking" band.
    assert assessment.combined_score >= 25
    system = determine_system_outcome(
        status="completed",
        risk_result=baseline,
        ml_result=None,
    )

    assert system.outcome == INCONCLUSIVE
    assert "verdict" not in ExtendedRiskEngine().to_dict(assessment)
