"""A language this build has no model for still gets a verdict from evidence.

The script family is PowerShell-only. Every other script language used to be
reported inconclusive, which contradicts the static-analysis-only description
the product gives. The verdict may now come from the static evidence, provided
it names that basis, never downgrades suspicious evidence, and never turns an
unscored file into a clean answer.
"""

from __future__ import annotations

from malguard.common.types import RiskResult
from malguard.risk.outcome import (
    INCONCLUSIVE,
    LOW_RISK,
    SUSPICIOUS,
    determine_system_outcome,
)

BASIS = "static analysis only: no batch model in this build"


def _risk(level: str, score: float) -> RiskResult:
    return RiskResult(score=score, level=level, breakdown=[])


def test_without_a_basis_the_contract_is_unchanged() -> None:
    outcome = determine_system_outcome(
        status="completed",
        risk_result=_risk("low", 2.0),
        ml_result=None,
    )

    assert outcome.outcome == INCONCLUSIVE
    assert outcome.basis is None
    assert outcome.reason == "No detection model produced an outcome for this file."


def test_low_static_evidence_yields_a_low_risk_verdict_with_its_basis() -> None:
    outcome = determine_system_outcome(
        status="completed",
        risk_result=_risk("low", 2.0),
        ml_result=None,
        static_only_basis=BASIS,
    )

    assert outcome.outcome == LOW_RISK
    assert outcome.basis == "static_only"
    assert BASIS in outcome.reason
    assert "not a clean bill of health" in outcome.reason


def test_suspicious_static_evidence_is_never_downgraded() -> None:
    for level in ("medium", "high", "critical"):
        outcome = determine_system_outcome(
            status="completed",
            risk_result=_risk(level, 55.0),
            ml_result=None,
            static_only_basis=BASIS,
        )
        assert outcome.outcome == SUSPICIOUS, level
        assert outcome.basis == "static_only"
        assert BASIS in outcome.reason


def test_an_unscored_file_stays_inconclusive_even_with_a_basis() -> None:
    outcome = determine_system_outcome(
        status="completed",
        risk_result=_risk(INCONCLUSIVE, 0.0),
        ml_result=None,
        static_only_basis=BASIS,
    )

    assert outcome.outcome == INCONCLUSIVE
    assert outcome.basis == "static_only"
    assert "Risk was not scored" in outcome.reason
