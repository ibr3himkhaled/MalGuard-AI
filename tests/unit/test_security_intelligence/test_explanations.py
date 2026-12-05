"""Explainability contract for the security-intelligence layer.

The ML engine already produces a verified ``LocalExplanation``. These tests
pin the adapter's job: consume that structure without inventing attributions,
and refuse honestly when no verified explanation exists.
"""

from __future__ import annotations

from dataclasses import dataclass

from malguard.ml.explainability.local_explanation import LocalExplanation
from malguard.security_intelligence.explanations import ModelExplainer, SecurityExplainer
from malguard.security_intelligence.models import Evidence


@dataclass
class _MLResult:
    model_name: str = "xgboost"
    model_version: str = "1.0"
    schema_id: str = "d0382dd831d6348a"
    prediction: int = 1
    confidence: float = 0.87
    threshold: float = 0.5
    local_explanation: LocalExplanation | None = None


def test_verified_local_explanation_is_adapted_without_invention() -> None:
    explanation = LocalExplanation(
        method="shap",
        base_value=0.12,
        contributions=(("entropy", 0.5), ("num_sections", -0.2)),
        total_contribution=0.3,
        reference_output=0.42,
        verified=True,
    )
    result = ModelExplainer().explain_ml_result(_MLResult(local_explanation=explanation))

    assert result.available is True
    assert result.method == "shap"
    assert result.baseline_prediction == 0.12
    assert [a.feature_name for a in result.top_positive] == ["entropy"]
    assert [a.feature_name for a in result.top_negative] == ["num_sections"]
    assert result.top_positive[0].contribution == 0.5


def test_unavailable_explanation_keeps_the_reason() -> None:
    explanation = LocalExplanation.unavailable("additivity check failed")
    result = ModelExplainer().explain_ml_result(_MLResult(local_explanation=explanation))

    assert result.available is False
    assert result.reason == "additivity check failed"
    assert result.top_positive == []
    assert result.top_negative == []


def test_missing_ml_result_is_explicitly_unavailable() -> None:
    result = ModelExplainer().explain_ml_result(None)

    assert result.available is False
    assert result.reason == "no ML result available"


def test_static_finding_is_not_labelled_threat_intelligence() -> None:
    """`"ti" in finding_type` also matched "static" (and "ml_prediction")."""
    evidence = Evidence(
        evidence_id="ev_static",
        analysis_id="a1",
        engine="static",
        finding_type="static_property",
        severity="low",
    )
    finding = SecurityExplainer().explain_findings("a1", None, [evidence]).findings[0]

    assert "threat intelligence" not in (finding.what_it_indicates or "").lower()
    assert "static analyzer" in (finding.what_it_indicates or "").lower()


def test_html_finding_is_not_labelled_ml() -> None:
    """`"ml" in finding_type` also matched "html"; unknown types stay unexplained."""
    evidence = Evidence(
        evidence_id="ev_html",
        analysis_id="a1",
        engine="static",
        finding_type="html_smuggling",
        severity="low",
    )
    finding = SecurityExplainer().explain_findings("a1", None, [evidence]).findings[0]

    assert finding.what_it_indicates is None
