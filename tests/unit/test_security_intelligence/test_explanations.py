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
    shadow_prediction: int | None = None
    report_only: bool = False
    enforcement_eligible: bool = True
    enforcement_reason: str = ""
    configured_enforcement_mode: str = "full_enforcement"
    effective_enforcement_mode: str = "full_enforcement"
    calibration_status: str = "not_recorded"


def test_advisory_explanation_carries_the_governance_facts_that_explain_it() -> None:
    """An experimental model is report-only in effect.

    The explanation must say why the prediction has no enforcement authority;
    a bare ``report_only: false`` beside ``prediction_status: advisory`` reads
    as a contradiction, so the flag is derived from the effective mode.
    """
    result = ModelExplainer().explain_ml_result(
        _MLResult(
            prediction=0,
            shadow_prediction=None,
            report_only=False,
            enforcement_eligible=False,
            enforcement_reason="model is experimental and carries no explicit enforcement approval",
            configured_enforcement_mode="full_enforcement",
            effective_enforcement_mode="report_only",
        )
    )

    assert result.prediction_status == "advisory"
    assert result.report_only is True
    assert result.enforcement_eligible is False
    assert result.effective_enforcement_mode == "report_only"
    assert result.configured_enforcement_mode == "full_enforcement"
    assert result.calibration_status == "not_recorded"
    payload = result.to_dict()
    assert payload["enforcement_eligible"] is False
    assert payload["effective_enforcement_mode"] == "report_only"
    assert payload["calibration_status"] == "not_recorded"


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
    assert result.prediction == 1
    assert result.stored_prediction == 1
    assert result.prediction_status == "enforced"
    # Probability and SHAP base value are different scales; never interchanged.
    assert result.positive_class_score == 0.87
    assert result.base_value == 0.12
    assert result.reference_output == 0.42
    assert result.unit == "log_odds"
    assert result.baseline_prediction == 0.12
    assert [a.feature_name for a in result.top_positive] == ["entropy"]
    assert [a.feature_name for a in result.top_negative] == ["num_sections"]
    assert result.top_positive[0].contribution == 0.5


def test_report_only_explanation_reports_the_model_answer_not_the_placeholder() -> None:
    explanation = LocalExplanation(
        method="shap",
        base_value=18.58,
        contributions=(("entropy", 0.5),),
        total_contribution=0.5,
        reference_output=19.08,
        verified=True,
    )
    result = ModelExplainer().explain_ml_result(
        _MLResult(
            prediction=0,
            shadow_prediction=1,
            report_only=True,
            enforcement_eligible=False,
            local_explanation=explanation,
        )
    )

    assert result.prediction == 1  # the model's answer
    assert result.stored_prediction == 0  # enforcement-safe persisted value
    assert result.shadow_prediction == 1
    assert result.report_only is True
    assert result.prediction_status == "advisory"


def test_report_only_without_a_shadow_prediction_stays_unrecorded() -> None:
    result = ModelExplainer().explain_ml_result(
        _MLResult(prediction=0, shadow_prediction=None, report_only=True)
    )

    assert result.prediction is None  # never guessed from the score
    assert result.stored_prediction == 0
    assert result.prediction_status == "advisory"


def test_feature_values_reach_the_attribution() -> None:
    explanation = LocalExplanation(
        method="shap",
        base_value=0.12,
        contributions=(("entropy", 0.5), ("num_sections", -0.2)),
        feature_values=(("entropy", 7.9), ("num_sections", 3.0)),
        total_contribution=0.3,
        reference_output=0.42,
        verified=True,
    )
    result = ModelExplainer().explain_ml_result(_MLResult(local_explanation=explanation))

    assert result.top_positive[0].feature_value == 7.9
    assert result.top_negative[0].feature_value == 3.0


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


def test_coverage_names_exclusions_instead_of_counting_them_as_completed() -> None:
    """Unsupported/unconfigured engines are named, not folded into the total."""
    explanation = SecurityExplainer().explain_findings(
        "a1",
        None,
        [],
        engine_statuses={
            "yara": "completed_no_findings",
            "ioc": "completed_with_findings",
            "capa": "unsupported_input",
            "attck": "not_applicable",
            "misp": "not_configured",
            "deobfuscator": "disabled",
        },
    )

    summary = explanation.technical_summary
    assert "applicable and configured engines completed: 2 of 2" in summary
    assert "unsupported for this input: CAPA" in summary
    assert "not applicable: ATT&CK" in summary
    assert "not configured: MISP" in summary
    assert "disabled: Deobfuscation" in summary
    assert "2 of 6" not in summary
    assert explanation.missing_evidence == []


def test_coverage_keeps_failures_in_the_denominator() -> None:
    explanation = SecurityExplainer().explain_findings(
        "a1",
        None,
        [],
        engine_statuses={
            "yara": "completed_no_findings",
            "ioc": "timeout",
            "capa": "not_configured",
        },
    )

    assert "applicable and configured engines completed: 1 of 2" in explanation.technical_summary
    assert "did not complete: IOC=timeout" in explanation.technical_summary
    assert explanation.missing_evidence == ["IOC: timeout"]


def test_not_run_is_a_coverage_gap_not_an_exclusion() -> None:
    """An applicable engine that never ran stays in the denominator.

    Only engines that could not apply were excluded. Counting ``not_run`` as an
    exclusion would silently erase a real gap in coverage.
    """
    explanation = SecurityExplainer().explain_findings(
        "a1",
        None,
        [],
        engine_statuses={
            "yara": "completed_no_findings",
            "capa": "not_run",
            "misp": "not_configured",
        },
    )

    assert "applicable and configured engines completed: 1 of 2" in explanation.technical_summary
    assert "did not complete: CAPA=not_run" in explanation.technical_summary
    assert explanation.missing_evidence == ["CAPA: not_run"]
