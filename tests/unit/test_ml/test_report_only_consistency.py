"""Report-only governance must never contradict itself, and a legacy restore
must never invent a class the historical record did not establish.

A legacy report-only row stored ``prediction=0`` as an enforcement-safe
placeholder. Copying that placeholder into ``shadow_prediction`` would publish a
benign model answer that was never recorded. Restoration therefore prefers an
explicit shadow class, then reconstructs only from a verified positive-class
score plus a verified post-hoc threshold, and otherwise reports the historical
answer as unavailable with a reason.
"""

from __future__ import annotations

from datetime import datetime, timezone

from malguard.api.analysis_store import _restore_ml_governance
from malguard.api.presentation import build_analysis_response
from malguard.common.types import AnalysisResult, MLResult, RiskResult
from malguard.evidence.trace import DecisionTrace
from malguard.execution.executor import AnalysisExecutor
from malguard.ml.enforcement import EnforcementDecision, apply_decision
from malguard.security_intelligence.explanations import ModelExplainer


def _ml(**overrides) -> MLResult:
    values = {
        "prediction": 0,
        "confidence": 0.0275,
        "model_name": "win32_candidate",
        "model_version": "0.3.0",
    }
    values.update(overrides)
    return MLResult(**values)


def _result(ml: MLResult | None = None, **governance) -> AnalysisResult:
    return AnalysisResult(
        file_name="sample.exe",
        file_type="pe",
        sha256="b" * 64,
        file_size=2048,
        is_malicious=None,
        ml_result=ml or _ml(report_only=False),
        risk_result=RiskResult(32.2, "medium", [], "static analysis indicators"),
        explanation="",
        features={},
        started_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc),
        ml_governance=governance,
    )


def test_report_only_decision_marks_the_result_and_keeps_the_model_answer() -> None:
    result = _ml()
    apply_decision(
        result,
        EnforcementDecision(
            configured_mode="full_enforcement",
            effective_mode="report_only",
            enforceable=False,
            reason="experimental artifact",
            experimental=True,
        ),
    )
    assert result.report_only is True
    assert result.shadow_prediction == 0
    assert result.prediction == 0
    assert result.effective_enforcement_mode == "report_only"
    assert result.enforcement_eligible is False


def test_enforceable_decision_does_not_mark_report_only() -> None:
    result = _ml()
    apply_decision(
        result,
        EnforcementDecision(
            configured_mode="full_enforcement",
            effective_mode="full_enforcement",
            enforceable=True,
            reason="approved",
        ),
    )
    assert result.report_only is False
    assert result.shadow_prediction is None


def test_a_legacy_placeholder_without_metadata_stays_unavailable() -> None:
    """Scenario A: stored 0 is a placeholder, not a confirmed benign answer."""
    result = _result(
        _ml(prediction=0, confidence=None, threshold=None, report_only=False),
        effective_enforcement_mode="report_only",
        enforcement_eligible=False,
        shadow_prediction=None,
        report_only=False,
    )
    _restore_ml_governance(result)

    ml = result.ml_result
    assert ml.report_only is True
    assert ml.shadow_prediction is None
    assert ml.effective_prediction is None
    assert ml.shadow_prediction_source is None
    assert ml.shadow_prediction_unavailable_reason
    assert result.ml_governance["shadow_prediction"] is None


def test_a_legacy_placeholder_with_a_broken_score_is_not_reconstructed() -> None:
    """Scenario B: the enforcement-safe class is 0 but no class is recoverable."""
    result = _result(
        _ml(prediction=0, confidence=float("nan"), threshold=0.5, report_only=False),
        threshold_source="sidecar.threshold",
        effective_enforcement_mode="report_only",
        enforcement_eligible=False,
        shadow_prediction=None,
        report_only=False,
    )
    _restore_ml_governance(result)

    assert result.ml_result.shadow_prediction is None
    assert result.ml_result.effective_prediction is None
    assert result.ml_result.shadow_prediction_unavailable_reason
    assert "benign" not in result.ml_result.shadow_prediction_unavailable_reason.lower()
    assert "malicious" not in result.ml_result.shadow_prediction_unavailable_reason.lower()


def test_verified_score_and_threshold_reconstruct_the_benign_class() -> None:
    """Scenario C: a verified post-hoc rule can reconstruct the class."""
    result = _result(
        _ml(
            prediction=0,
            confidence=0.1,
            threshold=0.5,
            threshold_source="sidecar.threshold",
            report_only=False,
        ),
        threshold_source="sidecar.threshold",
        effective_enforcement_mode="report_only",
        enforcement_eligible=False,
        shadow_prediction=None,
        report_only=False,
    )
    _restore_ml_governance(result)

    ml = result.ml_result
    assert ml.shadow_prediction == 0
    assert ml.effective_prediction == 0
    assert ml.shadow_prediction_source == "reconstructed_from_positive_class_score"
    assert ml.shadow_prediction_unavailable_reason is None
    assert result.ml_governance["shadow_prediction_source"] == (
        "reconstructed_from_positive_class_score"
    )


def test_verified_score_and_threshold_reconstruct_the_malicious_class() -> None:
    """Scenario D: the opposite side of the same verified boundary."""
    result = _result(
        _ml(
            prediction=0,
            confidence=0.9,
            threshold=0.5,
            threshold_source="provenance.threshold",
            report_only=False,
        ),
        threshold_source="provenance.threshold",
        effective_enforcement_mode="report_only",
        enforcement_eligible=False,
        shadow_prediction=None,
        report_only=False,
    )
    _restore_ml_governance(result)

    assert result.ml_result.shadow_prediction == 1
    assert result.ml_result.effective_prediction == 1


def test_explicit_shadow_prediction_is_preserved_without_reconstruction() -> None:
    """Scenario E: an explicit historical answer is authoritative."""
    result = _result(
        _ml(
            prediction=0,
            confidence=0.9,
            threshold=0.5,
            threshold_source="sidecar.threshold",
            report_only=False,
        ),
        effective_enforcement_mode="report_only",
        enforcement_eligible=False,
        shadow_prediction=1,
        report_only=False,
    )
    _restore_ml_governance(result)

    ml = result.ml_result
    assert ml.shadow_prediction == 1
    assert ml.shadow_prediction_source == "recorded"
    assert ml.shadow_prediction_unavailable_reason is None


def test_an_invalid_stored_shadow_class_fails_safe() -> None:
    result = _result(
        _ml(report_only=False),
        effective_enforcement_mode="report_only",
        enforcement_eligible=False,
        shadow_prediction=7,
        report_only=False,
    )
    _restore_ml_governance(result)

    assert result.ml_result.shadow_prediction is None
    assert result.ml_result.shadow_prediction_unavailable_reason


def test_enforceable_current_prediction_is_unchanged() -> None:
    """Scenario F: enforcement behaviour is untouched."""
    ml = _ml(prediction=1, confidence=0.9, report_only=False)
    result = _result(
        ml,
        effective_enforcement_mode="full_enforcement",
        enforcement_eligible=True,
        shadow_prediction=None,
        report_only=False,
    )
    _restore_ml_governance(result)

    assert ml.report_only is False
    assert ml.shadow_prediction is None
    assert ml.effective_prediction == 1
    assert ml.shadow_prediction_source is None


def test_malformed_threshold_metadata_is_not_guessed() -> None:
    """Scenario G: a threshold without a verified decision-rule source."""
    result = _result(
        _ml(
            prediction=0,
            confidence=0.9,
            threshold=0.5,
            threshold_source="model_native",
            report_only=False,
        ),
        effective_enforcement_mode="report_only",
        enforcement_eligible=False,
        shadow_prediction=None,
        report_only=False,
    )
    _restore_ml_governance(result)

    assert result.ml_result.shadow_prediction is None
    assert result.ml_result.shadow_prediction_unavailable_reason


def test_api_explanation_and_trace_agree_on_historical_unavailability() -> None:
    result = _result(
        _ml(prediction=0, confidence=None, threshold=None, report_only=False),
        effective_enforcement_mode="report_only",
        enforcement_eligible=False,
        shadow_prediction=None,
        report_only=False,
    )
    _restore_ml_governance(result)

    response = build_analysis_response("hist-1", result)
    assert response.ml_prediction is None
    assert response.ml_stored_prediction == 0
    assert response.ml_predicted_class is None
    assert response.ml_prediction_status == "advisory"

    explanation = ModelExplainer().explain_ml_result(result.ml_result)
    assert explanation.prediction is None
    assert explanation.shadow_prediction is None
    assert explanation.prediction_status == "advisory"
    assert explanation.prediction_unavailable_reason

    trace = DecisionTrace("hist-1")
    AnalysisExecutor._record_ml_outcome(trace, "predicted", result.ml_result, None)
    details = next(
        event["details"]
        for event in trace.as_dict()["events"]
        if event["stage"] == "ml_prediction"
    )
    # ``None`` detail values are dropped from the bounded trace, so an absent
    # key here means "no class recorded" rather than a missing history.
    assert details.get("prediction") is None
    assert "prediction" not in details
    assert details["stored_prediction"] == 0
    assert details["prediction_status"] == "advisory"
    assert details["prediction_unavailable_reason"]
