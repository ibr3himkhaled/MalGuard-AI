"""Presentation of advisory ML predictions.

Report-only serving deliberately stores ``prediction = 0`` so downstream
consumers cannot act on a model whose validation is incomplete. The model's
actual answer lives in ``shadow_prediction``. These tests pin the serialization
that turns those fields into one non-contradictory "model prediction" plus an
explicit advisory/enforced status, without changing the system verdict or risk.
"""

from __future__ import annotations

from datetime import datetime, timezone

from malguard.api.presentation import build_analysis_response
from malguard.common.types import AnalysisResult, MLResult, RiskResult
from malguard.execution.executor import _ml_governance
from malguard.risk.outcome import LOW_RISK, determine_system_outcome

DOCX_MODEL = "docx_ooxml_lightgbm_unified_candidate"


def _ml(
    *,
    prediction: int = 0,
    shadow_prediction: int | None = 1,
    confidence: float = 0.652038,
    report_only: bool = True,
    enforcement_eligible: bool = False,
) -> MLResult:
    return MLResult(
        prediction=prediction,
        confidence=confidence,
        model_name=DOCX_MODEL,
        model_version="1.0.0",
        threshold=0.5,
        threshold_source="sidecar.threshold",
        calibration_status="not_recorded",
        enforcement_eligible=enforcement_eligible,
        enforcement_reason="model is declared report_only",
        configured_enforcement_mode="report_only",
        effective_enforcement_mode="report_only" if report_only else "full_enforcement",
        experimental=True,
        report_only=report_only,
        shadow_prediction=shadow_prediction,
        governance_applied=True,
    )


def _payload(ml: MLResult):
    risk = RiskResult(score=0.0, level="low", breakdown=[])
    result = AnalysisResult(
        file_name="MalGuard_TM471B_PartB_FINAL_UPDATED.docx",
        file_type="ooxml",
        sha256="a" * 64,
        file_size=7_195_912,
        is_malicious=None,
        ml_result=ml,
        risk_result=risk,
        explanation="",
        features={},
        started_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc),
        status="completed",
        system_outcome=LOW_RISK,
    )
    return build_analysis_response("docx-advisory", result), result


def test_supplied_report_only_case_displays_advisory_malicious() -> None:
    payload, _ = _payload(_ml(prediction=0, shadow_prediction=1, confidence=0.652038))

    assert payload.ml_prediction == 1  # the model's actual answer
    assert payload.ml_stored_prediction == 0  # enforcement-safe stored placeholder
    assert payload.ml_predicted_class == "malicious"
    assert payload.ml_prediction_status == "advisory"
    assert payload.ml_confidence == 0.652038
    assert payload.ml_threshold == 0.5
    assert payload.ml_calibration_status == "not_recorded"
    assert payload.ml_enforcement_eligible is False


def test_report_only_benign_shadow_displays_advisory_benign() -> None:
    payload, _ = _payload(_ml(prediction=0, shadow_prediction=0, confidence=0.1))

    assert payload.ml_prediction == 0
    assert payload.ml_stored_prediction == 0
    assert payload.ml_predicted_class == "benign"
    assert payload.ml_prediction_status == "advisory"


def test_enforced_prediction_displays_the_enforced_class() -> None:
    payload, _ = _payload(
        _ml(
            prediction=1,
            shadow_prediction=None,
            confidence=0.9,
            report_only=False,
            enforcement_eligible=True,
        )
    )

    assert payload.ml_prediction == 1
    assert payload.ml_stored_prediction == 1
    assert payload.ml_predicted_class == "malicious"
    assert payload.ml_prediction_status == "enforced"


def test_missing_shadow_prediction_is_not_guessed_from_probability() -> None:
    payload, _ = _payload(_ml(prediction=0, shadow_prediction=None, confidence=0.9))

    assert payload.ml_prediction is None
    assert payload.ml_stored_prediction == 0
    assert payload.ml_predicted_class is None
    assert payload.ml_prediction_status == "advisory"


def test_executor_persists_the_report_only_answer() -> None:
    governance = _ml_governance(_ml(prediction=0, shadow_prediction=1))

    assert governance is not None
    assert governance["report_only"] is True
    assert governance["shadow_prediction"] == 1


def test_display_change_leaves_system_outcome_and_risk_untouched() -> None:
    ml = _ml(prediction=0, shadow_prediction=1, confidence=0.652038)
    outcome = determine_system_outcome(
        status="completed",
        risk_result=RiskResult(score=0.0, level="low", breakdown=[]),
        ml_result=ml,
    )
    payload, result = _payload(ml)

    assert outcome.outcome == LOW_RISK
    assert result.verdict == LOW_RISK
    assert payload.verdict == LOW_RISK
    assert payload.is_malicious is None
    assert payload.risk_score == 0.0
    assert payload.risk_level == "low"
