"""Report-only governance must never contradict itself.

The reference record stored ``effective_enforcement_mode=report_only`` and
``prediction_status=advisory`` beside ``report_only=false`` and a null shadow
class. The model had actually scored (raw probability 0.0275, below the 0.417
threshold), so the only honest reconstruction is: report-only serving, with the
stored prediction preserved as the shadow answer.
"""

from __future__ import annotations

from datetime import datetime, timezone

from malguard.api.analysis_store import _restore_ml_governance
from malguard.common.types import AnalysisResult, MLResult, RiskResult
from malguard.ml.enforcement import EnforcementDecision, apply_decision


def _ml(**overrides) -> MLResult:
    values = {
        "prediction": 0,
        "confidence": 0.0275,
        "model_name": "win32_candidate",
        "model_version": "0.3.0",
    }
    values.update(overrides)
    return MLResult(**values)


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


def test_legacy_restore_backfills_shadow_from_the_stored_prediction() -> None:
    result = AnalysisResult(
        file_name="sample.exe",
        file_type="pe",
        sha256="b" * 64,
        file_size=2048,
        is_malicious=None,
        ml_result=_ml(report_only=False),
        risk_result=RiskResult(32.2, "medium", [], "static analysis indicators"),
        explanation="",
        features={},
        started_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc),
        ml_governance={
            "effective_enforcement_mode": "report_only",
            "enforcement_eligible": False,
            "shadow_prediction": None,
            "report_only": False,
        },
    )
    _restore_ml_governance(result)
    assert result.ml_result.report_only is True
    assert result.ml_result.shadow_prediction == 0
    assert result.ml_result.effective_prediction == 0
