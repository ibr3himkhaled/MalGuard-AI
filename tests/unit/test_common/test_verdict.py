from __future__ import annotations

from datetime import datetime, timezone

from malguard.common.types import AnalysisResult, MLResult, RiskResult


def _result(status: str, ml_result: MLResult | None) -> AnalysisResult:
    return AnalysisResult(
        file_name="sample.ps1",
        file_type="script",
        sha256="a" * 64,
        file_size=32,
        is_malicious=bool(ml_result and ml_result.prediction == 1),
        ml_result=ml_result,
        risk_result=RiskResult(score=12.0, level="low"),
        explanation="",
        features={},
        started_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc),
        status=status,
    )


def _ml(prediction: int, confidence: float) -> MLResult:
    return MLResult(
        prediction=prediction,
        confidence=confidence,
        model_name="universal",
        model_version="1.0",
        feature_importance={},
    )


def test_prediction_one_is_malicious() -> None:
    assert _result("completed", _ml(1, 0.9)).verdict == "malicious"


def test_prediction_zero_is_benign() -> None:
    assert _result("completed", _ml(0, 0.6)).verdict == "benign"


def test_completed_without_model_is_inconclusive() -> None:
    assert _result("completed", None).verdict == "inconclusive"


def test_in_flight_analysis_is_inconclusive() -> None:
    assert _result("queued", None).verdict == "inconclusive"
    assert _result("processing", None).verdict == "inconclusive"


def test_failed_analysis_is_failed_even_with_a_model_result() -> None:
    result = _result("failed", _ml(0, 0.99))
    assert result.verdict == "failed"
    assert result.verdict != "benign"


def test_failed_analysis_is_never_reported_as_safe() -> None:
    result = _result("failed", None)
    assert result.verdict in ("failed", "inconclusive")
    assert result.verdict != "benign"
