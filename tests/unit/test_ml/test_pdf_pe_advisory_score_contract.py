"""Regression locks for the PDF/PE advisory ML score contract.

The 2026-12-09 Windows acceptance recorded a benign PDF (``p=0.7757``) and a
benign PE (``p=0.9891``) with high malicious-class scores while the static risk
stayed at ``0.5/100`` and ``0.0/100``. The follow-up audit
(``ml-score-reliability-audit-2026-12-09``) established that those values are
the models' genuine positive-class outputs — the class mapping is correct, both
routes are report-only, and the score can never become the system verdict.

These tests pin the invariants that the investigation relied on, so a future
class inversion, an accidental enforcement promotion, an uncalibrated score
relabelled as a probability, or a missing prediction silently serialised as
zero can no longer pass unnoticed. They are artifact-independent and run in
CI, where the shipped model binaries are absent.
"""

from __future__ import annotations

from datetime import datetime, timezone

from malguard.api.presentation import (
    _confidence_semantics,
    _predicted_class,
    build_analysis_response,
)
from malguard.common.types import AnalysisResult, MLResult, RiskResult
from malguard.risk.engine import risk_engine


def _advisory_ml(
    *,
    shadow_prediction: int | None,
    confidence: float | None,
    calibration_status: str = "not_recorded",
) -> MLResult:
    return MLResult(
        prediction=0,  # report-only placeholder
        confidence=confidence,
        model_name="pdf_xgboost_unified_candidate",
        model_version="1.0.0",
        threshold=0.5,
        threshold_source="sidecar.threshold",
        calibration_status=calibration_status,
        enforcement_eligible=False,
        enforcement_reason="model is declared report_only",
        configured_enforcement_mode="report_only",
        effective_enforcement_mode="report_only",
        experimental=True,
        report_only=True,
        shadow_prediction=shadow_prediction,
        governance_applied=True,
    )


def _response(ml: MLResult | None):
    result = AnalysisResult(
        file_name="benign_document.pdf",
        file_type="pdf",
        sha256="a" * 64,
        file_size=1085,
        is_malicious=None,
        ml_result=ml,
        risk_result=RiskResult(score=0.0, level="low", breakdown=[]),
        explanation="",
        features={},
        started_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc),
        status="completed",
    )
    return build_analysis_response("advisory-score-lock", result)


def test_positive_class_is_the_malicious_class() -> None:
    """Class 1 is malware; ``ml_confidence`` is that class's score."""
    assert _predicted_class(_advisory_ml(shadow_prediction=1, confidence=0.7757)) == "malicious"
    assert _predicted_class(_advisory_ml(shadow_prediction=0, confidence=0.02)) == "benign"
    # A report-only result stores prediction=0 (placeholder); the model's own
    # answer must survive rather than being read from the placeholder.
    enforced = MLResult(
        prediction=1,
        confidence=0.9,
        model_name="win32_candidate",
        model_version="0.3.0",
        report_only=False,
        enforcement_eligible=True,
    )
    assert _predicted_class(enforced) == "malicious"


def test_high_advisory_score_does_not_change_the_static_score() -> None:
    """A report-only malicious prediction contributes nothing to the risk score."""
    high = _advisory_ml(shadow_prediction=1, confidence=0.9891)
    # The model's real answer is the shadow class; ``prediction`` is the
    # non-enforcing placeholder. Verify the effective semantics, not the
    # placeholder, so this test cannot pass by reading prediction=0.
    assert high.prediction == 0
    assert high.report_only is True
    assert high.effective_prediction == 1
    assert high.prediction_is_advisory is True

    features = {"file_size": 1085.0}
    without = risk_engine.compute(features, None)
    with_ml = risk_engine.compute(features, high)

    assert with_ml.score == without.score
    assert "report-only" in (with_ml.score_basis or "").lower(), (
        "the report-only prediction must still be visible as a non-enforced note"
    )


def test_uncalibrated_score_is_never_described_as_a_likelihood() -> None:
    uncalibrated = _confidence_semantics(_advisory_ml(shadow_prediction=1, confidence=0.7757))
    assert uncalibrated is not None
    lowered = uncalibrated.lower()
    assert "malicious class" in lowered
    assert "uncalibrated" in lowered
    assert "not a real-world likelihood" in lowered

    calibrated = _confidence_semantics(
        _advisory_ml(shadow_prediction=1, confidence=0.7757, calibration_status="calibrated:platt")
    )
    assert calibrated is not None and "uncalibrated" not in calibrated.lower()


def test_advisory_malicious_prediction_is_reported_as_advisory() -> None:
    payload = _response(_advisory_ml(shadow_prediction=1, confidence=0.7757))
    assert payload.ml_predicted_class == "malicious"
    assert payload.ml_prediction_status == "advisory"
    assert payload.ml_confidence == 0.7757
    assert payload.ml_enforcement_eligible is False
    assert payload.ml_threshold == 0.5
    assert payload.ml_threshold_source == "sidecar.threshold"


def test_absent_prediction_is_serialised_as_absent_not_zero() -> None:
    payload = _response(None)
    assert payload.ml_prediction is None
    assert payload.ml_confidence is None
    assert payload.ml_predicted_class is None
    assert payload.ml_confidence_semantics is None

    # A report-only result that recorded no would-be class must abstain, not
    # guess a class from the probability.
    abstained = _response(_advisory_ml(shadow_prediction=None, confidence=0.62))
    assert abstained.ml_predicted_class is None
    assert abstained.ml_prediction_status == "advisory"
