"""Calibration-status semantics: one convention, read the same way everywhere.

``malguard.ml.threshold.calibration_status`` reports a recorded calibration
procedure as ``"calibrated:<method>"``. Every consumer used to compare that
value for equality with the bare ``"calibrated"``, so a genuinely calibrated
model was presented as uncalibrated in the API, the React console and the PDF
report. These tests pin the prefix convention and the three consumers.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from malguard.api.presentation import _confidence_semantics
from malguard.common.types import AnalysisResult, MLResult, RiskResult
from malguard.ml.threshold import calibration_status, is_calibrated


def _ml(calibration: str, *, confidence: float = 0.62) -> MLResult:
    return MLResult(
        prediction=1,
        confidence=confidence,
        model_name="pdf_xgboost_unified_candidate",
        model_version="1.0.0",
        threshold=0.5,
        threshold_source="sidecar.threshold",
        calibration_status=calibration,
    )


def test_producer_encodes_the_method_in_the_status() -> None:
    assert calibration_status({}) == "not_recorded"
    assert calibration_status({"calibration": {"method": "platt"}}) == "calibrated:platt"
    # A malformed calibration block is not a calibration record.
    assert calibration_status({"calibration": "platt"}) == "not_recorded"
    assert calibration_status({"calibration": {"method": ""}}) == "not_recorded"


def test_is_calibrated_reads_the_prefix() -> None:
    assert is_calibrated("calibrated:platt") is True
    assert is_calibrated("calibrated") is True
    assert is_calibrated("calibrated:isotonic") is True
    assert is_calibrated("not_recorded") is False
    assert is_calibrated(None) is False
    assert is_calibrated("") is False
    # A status that merely mentions the word is not a calibration record.
    assert is_calibrated("uncalibrated") is False


def test_api_semantics_do_not_call_a_calibrated_model_uncalibrated() -> None:
    calibrated = _confidence_semantics(_ml("calibrated:platt"))
    assert calibrated is not None
    assert "uncalibrated" not in calibrated.lower()
    assert "malicious class" in calibrated.lower()

    uncalibrated = _confidence_semantics(_ml("not_recorded"))
    assert uncalibrated is not None
    assert "uncalibrated" in uncalibrated.lower()
    assert "not a real-world likelihood" in uncalibrated.lower()


def _report_text(tmp_path: Path, calibration: str, confidence: float = 0.62) -> str:
    import pymupdf

    from malguard.report.generator import ReportGenerator

    result = AnalysisResult(
        file_name="benign_document.pdf",
        file_type="pdf",
        sha256="b" * 64,
        file_size=1085,
        is_malicious=None,
        ml_result=_ml(calibration, confidence=confidence),
        risk_result=RiskResult(0.5, "low"),
        explanation="static analysis summary",
        features={},
        started_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc),
        status="completed",
    )
    path = ReportGenerator(report_dir=tmp_path).generate_pdf(result, tmp_path / "r.pdf")
    doc = pymupdf.open(str(path))
    try:
        return "\n".join(page.get_text() for page in doc)
    finally:
        doc.close()


def test_pdf_report_marks_a_calibrated_score_as_calibrated(tmp_path: Path) -> None:
    text = _report_text(tmp_path, "calibrated:platt")
    assert "Calibration: Calibrated" in text
    assert "uncalibrated model score" not in text

    plain = _report_text(tmp_path, "not_recorded")
    assert "Calibration: Not recorded" in plain
    assert "uncalibrated model score" in plain


def test_pdf_report_does_not_flatten_a_tiny_nonzero_score(tmp_path: Path) -> None:
    text = _report_text(tmp_path, "not_recorded", confidence=0.0000078)

    assert "0.00078%" in text
    assert "Model score (probability of the malicious class): 0.0%" not in text
