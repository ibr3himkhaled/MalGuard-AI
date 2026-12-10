"""Static + ML evidence correlation tests.

Uses the real result contracts (``AnalysisResult`` / ``RiskResult`` /
``RiskFinding`` / ``MLResult``) rather than bypassing the behaviour under test.
The correlation is report-only: these tests also prove it cannot change the risk
score, the verdict or model eligibility.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from malguard.api.presentation import build_analysis_response
from malguard.common.constants import EVIDENCE_MODEL_SIGNAL
from malguard.common.types import (
    AnalysisResult,
    MLResult,
    RiskFinding,
    RiskResult,
    Severity,
)
from malguard.evidence.correlation import (
    CONFLICTING,
    INSUFFICIENT,
    ML_ABSTAINED,
    ML_UNAVAILABLE,
    NOT_APPLICABLE,
    STATIC_INCOMPLETE,
    SUPPORTING,
    correlate,
)


def _ml(
    *,
    prediction: int = 1,
    confidence: float = 0.9,
    model_name: str | None = "win32_candidate",
    model_version: str = "0.3.0",
    report_only: bool = True,
    threshold: float | None = 0.4173818315437171,
) -> MLResult:
    return MLResult(
        prediction=prediction,
        confidence=confidence,
        model_name=model_name,
        model_version=model_version,
        report_only=report_only,
        enforcement_eligible=not report_only,
        effective_enforcement_mode="report_only" if report_only else "full_enforcement",
        threshold=threshold,
        calibration_status="not_recorded",
    )


def _result(
    *,
    status: str = "completed",
    file_type: str = "pe",
    breakdown: list[RiskFinding] | None = None,
    ml: MLResult | None = None,
    ml_error: str | None = None,
    extraction_complete: bool = True,
    error: str | None = None,
) -> AnalysisResult:
    provenance = {"status": "complete"} if extraction_complete else {"status": "failed"}
    return AnalysisResult(
        file_name="sample.exe",
        file_type=file_type,
        sha256="a" * 64,
        file_size=4096,
        is_malicious=None,
        ml_result=ml,
        risk_result=RiskResult(
            score=30.0 if breakdown else 0.0,
            level="medium" if breakdown else "low",
            breakdown=breakdown or [],
        ),
        explanation="static summary",
        features={},
        started_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc),
        status=status,
        error=error,
        ml_error=ml_error,
        extraction_provenance=provenance,
    )


def _static_finding(name: str = "high_entropy", severity: Severity = Severity.HIGH) -> RiskFinding:
    return RiskFinding(name, 15.0, "entropy 7.5", severity, "structural")


# ------------------------------------------------------------------ states


def test_supporting_when_static_and_ml_both_lean_malicious() -> None:
    c = correlate(_result(breakdown=[_static_finding()], ml=_ml(prediction=1, confidence=0.9)))
    assert c.status == SUPPORTING
    assert c.static_evidence_available is True and c.ml_result_available is True
    assert c.risk_score_modified is False


def test_conflicting_when_static_suspicious_but_ml_low() -> None:
    c = correlate(_result(breakdown=[_static_finding()], ml=_ml(prediction=0, confidence=0.01)))
    assert c.status == CONFLICTING
    # The static findings survive verbatim; ML did not erase them.
    assert [f["factor_name"] for f in c.static_findings] == ["high_entropy"]


def test_conflicting_when_ml_high_but_static_quiet() -> None:
    c = correlate(_result(breakdown=[], ml=_ml(prediction=1, confidence=0.99)))
    assert c.status == CONFLICTING
    assert "advisory" in c.summary.lower()


def test_ml_abstained_domain_reason_is_not_benign() -> None:
    c = correlate(
        _result(
            file_type="pdf",
            breakdown=[_static_finding(severity=Severity.MEDIUM)],
            ml=None,
            ml_error="PDF input is outside the PDF model's validated domain: 59 features",
        )
    )
    assert c.status == ML_ABSTAINED
    assert c.ml_result_available is False
    assert c.ml is None


def test_ml_unavailable_is_reported_as_unavailable() -> None:
    c = correlate(_result(breakdown=[_static_finding()], ml=None, ml_error=None))
    assert c.status == ML_UNAVAILABLE


def test_static_incomplete_takes_precedence_over_ml() -> None:
    c = correlate(_result(status="failed", error="extractor crashed", ml=None))
    assert c.status == STATIC_INCOMPLETE


def test_insufficient_evidence_when_model_identity_missing() -> None:
    c = correlate(_result(breakdown=[_static_finding()], ml=_ml(model_name=None)))
    assert c.status == INSUFFICIENT


def test_not_applicable_when_analysis_unfinished() -> None:
    c = correlate(_result(status="queued", ml=None))
    assert c.status == NOT_APPLICABLE


def test_only_static_available_preserves_behaviour() -> None:
    result = _result(breakdown=[_static_finding()], ml=None, ml_error=None)
    c = correlate(result)
    assert c.status == ML_UNAVAILABLE
    assert result.risk_result.score == 30.0  # untouched


# --------------------------------------------------- duplicate-evidence guard


def test_model_signal_findings_are_not_relisted_as_static_evidence() -> None:
    model_factor = RiskFinding("ml_signal", 20.0, "model opinion", Severity.MEDIUM, "behavioral")
    model_factor.evidence = EVIDENCE_MODEL_SIGNAL
    result = _result(
        breakdown=[_static_finding(), model_factor],
        ml=_ml(prediction=1, confidence=0.9),
    )
    c = correlate(result)
    names = [f["factor_name"] for f in c.static_findings]
    assert names == ["high_entropy"]  # the model signal is excluded


# ----------------------------------- no change to score / verdict / eligibility


def test_correlation_does_not_change_score_verdict_or_eligibility() -> None:
    result = _result(breakdown=[_static_finding()], ml=_ml(prediction=1, confidence=0.9))
    payload = build_analysis_response("corr-1", result)

    assert payload.risk_score == 30.0
    assert payload.verdict == result.verdict  # correlation did not touch it
    assert payload.ml_enforcement_eligible is False
    assert payload.evidence_correlation is not None
    assert payload.evidence_correlation["risk_score_modified"] is False
    assert payload.evidence_correlation["mode"] == "report_only"


def test_historical_response_without_the_field_still_validates() -> None:
    from malguard.api.schemas import AnalysisResponse

    result = _result(breakdown=[_static_finding()], ml=_ml())
    data = build_analysis_response("corr-2", result).model_dump()
    del data["evidence_correlation"]
    restored = AnalysisResponse.model_validate(data)
    assert restored.evidence_correlation is None
    assert restored.risk_score == 30.0


# ------------------------------------------------------------ report section


def test_report_contains_the_correlation_section(tmp_path: Path) -> None:
    import pymupdf

    from malguard.report.generator import ReportGenerator

    result = _result(breakdown=[_static_finding()], ml=_ml(prediction=1, confidence=0.9))
    path = ReportGenerator(report_dir=tmp_path).generate_pdf(result, tmp_path / "r.pdf")
    doc = pymupdf.open(str(path))
    try:
        text = "\n".join(page.get_text() for page in doc)
    finally:
        doc.close()
    assert "Static + ML Evidence Correlation" in text
    assert "supporting" in text.lower()
