"""Gate G6: the PDF must carry the same explanation contract as the API.

The report is the artifact a human takes away, so it is the surface most able
to overstate a result. These tests assert the report states its verdict, shows
per-prediction SHAP when it is genuinely available, says so explicitly when it
is not, keeps model-wide importance separate from the local view, and never
calls a failure benign.
"""

from __future__ import annotations

import base64
import re
import zlib
from datetime import datetime, timezone
from pathlib import Path

import pytest

from malguard.common.types import (
    AnalysisResult,
    MLResult,
    RiskFinding,
    RiskResult,
    Severity,
)
from malguard.ml.explainability.local_explanation import (
    METHOD_NONE,
    METHOD_SHAP,
    LocalExplanation,
)
from malguard.report.generator import ReportGenerator

pytest.importorskip("reportlab")

_STREAM = re.compile(rb"stream\r?\n(.*?)endstream", re.DOTALL)
#: Literal strings inside a PDF content stream, honouring backslash escapes.
_LITERAL = re.compile(rb"\((?:\\.|[^()\\])*\)", re.DOTALL)


def _decode_stream(body: bytes) -> str:
    """Decode one ReportLab content stream (ASCII85 then Flate)."""
    data = b"".join(body.split())
    if data.endswith(b"~>"):
        data = data[:-2]
    candidates = [data, b"<~" + data + b"~>"]
    for candidate in candidates:
        for transform in (
            lambda d: zlib.decompress(base64.a85decode(d, adobe=True)),
            lambda d: zlib.decompress(base64.a85decode(d, adobe=False)),
            zlib.decompress,
        ):
            try:
                return transform(candidate).decode("latin-1")
            except Exception:  # noqa: BLE001 - try the next filter combination
                continue
    return data.decode("latin-1", errors="replace")


def _unescape(literal: bytes) -> str:
    body = literal[1:-1]
    out = bytearray()
    i = 0
    escapes = {
        ord("n"): 10, ord("r"): 13, ord("t"): 9, ord("b"): 8,
        ord("f"): 12, ord("("): 40, ord(")"): 41, ord("\\"): 92,
    }
    while i < len(body):
        ch = body[i]
        if ch != 0x5C:  # backslash
            out.append(ch)
            i += 1
            continue
        i += 1
        if i >= len(body):
            break
        nxt = body[i]
        if nxt in escapes:
            out.append(escapes[nxt])
            i += 1
        elif 0x30 <= nxt <= 0x37:  # octal
            digits = bytearray()
            while i < len(body) and 0x30 <= body[i] <= 0x37 and len(digits) < 3:
                digits.append(body[i])
                i += 1
            out.append(int(digits, 8) & 0xFF)
        else:
            out.append(nxt)
            i += 1
    return out.decode("latin-1")


def _flat(text: str) -> str:
    """Drop all whitespace so assertions survive PDF line wrapping.

    ReportLab wraps a paragraph wherever it likes, including mid-word and
    without a hyphen, so a literal substring match against rendered PDF text
    is unreliable. Comparing whitespace-free forms keeps the assertions about
    the words themselves rather than the typesetting.
    """
    return re.sub(r"\s+", "", text)


def _pdf_text(generator: ReportGenerator, result: AnalysisResult, tmp_path: Path) -> str:
    out = tmp_path / "report.pdf"
    generator.generate_pdf(result, out)
    return _rendered_text(out)


def _summary_text(pdf_path: Path) -> str:
    return _rendered_text(pdf_path)


def _flat_report(
    tmp_path: Path, *, ml: MLResult | None, risk: RiskResult, is_malicious: bool | None
) -> str:
    """Whitespace-free rendered text of a one-file report."""
    generator = ReportGenerator(tmp_path / "r")
    result = _result(ml=ml, risk=risk, is_malicious=is_malicious)
    return _flat(_pdf_text(generator, result, tmp_path))


def _rendered_text(pdf_path: Path) -> str:
    assert pdf_path.exists() and pdf_path.stat().st_size > 0
    raw = pdf_path.read_bytes()
    assert raw.startswith(b"%PDF")
    parts: list[str] = []
    for match in _STREAM.finditer(raw):
        decoded = _decode_stream(match.group(1)).encode("latin-1")
        if b"Tj" not in decoded and b"TJ" not in decoded:
            continue
        parts.extend(_unescape(m.group(0)) for m in _LITERAL.finditer(decoded))
    return "".join(parts)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _explanation() -> LocalExplanation:
    return LocalExplanation(
        method=METHOD_SHAP,
        verified=True,
        base_value=0.0123,
        total_contribution=-0.4567,
        reference_output=-0.4444,
        additivity_error=1.2e-07,
        contributions=(("entropy", -0.8912), ("hist_max", 0.5396)),
        omitted=207,
    )


def _result(
    *,
    ml: MLResult | None,
    risk: RiskResult,
    is_malicious: bool | None,
    status: str = "completed",
    error: str | None = None,
    ml_error: str | None = None,
    file_name: str = "sample.exe",
    file_type: str = "pe",
    system_outcome: str | None = None,
) -> AnalysisResult:
    return AnalysisResult(
        file_name=file_name,
        file_type=file_type,
        system_outcome=system_outcome,
        sha256="a" * 64,
        file_size=4096,
        is_malicious=is_malicious,
        ml_result=ml,
        risk_result=risk,
        explanation="static analysis summary",
        features={},
        started_at=_now(),
        completed_at=_now(),
        status=status,
        error=error,
        ml_error=ml_error,
    )


RISK = RiskResult(
    score=52.5,
    level="high",
    breakdown=[
        RiskFinding("High Entropy", 15.0, "entropy 7.5", Severity.HIGH, "structural"),
        RiskFinding(
            "Model prediction (malicious)",
            27.0,
            "model output",
            Severity.MEDIUM,
            "machine_learning",
            "model_signal",
        ),
    ],
    score_basis="static analysis indicators plus one bounded model signal",
    model_confidence=0.9,
    model_name="xgboost",
    model_version="1.0",
)


class TestReportExplanationContract:
    def test_verified_shap_appears_with_its_unit_and_verification(
        self, tmp_path: Path
    ) -> None:
        ml = MLResult(
            prediction=1,
            confidence=0.9,
            model_name="xgboost",
            model_version="1.0",
            feature_importance={"entropy": 0.31},
            feature_importance_kind="impurity",
            local_explanation=_explanation(),
        )
        text = _flat_report(tmp_path, ml=ml, risk=RISK, is_malicious=True)
        assert "per-predictionSHAP" in text
        assert "log-odds" in text
        assert "entropy" in text
        assert "-0.8912" in text
        assert "additivityverified" in text
        assert "notameasureofthreatseverity" in text

    def test_missing_explanation_is_stated_not_invented(self, tmp_path: Path) -> None:
        ml = MLResult(
            prediction=1,
            confidence=0.9,
            model_name="svm",
            model_version="2.0",
            feature_importance={},
            feature_importance_kind="unknown",
            local_explanation=LocalExplanation(
                method=METHOD_NONE,
                verified=False,
                reason="SHAP additivity check failed (|error|=3.1e-01 > 1.0e-04)",
            ),
        )
        text = _flat_report(tmp_path, ml=ml, risk=RISK, is_malicious=True)
        assert "Noper-predictionexplanationisavailable" in text
        assert "additivitycheckfailed" in text
        assert "Nosubstitutevaluesareshown" in text

    def test_absent_explanation_without_a_model_is_stated(self, tmp_path: Path) -> None:
        text = _flat(_pdf_text(
            ReportGenerator(tmp_path / "r"),
            _result(
                ml=None,
                risk=RiskResult(score=0.0, level="inconclusive", score_basis="nothing scored"),
                is_malicious=None,
                ml_error="file type is outside the model training population",
            ),
            tmp_path,
        ))
        assert "Noper-predictionexplanationisavailable" in text
        # Both the local and the model-wide view must state the absence in
        # their own words rather than silently rendering an empty panel.
        assert "thereisnothingtoattribute" in text
        assert "themodelreportsnofeatureimportance" in text
        assert "notperformed" in text

    def test_global_importance_is_labelled_model_wide_and_not_shap(
        self, tmp_path: Path
    ) -> None:
        ml = MLResult(
            prediction=0,
            confidence=0.02,
            model_name="xgboost",
            model_version="1.0",
            feature_importance={"entropy": 0.31, "machine": 0.12},
            feature_importance_kind="impurity",
        )
        text = _flat_report(tmp_path, ml=ml, risk=RISK, is_malicious=False)
        assert "GlobalFeatureImportance" in text
        assert "model-wide" in text
        assert "impurity-basedgains" in text
        assert "notSHAPvalues" in text
        assert "everyfilethismodelscores" in text

    def test_failed_analysis_is_never_called_benign(self, tmp_path: Path) -> None:
        text = _flat(_pdf_text(
            ReportGenerator(tmp_path / "r"),
            _result(
                ml=None,
                risk=RiskResult(score=0.0, level="inconclusive", score_basis="nothing scored"),
                is_malicious=None,
                status="failed",
                error="analyzer crashed",
            ),
            tmp_path,
        ))
        assert "Verdict:Failed" in text
        # The verdict token itself must not be a positive or negative call.
        verdict = text.split("Verdict:", 1)[1][: len("Failed")]
        assert verdict == "Failed"
        assert "mustnotbereadas" in text
        # The failure itself has to be visible, not just the absence of a verdict.
        assert "analyzercrashed" in text
        # The risk level is separately allowed to be inconclusive: no risk was
        # scored, which is a different statement from the verdict.
        assert "RiskLevel:INCONCLUSIVE" in text

    def test_model_score_is_not_labelled_plain_confidence(self, tmp_path: Path) -> None:
        ml = MLResult(
            prediction=1,
            confidence=0.9,
            model_name="xgboost",
            model_version="1.0",
            feature_importance={"entropy": 0.31},
            feature_importance_kind="impurity",
            local_explanation=_explanation(),
        )
        text = _flat_report(tmp_path, ml=ml, risk=RISK, is_malicious=True)
        assert "probabilityofthemaliciousclass" in text
        assert "notameasureofhowsevere" in text

    def test_risk_table_separates_observed_from_model_output(self, tmp_path: Path) -> None:
        text = _flat(_pdf_text(
            ReportGenerator(tmp_path / "r"),
            _result(
                ml=MLResult(
                    prediction=1,
                    confidence=0.9,
                    model_name="xgboost",
                    model_version="1.0",
                    feature_importance={"entropy": 0.31},
                    feature_importance_kind="impurity",
                    local_explanation=_explanation(),
                ),
                risk=RISK,
                is_malicious=True,
            ),
            tmp_path,
        ))
        assert "observed" in text
        assert "modeloutput" in text
        assert "notaconfirmedbehaviour" in text
        assert "Scorebasis" in text

    def test_missing_breakdown_is_not_described_as_absent_risk(
        self, tmp_path: Path
    ) -> None:
        text = _flat(_pdf_text(
            ReportGenerator(tmp_path / "r"),
            _result(
                ml=None,
                risk=RiskResult(
                    score=0.0, level="inconclusive", score_basis="nothing was scored"
                ),
                is_malicious=None,
                status="failed",
                error="boom",
            ),
            tmp_path,
        ))
        assert "notanabsenceofrisk" in text

    def test_markup_in_a_filename_still_cannot_break_the_report(
        self, tmp_path: Path
    ) -> None:
        from malguard.report.generator import _text

        # The escaping contract is on ``_text``: reportlab consumes markup when
        # a Paragraph is built, so a raw ``<`` in a filename would be parsed as
        # a tag. In the rendered PDF the entity is resolved back to a plain
        # glyph, which is harmless because a PDF text stream has no HTML
        # context -- so assert the escaping at its source and the rendering at
        # its output.
        assert _text("<img src=x onerror=alert(1)>.exe").startswith("&lt;img")
        assert "<img" not in _text("<img src=x onerror=alert(1)>.exe")
        assert "&gt;" in _text("<img src=x onerror=alert(1)>.exe")

        text = _flat(_pdf_text(
            ReportGenerator(tmp_path / "r"),
            _result(
                ml=None,
                risk=RiskResult(score=0.0, level="inconclusive", score_basis="nothing scored"),
                is_malicious=None,
                file_name="<img src=x onerror=alert(1)>.exe",
            ),
            tmp_path,
        ))
        # The report still builds and still shows the file it analysed.
        assert "onerror" in text
        assert "Verdict:Inconclusive" in text

    def test_summary_counts_verdicts_and_excludes_unscored_from_the_average(
        self, tmp_path: Path
    ) -> None:
        results = [
            # Completed and genuinely scored: the risk engine ran and returned
            # 10.0, so it belongs in the average even though no model verdict
            # was reached.
            _result(
                ml=None,
                risk=RiskResult(10.0, "low", score_basis="static indicators"),
                is_malicious=None,
            ),
            # Crashed: never reached the risk engine, so its 0.0 is an
            # artefact and must not drag the average down.
            _result(
                status="failed",
                ml=None,
                risk=RiskResult(0.0, "inconclusive", score_basis="nothing scored"),
                is_malicious=None,
            ),
            _result(
                ml=MLResult(1, 0.9, "xgboost", "1.0"),
                risk=RiskResult(50.0, "high", score_basis="static plus model"),
                is_malicious=True,
            ),
        ]
        out = tmp_path / "summary.pdf"
        ReportGenerator(tmp_path / "r").generate_summary_pdf(results, out)
        assert out.exists() and out.stat().st_size > 0
        assert out.read_bytes().startswith(b"%PDF")

        text = _flat(_summary_text(out))
        # Every verdict state is counted, including the ones with no ML verdict.
        assert "TotalFilesAnalyzed:3" in text
        assert "Malicious:1" in text
        assert "Benign:0" in text
        assert "Inconclusive:1" in text
        assert "Failed:1" in text
        # Only the two scored files (10.0 and 50.0) enter the average, and the
        # excluded file is disclosed rather than silently counted as 0.
        assert "AverageRiskScore:30.0/100" in text
        assert "across2scoredfile(s)" in text
        assert "1file(s)werenotscored" in text
        assert "Amissingscoreisnotalowscore" in text
        # The unscored row must not print a 0 that reads as a measured result.
        assert "--notscored--" in text

    def test_summary_tallies_the_verdicts_its_own_rows_print(self, tmp_path: Path) -> None:
        """A real low_risk and a real suspicious file must reach the overview.

        The tally seeded four buckets and then wrote whatever key a result
        carried, so ``low_risk`` and ``suspicious`` were counted into keys that
        were never printed: the export said "Total Files Analyzed: 2" above four
        zeroes while its own rows read Low Risk and Suspicious.
        """
        results = [
            _result(
                ml=None,
                risk=RiskResult(12.0, "low", score_basis="static indicators"),
                is_malicious=None,
                system_outcome="low_risk",
                file_name="invoice.doc",
                file_type="legacy_office",
            ),
            _result(
                ml=None,
                risk=RiskResult(64.0, "high", score_basis="static indicators"),
                is_malicious=None,
                system_outcome="suspicious",
                file_name="setup.exe",
            ),
        ]
        out = tmp_path / "summary.pdf"
        ReportGenerator(tmp_path / "r").generate_summary_pdf(results, out)
        text = _flat(_summary_text(out))

        assert "TotalFilesAnalyzed:2" in text
        # Each verdict keeps its own line: Low Risk is not folded into Benign.
        assert "LowRisk:1" in text
        assert "Suspicious:1" in text
        assert "Malicious:0" in text
        assert "Benign:0" in text
        assert "Inconclusive:0" in text
        assert "Failed:0" in text

        # The printed buckets reconcile with the total instead of contradicting it.
        counts = [
            int(value)
            for value in re.findall(
                r"(?:Malicious|Suspicious|LowRisk|Benign|Inconclusive|Failed):(\d+)",
                text,
            )
        ]
        assert len(counts) == 6
        assert sum(counts) == 2

        # The rows carry the same two labels the overview counted, so the two
        # halves of the page agree.
        assert text.count("LowRisk") >= 2
        assert text.count("Suspicious") >= 2

    def test_summary_type_column_does_not_break_a_two_word_type(self, tmp_path: Path) -> None:
        out = tmp_path / "summary.pdf"
        ReportGenerator(tmp_path / "r").generate_summary_pdf(
            [
                _result(
                    ml=None,
                    risk=RiskResult(12.0, "low"),
                    is_malicious=None,
                    system_outcome="low_risk",
                    file_type="legacy_office",
                )
            ],
            out,
        )
        text = _flat(_summary_text(out))
        assert "LegacyOffice" in text
        assert "LEGACY_OFFICE" not in text

    def test_summary_with_nothing_scored_reports_no_average(
        self, tmp_path: Path
    ) -> None:
        out = tmp_path / "summary.pdf"
        ReportGenerator(tmp_path / "r").generate_summary_pdf(
            [
                _result(
                    status="failed",
                    ml=None,
                    risk=RiskResult(0.0, "inconclusive"),
                    is_malicious=None,
                )
            ],
            out,
        )
        text = _flat(_summary_text(out))
        # Reporting 0.0/100 here would claim a measured clean result.
        assert "AverageRiskScore:notavailable" in text
        assert "AverageRiskScore:0.0" not in text
