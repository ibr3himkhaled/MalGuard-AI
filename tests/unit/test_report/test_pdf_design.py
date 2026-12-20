"""Contract tests for the redesigned PDF report's visual foundation."""

from __future__ import annotations

import logging
import re

from malguard.report import design


def _open_pdf(path):
    import pymupdf

    return pymupdf.open(str(path))


def _pages_text(path) -> list[str]:
    doc = _open_pdf(path)
    try:
        return [page.get_text() for page in doc]
    finally:
        doc.close()


def _sample_result(verdict: str):
    from datetime import datetime, timezone

    from malguard.common.types import AnalysisResult, RiskResult

    failed = verdict == "FAILED"
    return AnalysisResult(
        file_name="sample.exe",
        file_type="pe",
        sha256="a" * 64,
        file_size=4096,
        is_malicious=None if failed else verdict == "MALICIOUS",
        ml_result=None,
        risk_result=RiskResult(
            0.0 if failed else 78.5,
            "inconclusive" if failed else "high",
        ),
        explanation="static analysis summary",
        features={},
        started_at=datetime.now(timezone.utc),
        status="failed" if failed else "completed",
        error="analyzer crashed" if failed else None,
    )


def _sample_finding():
    from malguard.common.types import RiskFinding, Severity

    return RiskFinding("High Entropy", 15.0, "entropy 7.5", Severity.HIGH, "structural")


def _strip_marks(text: str) -> str:
    """Remove bidi controls and Arabic presentation marks for assertions."""
    return "".join(
        ch
        for ch in text
        if ord(ch) > 0x202E and not (0xFE70 <= ord(ch) <= 0xFEFF)
    )


def _arabic_glyph_count(text: str) -> int:
    return sum(
        0x0600 <= ord(ch) <= 0x06FF or 0xFE70 <= ord(ch) <= 0xFEFF
        for ch in text
    )


def test_palette_matches_gui_identity() -> None:
    """The report's tokens are the console's own (frontend/src/index.css, v3).

    A value that drifts from that stylesheet is a second visual identity, which
    is exactly what the report is not allowed to have.
    """
    assert design.PALETTE["ink"] == "#08090B"  # --bg (dark)
    assert design.PALETTE["accent"] == "#07687A"  # --accent (light theme)
    assert design.PALETTE["accent_on_dark"] == "#5FD4E8"  # --accent (dark theme)
    assert design.PALETTE["critical"] == "#B01F28"
    assert design.PALETTE["success"] == "#0A7350"
    assert design.PALETTE["text"] == "#0E1218"
    assert design.PALETTE["line"] == "#D5DAE2"


def test_fonts_register_and_arabic_is_available() -> None:
    names = design.register_fonts()
    assert set(names) >= {"sans", "mono", "arabic"}
    assert names["sans"] in design.FONT_SANS


def test_missing_font_assets_do_not_break_registration(tmp_path, monkeypatch) -> None:
    from reportlab.pdfbase import pdfmetrics

    monkeypatch.setattr(design, "FONT_DIR", tmp_path)
    monkeypatch.setattr(design, "_FONT_FILES", {"MGTestFallback": "missing.ttf"})
    monkeypatch.setattr(design, "FONT_FALLBACKS", [])
    design.register_fonts()
    assert "MGTestFallback" in pdfmetrics.getRegisteredFontNames()


def test_a_missing_font_asset_is_reported_not_silent(tmp_path, monkeypatch, caplog) -> None:
    """A missing asset must not quietly change the report's typeface.

    The substitution is recorded on the module, logged by name, and written into
    the PDF's metadata, so a report rendered in a base font can be identified
    instead of being spotted by eye.
    """
    monkeypatch.setattr(design, "FONT_DIR", tmp_path)
    monkeypatch.setattr(design, "_FONT_FILES", {"MGMissing": "missing.ttf"})
    monkeypatch.setattr(design, "FONT_FALLBACKS", [])

    with caplog.at_level(logging.WARNING, logger="malguard.report.design"):
        design.register_fonts()

    assert design.FONT_FALLBACKS == [("MGMissing", "Helvetica")]
    assert "missing.ttf" in caplog.text
    assert design.font_status_subject().startswith("font-fallback: MGMissing->Helvetica")


def test_the_report_ships_the_console_typefaces() -> None:
    """The assets are committed, and a normal report says it used them."""
    for name in ("Inter-Regular.ttf", "Inter-Bold.ttf", "JetBrainsMono-Regular.ttf"):
        assert (design.FONT_DIR / name).is_file(), name
    # The SIL OFL requires the licence text to travel with the font software, so
    # the three texts sit beside the fonts and go wherever the fonts go.
    for name in ("OFL-Inter.txt", "OFL-JetBrainsMono.txt", "OFL-NotoNaskhArabic.txt"):
        text = (design.FONT_DIR / name).read_text(encoding="utf-8")
        assert "SIL OPEN FONT LICENSE" in text.upper(), name
        assert len(text) > 3000, name
    assert design.font_status_subject() == "fonts: console typefaces (Inter, JetBrains Mono)"


def test_escape_still_blocks_markup() -> None:
    assert design.escape("<img src=x>").startswith("&lt;img")


def test_arabic_run_is_reshaped_and_marked() -> None:
    out = design.script_runs("done تم")
    assert "<font" in out
    assert "done" in out
    assert _arabic_glyph_count(out) >= 2


def test_long_hash_is_preserved_without_nul_glyphs(tmp_path) -> None:
    from reportlab.platypus import SimpleDocTemplate

    value = "a" * 120
    assert design.wrap_long(value, width=32) == value
    out = tmp_path / "long.pdf"
    doc = SimpleDocTemplate(
        str(out),
        pagesize=design.letter,
        leftMargin=design.MARGIN_X,
        rightMargin=design.MARGIN_X,
    )
    doc.build([design._cell(value, design.mono(size=8))])
    text = "\n".join(_pages_text(out))
    assert "\x00" not in text
    assert text.replace("\n", "").count("a") >= 120


def _build(
    out,
    story,
    *,
    first=None,
    later=None,
    report_id: str = "MG-TEST-000000",
):
    """Build a one/two-page doc through the real page-chrome canvas."""
    from reportlab.lib.pagesizes import letter
    from reportlab.platypus import SimpleDocTemplate

    doc = SimpleDocTemplate(
        str(out),
        pagesize=letter,
        leftMargin=design.MARGIN_X,
        rightMargin=design.MARGIN_X,
        topMargin=design.MARGIN_TOP,
        bottomMargin=design.MARGIN_BOTTOM,
    )
    doc.mg_report_id = report_id
    doc.build(
        story,
        onFirstPage=first or design.page_chrome,
        onLaterPages=later or design.page_chrome,
        canvasmaker=design.NumberedCanvas,
    )
    return out


def test_page_chrome_prints_page_numbers_and_report_id(tmp_path) -> None:
    from reportlab.platypus import PageBreak, Paragraph

    out = _build(
        tmp_path / "chrome.pdf",
        [Paragraph("body", design.sans()), PageBreak(), Paragraph("page two", design.sans())],
        report_id="MG-TEST-123456",
    )
    pages = _pages_text(out)
    assert "Page 1 of 2" in pages[0]
    assert "MG-TEST-123456" in pages[0]
    assert "MALGUARD" in pages[0]
    assert "INTERNAL" in pages[0]
    assert "Page 2 of 2" in pages[1]


def test_components_do_not_overflow_the_frame(tmp_path) -> None:
    from reportlab.platypus import KeepTogether

    out = tmp_path / "components.pdf"
    _build(
        out,
        [
            design.Masthead("MALGUARD", "Threat Analysis Report", "MG-1", "2026-11-21")[0],
            design.SectionHeader("01", "Executive Summary")[0],
            design.VerdictPanel(_sample_result("MALICIOUS")),
            design.RiskGauge(78.5, "high"),
            design.MetricGrid([("File", "sample.exe"), ("SHA-256", "a" * 64)]),
            KeepTogether(design.FindingCard(_sample_finding())),
            design.DataTable(
                [["Factor", "Contribution"], ["High Entropy", "+15.0"]],
                [340, 160],
            ),
        ],
        first=design.cover_page,
    )
    doc = _open_pdf(out)
    for page in doc:
        for x0, y0, x1, y1, *_ in page.get_text("blocks"):
            assert x0 >= 0.45 * 72, (x0, "left")
            assert x1 <= page.rect.width - 0.45 * 72, (x1, "right")
            assert y0 >= 0.22 * 72, (y0, "top")
            assert y1 <= page.rect.height - 0.2 * 72, (y1, "bottom")
    doc.close()


def _rich_result(*, report_only: bool = False, evidence: bool = False):
    from datetime import datetime, timezone

    from malguard.common.types import (
        AnalysisResult,
        MLResult,
        RiskFinding,
        RiskResult,
        Severity,
    )
    from malguard.ml.explainability.local_explanation import (
        METHOD_SHAP,
        LocalExplanation,
    )

    ml = MLResult(
        prediction=1,
        confidence=0.93,
        model_name="xgb_pe_win32",
        model_version="2.1.0",
        feature_importance={"entropy": 0.31},
        feature_importance_kind="impurity",
        local_explanation=LocalExplanation(
            method=METHOD_SHAP,
            verified=True,
            base_value=0.01,
            total_contribution=2.4,
            reference_output=2.41,
            additivity_error=1e-7,
            contributions=(("entropy", -0.8912),),
            omitted=1,
        ),
        report_only=report_only,
    )
    result = AnalysisResult(
        file_name="invoice_final_version_9.exe",
        file_type="pe",
        sha256="a" * 64,
        file_size=4096,
        is_malicious=True,
        ml_result=ml,
        risk_result=RiskResult(
            78.5,
            "high",
            breakdown=[
                RiskFinding("High Entropy", 15.0, "entropy 7.5", Severity.HIGH, "structural")
            ],
            score_basis="static indicators",
        ),
        explanation="static analysis summary",
        features={"entropy": 7.5},
        started_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc),
    )
    if evidence:
        result.structural_validation = {"valid": True, "format": "pe"}
    return result


def _report_pages(result, tmp_path) -> list[str]:
    from malguard.report.generator import ReportGenerator

    out = tmp_path / "report.pdf"
    ReportGenerator(tmp_path / "reports").generate_pdf(result, out)
    return _pages_text(out)


def test_executive_summary_is_on_page_one_and_shap_on_two(tmp_path) -> None:
    pages = _report_pages(_rich_result(), tmp_path)
    assert "MALICIOUS" in pages[0]
    assert "78.5/100" in pages[0]
    assert "invoice_final_version_9.exe" in pages[0]
    assert "per-prediction SHAP" in "\n".join(pages[1:])
    assert "-0.8912" in "\n".join(pages[1:])


def test_failed_result_keeps_failed_verdict_on_cover(tmp_path) -> None:
    pages = _report_pages(_sample_result("FAILED"), tmp_path)
    assert "Verdict: Failed" in pages[0]
    assert "must not be read as" in pages[0]
    assert "RISK LEVEL" in pages[0]


def test_report_only_ml_is_disclosed_on_the_cover(tmp_path) -> None:
    pages = _report_pages(_rich_result(report_only=True), tmp_path)
    assert "report-only" in pages[0].lower()


def test_no_evidence_no_empty_appendix_heading(tmp_path) -> None:
    from datetime import datetime, timezone

    from malguard.common.types import AnalysisResult, RiskResult

    result = AnalysisResult(
        file_name="empty.txt",
        file_type="txt",
        sha256="b" * 64,
        file_size=10,
        is_malicious=None,
        ml_result=None,
        risk_result=RiskResult(0.0, "inconclusive"),
        explanation="",
        features={},
        started_at=datetime.now(timezone.utc),
    )
    pages = _report_pages(result, tmp_path)
    assert "Technical Appendix" not in "\n".join(pages)


def test_completion_time_reads_like_the_header_and_is_never_invented(tmp_path) -> None:
    """The stored ISO stamp is for machines; the page prints the header's form."""
    from malguard.report.generator import ReportGenerator

    pages = _report_pages(_rich_result(), tmp_path)
    text = "\n".join(pages)
    assert re.search(r"Analysis completed: \d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC", text)
    assert "+00:00" not in text

    out = tmp_path / "failed.pdf"
    ReportGenerator(tmp_path / "r").generate_pdf(_sample_result("FAILED"), out)
    failed_text = "\n".join(_pages_text(out))
    # No completion time means no date on the page, not today's date.
    assert "Analysis completed: not completed" in failed_text


def test_an_advisory_reason_without_a_full_stop_does_not_run_on() -> None:
    from malguard.report.generator import ReportGenerator

    result = _rich_result()
    result.ml_result.enforcement_eligible = False
    result.ml_result.enforcement_reason = "this model is experimental"
    section = ReportGenerator()._ml_section(result)
    text = "\n".join(getattr(item, "text", "") for item in section)
    assert "this model is experimental. The prediction is recorded" in text
    assert "experimental The prediction" not in text


def test_summary_has_chrome_contract_strings_and_repeated_header(tmp_path) -> None:
    from malguard.report.generator import ReportGenerator

    results = [
        _rich_result(),
        _sample_result("BENIGN"),
        _sample_result("FAILED"),
    ]
    out = tmp_path / "summary.pdf"
    ReportGenerator(tmp_path / "reports").generate_summary_pdf(results, out)
    pages = _pages_text(out)
    flat = re.sub(r"\s+", "", "\n".join(pages))
    assert "MALGUARD/SUMMARYREPORT" in flat
    assert "Page1of" in flat
    assert "TotalFilesAnalyzed:3" in flat
    assert "--notscored--" in flat
    assert "Malicious:1" in flat
    assert "Failed:1" in flat

    many = [_rich_result() for _ in range(60)]
    big = tmp_path / "summary_big.pdf"
    ReportGenerator(tmp_path / "reports").generate_summary_pdf(many, big)
    big_pages = _pages_text(big)
    assert len(big_pages) >= 2
    assert "File Name" in big_pages[0]
    assert "File Name" in big_pages[1]
