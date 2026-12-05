"""Generate real report samples, render every page, and audit the geometry.

This is a verification tool, not part of the shipped report path. It builds
results from the project's own data types, writes PDFs to
``docs/reports/pdf_redesign_samples/``, renders every page to PNG with PyMuPDF,
and records a geometry audit in ``audit.json``.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path

import pymupdf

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

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "docs" / "reports" / "pdf_redesign_samples"
NOW = datetime.now(timezone.utc)

MARGIN_X = 0.62 * 72
MARGIN_TOP = 0.68 * 72
MARGIN_BOTTOM = 0.62 * 72
TOLERANCE = 4.0


def _ml(*, prediction: int = 1, report_only: bool = False, shap: bool = True) -> MLResult:
    explanation = (
        LocalExplanation(
            method=METHOD_SHAP,
            verified=True,
            base_value=0.0123,
            total_contribution=2.4567,
            reference_output=2.4690,
            additivity_error=1.2e-7,
            contributions=(
                ("entropy", -0.8912),
                ("hist_max", 0.5396),
                ("import_table", 0.31),
                ("section_count", 0.2044),
            ),
            omitted=207,
        )
        if shap
        else LocalExplanation(
            method=METHOD_NONE,
            verified=False,
            reason="SHAP additivity check failed (|error|=3.1e-01 > 1.0e-04)",
        )
    )
    return MLResult(
        prediction=prediction,
        confidence=0.93 if prediction == 1 else 0.02,
        model_name="xgb_pe_win32",
        model_version="2.1.0",
        feature_importance={
            "entropy": 0.31,
            "hist_max": 0.19,
            "import_table": 0.12,
            "section_count": 0.09,
            "machine": 0.07,
        },
        feature_importance_kind="impurity",
        local_explanation=explanation,
        report_only=report_only,
        feature_schema_id="fs-v4-9c1a2b",
        schema_id="schema-v4-77ab12",
        active_features=214,
        feature_count=421,
        fallback=(
            {
                "requested_model": "xgb_pe_win32",
                "executed_model": "xgb_pe_win32_fallback",
                "reason": "artifact checksum mismatch",
            }
            if report_only
            else None
        ),
    )


def _risk(*, score: float, level: str, many: bool = False) -> RiskResult:
    findings = [
        RiskFinding("High Entropy", 15.0, "entropy 7.5", Severity.HIGH, "structural"),
        RiskFinding("Packed Sections", 12.5, "3 packed sections", Severity.HIGH, "pe_structure"),
        RiskFinding(
            "Suspicious Imports",
            8.0,
            "VirtualAlloc, WriteProcessMemory",
            Severity.MEDIUM,
            "imports",
        ),
        RiskFinding(
            "Model prediction (malicious)",
            27.0,
            "model output",
            Severity.MEDIUM,
            "machine_learning",
            "model_signal",
        ),
    ]
    if many:
        findings.extend(
            RiskFinding(
                f"Additional indicator {i}",
                float(i),
                f"observed indicator {i}",
                Severity.LOW,
                "structure",
            )
            for i in range(1, 16)
        )
    return RiskResult(
        score=score,
        level=level,
        breakdown=findings,
        score_basis="static analysis indicators plus one bounded model signal",
        model_confidence=0.93,
        model_name="xgb_pe_win32",
        model_version="2.1.0",
    )


def _result(**kwargs) -> AnalysisResult:
    base = dict(
        file_name="sample.exe",
        file_type="pe",
        sha256="a" * 64,
        file_size=4_194_304,
        is_malicious=True,
        ml_result=_ml(),
        risk_result=_risk(score=78.5, level="high"),
        explanation=(
            "Static analysis found high entropy and suspicious imports; the model "
            "prediction was recorded as report-only and did not affect the verdict."
        ),
        features={"entropy": 7.5, "section_count": 9, "import_table": 42},
        started_at=NOW,
        completed_at=NOW,
        pe_subtype="win32",
    )
    base.update(kwargs)
    return AnalysisResult(**base)


def samples() -> dict[str, tuple[str, list[AnalysisResult] | AnalysisResult]]:
    """(kind, payload) for each sample. ``kind`` is 'one' or 'summary'."""
    return {
        "01_malicious_shap": (
            "one",
            _result(
                risk_result=_risk(score=78.5, level="high", many=True),
                structural_validation={
                    "valid": True,
                    "file_type": "pe",
                    "mime_type": "application/x-dosexec",
                },
                extraction_provenance={"extractor": "pe_v3", "status": "complete"},
                analysis_trace={"stages": "5", "final": "completed"},
            ),
        ),
        "02_benign_sparse": (
            "one",
            _result(
                file_name="readme.txt",
                file_type="txt",
                file_size=2048,
                is_malicious=False,
                sha256="b" * 64,
                ml_result=_ml(prediction=0),
                risk_result=RiskResult(4.0, "low", score_basis="static analysis indicators only"),
                explanation="No significant indicators were observed.",
                features={},
                pe_subtype=None,
            ),
        ),
        "03_failed_inconclusive": (
            "one",
            _result(
                file_name="broken.docx",
                file_type="docx",
                file_size=0,
                is_malicious=None,
                sha256="c" * 64,
                ml_result=None,
                risk_result=RiskResult(0.0, "inconclusive", score_basis="nothing scored"),
                explanation="",
                features={},
                pe_subtype=None,
                status="failed",
                error="analyzer crashed",
                ml_error="incompatible format",
                completed_at=None,
            ),
        ),
        "04_unicode_long_markup": (
            "one",
            _result(
                file_name=(
                    "<img src=x onerror=alert(1)>_تقرير_تحليل_الملف_"
                    "invoice_2026_final_REALLY_LONG_NAME_VERSION_9.exe"
                ),
                sha256="d" * 64,
                ml_result=_ml(report_only=False, shap=False),
                risk_result=_risk(score=61.0, level="high"),
                explanation=(
                    "تم تحليل الملف بنجاح. أظهر الفحص الثابت مؤشرات ذات صلة، "
                    "وسُجِّل تنبؤ النموذج لأغراض التقرير فقط."
                ),
            ),
        ),
        "05_summary_60": (
            "summary",
            [
                _result(
                    file_name=f"sample_{i:03d}.exe",
                    sha256=f"{i:064x}",
                    is_malicious=i % 3 != 0,
                    risk_result=_risk(score=float(i % 100), level="high"),
                )
                for i in range(60)
            ],
        ),
    }


def _audit(path: Path) -> dict:
    doc = pymupdf.open(str(path))
    pages = []
    all_text = []
    for number, page in enumerate(doc, start=1):
        body_violations = []
        header_ok = footer_ok = False
        glyph_issues = []
        blocks = page.get_text("blocks")
        for x0, y0, x1, y1, text, *_ in blocks:
            flat = re.sub(r"\s+", " ", text)
            if y1 < 0.52 * 72:
                header_ok |= "MALGUARD" in flat
                continue
            if y0 > page.rect.height - 0.52 * 72:
                footer_ok |= "MALGUARD" in flat
                continue
            if (
                x0 < MARGIN_X - TOLERANCE
                or x1 > page.rect.width - MARGIN_X + TOLERANCE
                or y0 < MARGIN_TOP - TOLERANCE
                or y1 > page.rect.height - MARGIN_BOTTOM + TOLERANCE
            ):
                body_violations.append(
                    {"bbox": [round(v, 1) for v in (x0, y0, x1, y1)], "text": flat[:80]}
                )
        page_text = page.get_text()
        all_text.append(page_text)
        if "\x00" in page_text or "\ufffd" in page_text:
            glyph_issues.append("NUL or replacement glyph in extracted text")
        if "<font" in page_text or "</font>" in page_text or "&lt;" in page_text:
            glyph_issues.append("Paragraph markup leaked into rendered text")
        for block in page.get_text("rawdict")["blocks"]:
            for line in block.get("lines", []):
                for span in line.get("spans", []):
                    for char in span.get("chars", []):
                        code = ord(char["c"])
                        if code == 0 or code == 0xFFFD:
                            glyph_issues.append(f"bad glyph U+{code:04X}")
        pix = page.get_pixmap(dpi=110)
        pix.save(str(path.with_name(f"{path.stem}_p{number}.png")))
        pages.append(
            {
                "page": number,
                "size": [round(page.rect.width, 1), round(page.rect.height, 1)],
                "text_blocks": len(blocks),
                "header_present": header_ok,
                "footer_present": footer_ok,
                "margin_violations": body_violations,
                "glyph_issues": sorted(set(glyph_issues)),
                "png": path.with_name(f"{path.stem}_p{number}.png").name,
            }
        )
    total_violations = sum(len(p["margin_violations"]) for p in pages)
    total_glyph = sum(len(p["glyph_issues"]) for p in pages)
    # Page 1 has no running header by design (the masthead replaces it).
    missing_header = sum(not p["header_present"] for p in pages[1:])
    missing_footer = sum(not p["footer_present"] for p in pages)
    result = {
        "file": path.name,
        "bytes": path.stat().st_size,
        "page_count": len(pages),
        "margin_violations": total_violations,
        "glyph_issues": total_glyph,
        "missing_running_headers": missing_header,
        "missing_footers": missing_footer,
        "pages": pages,
        "clean": total_violations == 0
        and total_glyph == 0
        and missing_header == 0
        and missing_footer == 0,
    }
    doc.close()
    return result


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    # Drop PNGs left behind by an earlier run with a different page count.
    for stale in OUT.glob("*_p*.png"):
        stale.unlink()
    generator = ReportGenerator(OUT)
    audit = []
    for name, (kind, payload) in samples().items():
        path = OUT / f"{name}.pdf"
        if kind == "one":
            generator.generate_pdf(payload, path)
        else:
            generator.generate_summary_pdf(payload, path)
        report = _audit(path)
        audit.append(report)
        print(
            f"{name}: {report['page_count']} page(s), "
            f"{report['bytes']:,} bytes, clean={report['clean']}"
        )
        for page in report["pages"]:
            for violation in page["margin_violations"]:
                print(f"  margin p{page['page']}: {violation}")
            for issue in page["glyph_issues"]:
                print(f"  glyph p{page['page']}: {issue}")

    (OUT / "audit.json").write_text(
        json.dumps(audit, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    dirty = [a["file"] for a in audit if not a["clean"]]
    if dirty:
        raise SystemExit(f"geometry audit failed for: {', '.join(dirty)}")
    print(f"all {len(audit)} samples clean; audit written to {OUT / 'audit.json'}")


if __name__ == "__main__":
    main()
