"""The PDF's Office macro line states evidence, not a guessed language.

A macro-free DOCX used to print "Detected language: vba" because the engine
set ``detected_language`` before inspecting the package. The report now says
what was actually observed.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pymupdf

from malguard.common.types import AnalysisResult, RiskResult
from malguard.report.generator import ReportGenerator


def _text(tmp_path: Path, deobfuscation: dict) -> str:
    result = AnalysisResult(
        file_name="sample.docx",
        file_type="ooxml",
        sha256="c" * 64,
        file_size=10,
        is_malicious=None,
        ml_result=None,
        risk_result=RiskResult(0.0, "low"),
        explanation="",
        features={},
        started_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc),
        status="completed",
        deobfuscation=deobfuscation,
    )
    path = ReportGenerator(report_dir=tmp_path).generate_pdf(result, tmp_path / "r.pdf")
    document = pymupdf.open(str(path))
    try:
        return "\n".join(page.get_text() for page in document)
    finally:
        document.close()


def test_macro_free_docx_prints_no_vba_claim(tmp_path: Path) -> None:
    text = _text(
        tmp_path,
        {
            "status": "not_detected",
            "file_type": "ooxml",
            "detected_language": None,
            "warnings": ["no VBA project found in the package"],
        },
    )

    assert "Macro evidence: no VBA project found" in text
    assert "Detected language: vba" not in text


def test_macro_inspection_failure_prints_incomplete(tmp_path: Path) -> None:
    text = _text(
        tmp_path,
        {
            "status": "failed",
            "file_type": "ooxml",
            "detected_language": None,
            "errors": ["vba inspection incomplete: parser unavailable"],
        },
    )

    assert "Macro evidence: VBA inspection incomplete" in text
    assert "Detected language: vba" not in text


def test_confirmed_macro_project_is_named_as_evidence(tmp_path: Path) -> None:
    text = _text(
        tmp_path,
        {
            "status": "not_detected",
            "file_type": "ooxml",
            "detected_language": "vba",
        },
    )

    assert "Macro evidence: VBA project confirmed" in text
