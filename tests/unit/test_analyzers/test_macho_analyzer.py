from __future__ import annotations

from pathlib import Path

from malguard.analyzers.macho.analyzer import MachOAnalyzer
from malguard.core.file_type_detector import file_type_detector
from malguard.ml.compatibility import is_supported


FIXTURES = Path("tests/fixtures/macho")


def test_detect_thin_macho():
    r = file_type_detector.detect(FIXTURES / "thin_x86_64")
    assert r.file_type == "macho"
    assert r.valid is True


def test_detect_fat_macho():
    r = file_type_detector.detect(FIXTURES / "fat_universal")
    assert r.file_type == "macho"
    assert r.valid is True


def test_macho_extension_mismatch_is_detected_by_content():
    r = file_type_detector.detect(FIXTURES / "macho_named.pdf")
    assert r.file_type == "macho"
    assert r.valid is True


def test_truncated_macho_not_confirmed_as_macho():
    r = file_type_detector.detect(FIXTURES / "thin_truncated")
    assert r.file_type != "macho"
    assert r.valid is False


def test_router_has_macho_analyzer():
    src = Path("malguard/core/analyzer_router.py").read_text(encoding="utf-8")
    assert "FileType.MACHO.value" in src
    assert "MachOAnalyzer" in src


def test_macho_analysis_withholds_ml():
    analyzer = MachOAnalyzer()
    result = analyzer.analyze(FIXTURES / "thin_x86_64")
    assert result.file_type == "macho"
    assert result.features["macho_ml_available"] is False
    assert "withheld" in result.features["macho_ml_reason"].lower()
    macho = result.features["macho"]
    assert macho["kind"] == "thin"
    assert macho["analyzed_slices"]


def test_fat_macho_reports_invalid_overlap_slice():
    analyzer = MachOAnalyzer()
    result = analyzer.analyze(FIXTURES / "fat_overlap")
    macho = result.features["macho"]
    assert macho["kind"] == "fat"
    assert len(macho["analyzed_slices"]) >= 1
    assert any(s["status"] == "invalid" for s in macho["slices"])


def test_fat_macho_reports_oob_slice():
    analyzer = MachOAnalyzer()
    result = analyzer.analyze(FIXTURES / "fat_oob")
    macho = result.features["macho"]
    assert any(s["status"] == "invalid" for s in macho["slices"])
    assert len(macho["analyzed_slices"]) >= 1


def test_ml_compatibility_refuses_macho():
    assert is_supported("universal", "macho") is False
    assert is_supported("pe", "macho") is False
