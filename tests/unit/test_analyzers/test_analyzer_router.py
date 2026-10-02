from __future__ import annotations

import pytest

from malguard.analyzers.apk.analyzer import APKAnalyzer
from malguard.analyzers.archive.analyzer import ArchiveAnalyzer
from malguard.analyzers.pdf.analyzer import PDFAnalyzer
from malguard.analyzers.pe.analyzer import PEAnalyzer
from malguard.analyzers.script.analyzer import ScriptAnalyzer
from malguard.core.analyzer_router import AnalyzerRouter
from malguard.core.exceptions import FileTypeNotSupported


class TestAnalyzerRouter:
    def setup_method(self) -> None:
        self.router = AnalyzerRouter()

    def test_get_pe_analyzer(self) -> None:
        analyzer = self.router.get_analyzer("pe")
        assert isinstance(analyzer, PEAnalyzer)

    def test_get_apk_analyzer(self) -> None:
        analyzer = self.router.get_analyzer("apk")
        assert isinstance(analyzer, APKAnalyzer)

    def test_get_pdf_analyzer(self) -> None:
        analyzer = self.router.get_analyzer("pdf")
        assert isinstance(analyzer, PDFAnalyzer)

    def test_get_script_analyzer(self) -> None:
        analyzer = self.router.get_analyzer("script")
        assert isinstance(analyzer, ScriptAnalyzer)

    def test_get_archive_analyzer(self) -> None:
        analyzer = self.router.get_analyzer("archive")
        assert isinstance(analyzer, ArchiveAnalyzer)

    def test_get_unknown_raises(self) -> None:
        with pytest.raises(FileTypeNotSupported):
            self.router.get_analyzer("unknown_type")
