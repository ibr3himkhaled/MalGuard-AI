from __future__ import annotations

from pathlib import Path

from malguard.analyzers.apk.analyzer import APKAnalyzer
from malguard.analyzers.archive.analyzer import ArchiveAnalyzer
from malguard.analyzers.base import BaseAnalyzer
from malguard.analyzers.elf.combined_analyzer import ELFCombinedAnalyzer
from malguard.analyzers.legacy_office.analyzer import LegacyOfficeAnalyzer
from malguard.analyzers.macho.analyzer import MachOAnalyzer
from malguard.analyzers.msi.analyzer import MSIAnalyzer
from malguard.analyzers.odf.analyzer import ODFAnalyzer
from malguard.analyzers.ooxml.analyzer import OOXMLAnalyzer
from malguard.analyzers.pdf.analyzer import PDFAnalyzer
from malguard.analyzers.pe.analyzer import PEAnalyzer
from malguard.analyzers.rtf.analyzer import RTFAnalyzer
from malguard.analyzers.script.analyzer import ScriptAnalyzer
from malguard.common.constants import FileType
from malguard.common.types import AnalysisResult, ValidationResult
from malguard.core.exceptions import FileTypeNotSupported


class AnalyzerRouter:
    def __init__(self) -> None:
        self._analyzers: dict[str, BaseAnalyzer] = {
            FileType.PE.value: PEAnalyzer(),
            FileType.APK.value: APKAnalyzer(),
            FileType.PDF.value: PDFAnalyzer(),
            FileType.SCRIPT.value: ScriptAnalyzer(),
            FileType.ARCHIVE.value: ArchiveAnalyzer(),
            FileType.ODF.value: ODFAnalyzer(),
            FileType.RTF.value: RTFAnalyzer(),
            FileType.OOXML.value: OOXMLAnalyzer(),
            FileType.LEGACY_OFFICE.value: LegacyOfficeAnalyzer(),
            FileType.ELF.value: ELFCombinedAnalyzer(),
            FileType.MSI.value: MSIAnalyzer(),
            FileType.MACHO.value: MachOAnalyzer(),
        }

    def get_analyzer(self, file_type: str) -> BaseAnalyzer:
        analyzer = self._analyzers.get(file_type)
        if analyzer is None:
            raise FileTypeNotSupported(file_type)
        return analyzer

    def analyze(self, file_path: Path, validation: ValidationResult) -> AnalysisResult:
        analyzer = self.get_analyzer(validation.file_type)
        return analyzer.analyze(file_path)


analyzer_router = AnalyzerRouter()
