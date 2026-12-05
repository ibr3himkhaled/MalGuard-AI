from __future__ import annotations

from pathlib import Path

from malguard.analyzers.base import BaseAnalyzer
from malguard.analyzers.deobfuscation import run_static_deobfuscation
from malguard.analyzers.ooxml.features import extract_ooxml_features
from malguard.common.constants import OOXML_EXTENSIONS
from malguard.common.types import AnalysisResult, FeatureVector, ValidationResult
from malguard.core.file_type_detector import file_type_detector
from malguard.security.limits import get_max_size_for_analyzer


class OOXMLAnalyzer(BaseAnalyzer):
    """Office Open XML packages are analysed statically, nothing else.

    This analyzer measures every ``ooxml`` package -- Word, Excel and
    PowerPoint alike. Production serving is gated one level up: the executor
    sniffs each package's own PresentationML declaration and scores only
    PowerPoint OOXML with the dedicated ``powerpoint_ooxml`` model, while
    Word and Excel OOXML packages stay withheld, so their verdict remains
    ``inconclusive`` and only these measured observations are attached. What
    this analyzer produces is the opposite of a fabricated probability --
    measured, bounded observations of the package structure, with macros,
    embedded objects and ActiveX parts counted and never opened, parsed or
    executed.
    """

    file_type = "ooxml"
    supported_extensions = OOXML_EXTENSIONS
    max_file_size = get_max_size_for_analyzer("ooxml")

    def validate(self, file_path: Path) -> ValidationResult:
        return file_type_detector.detect(file_path)

    def extract_features(
        self,
        file_path: Path,
        *,
        defaults_out: set[str] | None = None,
        contract_defaults_out: set[str] | None = None,
    ) -> FeatureVector:
        # No universal/contract layer: provenance stays uncaptured here, so
        # the worker must treat these names' origins as unknown (M13 WS-C).
        return extract_ooxml_features(file_path)

    def analyze(self, file_path: Path) -> AnalysisResult:
        result = super().analyze(file_path)
        deob = run_static_deobfuscation(file_path, file_type=self.file_type)
        if isinstance(deob, dict):
            result.deobfuscation = deob
            result.analysis_evidence = {"deobfuscation": deob}
        return result
