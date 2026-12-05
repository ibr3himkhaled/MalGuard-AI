from __future__ import annotations

from pathlib import Path

from malguard.analyzers.base import BaseAnalyzer
from malguard.analyzers.deobfuscation import run_static_deobfuscation
from malguard.analyzers.legacy_office.features import extract_legacy_office_features
from malguard.common.constants import LEGACY_OFFICE_EXTENSIONS
from malguard.common.types import AnalysisResult, FeatureVector, ValidationResult
from malguard.core.file_type_detector import file_type_detector
from malguard.security.limits import get_max_size_for_analyzer


class LegacyOfficeAnalyzer(BaseAnalyzer):
    """Legacy Office documents (OLE/CFB) are analysed statically, nothing else.

    The ``legacy_office`` family was never part of the universal model's
    training population and no Office model is active: the compatibility
    matrix refuses the type, so inference is withheld and the verdict stays
    ``inconclusive``. What this analyzer produces is measured, bounded
    observations of the compound file's directory -- VBA storage names,
    embedded-object storages, subtype evidence -- counted by name and never
    opened, parsed deeper, or executed.
    """

    file_type = "legacy_office"
    supported_extensions = LEGACY_OFFICE_EXTENSIONS
    max_file_size = get_max_size_for_analyzer("legacy_office")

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
        return extract_legacy_office_features(file_path)

    def analyze(self, file_path: Path) -> AnalysisResult:
        result = super().analyze(file_path)
        deob = run_static_deobfuscation(file_path, file_type=self.file_type)
        if isinstance(deob, dict):
            result.deobfuscation = deob
            result.analysis_evidence = {"deobfuscation": deob}
        return result
