from __future__ import annotations

from pathlib import Path

from malguard.analyzers.base import BaseAnalyzer
from malguard.analyzers.pe.features import extract_pe_features
from malguard.analyzers.pe.validator import validate_pe
from malguard.common.constants import PE_EXTENSIONS
from malguard.common.types import FeatureVector, ValidationResult
from malguard.ml.universal_features import extract_universal_features_from_path
from malguard.security.limits import get_max_size_for_analyzer


class PEAnalyzer(BaseAnalyzer):
    file_type = "pe"
    supported_extensions = PE_EXTENSIONS
    max_file_size = get_max_size_for_analyzer("pe")

    def validate(self, file_path: Path) -> ValidationResult:
        return validate_pe(file_path)

    def extract_features(self, file_path: Path) -> FeatureVector:
        """Static PE features plus the EMBER2024 features the model expects.

        The universal (EMBER2024) keys win on collision so that the vector the
        model reads is produced by the same extractor it was trained with.
        """
        static = extract_pe_features(file_path)
        universal = extract_universal_features_from_path(file_path)
        return {**static, **universal}
