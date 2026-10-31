from __future__ import annotations

from pathlib import Path

from malguard.analyzers.base import BaseAnalyzer
from malguard.analyzers.elf.analyzer import ELFAnalyzer
from malguard.analyzers.elf.ember_analyzer import ELFEmberAnalyzer, extract_ember_elf_features
from malguard.common.constants import ELF_EXTENSIONS
from malguard.common.types import FeatureVector, ValidationResult
from malguard.core.file_type_detector import file_type_detector
from malguard.ml.ember_elf_features import detect_elf
from malguard.security.limits import get_max_size_for_analyzer


class ELFCombinedAnalyzer(BaseAnalyzer):
    """Linux ELF binaries: combined structural + EMBER2024 feature extraction.

    Produces:
    - Structural features (for risk engine static indicators)
    - EMBER2024 features (for ML model)
    """

    file_type = "elf"
    supported_extensions = ELF_EXTENSIONS
    max_file_size = get_max_size_for_analyzer("elf")

    def __init__(self) -> None:
        self._structural = ELFAnalyzer()
        self._ember = ELFEmberAnalyzer()

    def validate(self, file_path: Path) -> ValidationResult:
        return file_type_detector.detect(file_path)

    def extract_features(
        self,
        file_path: Path,
        *,
        defaults_out: set[str] | None = None,
        contract_defaults_out: set[str] | None = None,
    ) -> FeatureVector:
        # Read file once
        with open(file_path, "rb") as f:
            data = f.read()

        if not detect_elf(data):
            raise ValueError("not a valid ELF file")

        # Extract structural features (for risk engine)
        structural_features = self._structural.extract_features(
            file_path,
            defaults_out=defaults_out,
            contract_defaults_out=contract_defaults_out,
        )

        # Extract EMBER features (for ML model)
        ember_features = extract_ember_elf_features(data)

        # Combine: structural features take precedence for risk engine,
        # EMBER features for ML model. Prefix EMBER features to avoid collisions.
        combined = dict(structural_features)
        combined.update(ember_features)

        return combined
