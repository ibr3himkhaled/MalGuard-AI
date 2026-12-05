from __future__ import annotations

from pathlib import Path

from malguard.analyzers.base import BaseAnalyzer
from malguard.common.constants import ELF_EXTENSIONS
from malguard.common.types import FeatureVector, ValidationResult
from malguard.core.file_type_detector import file_type_detector
from malguard.ml.ember_elf_features import detect_elf, extract_ember_elf_features
from malguard.security.limits import get_max_size_for_analyzer


class ELFEmberAnalyzer(BaseAnalyzer):
    """Linux ELF binaries analysed using EMBER2024 feature extraction.

    This analyzer uses the EMBER2024 feature extraction pipeline to produce
    the ~619 features expected by the elf_candidate model (formerly
    registered as ember_elf_candidate).
    It never executes, loads, links, emulates, disassembles or unpacks an upload.
    """

    file_type = "elf"
    supported_extensions = ELF_EXTENSIONS
    max_file_size = get_max_size_for_analyzer("elf")

    def validate(self, file_path: Path) -> ValidationResult:
        return file_type_detector.detect(file_path)

    def extract_features(
        self,
        file_path: Path,
        *,
        defaults_out: set[str] | None = None,
        contract_defaults_out: set[str] | None = None,
    ) -> FeatureVector:
        # Read file bytes
        with open(file_path, "rb") as f:
            data = f.read()

        # Verify it's an ELF file
        if not detect_elf(data):
            raise ValueError("not a valid ELF file")

        # Extract EMBER2024 ELF features
        features = extract_ember_elf_features(data)

        return features  # type: ignore[return-value]
