from __future__ import annotations

from pathlib import Path

from malguard.analyzers.archive.features import extract_archive_features
from malguard.analyzers.base import BaseAnalyzer
from malguard.common.constants import ARCHIVE_EXTENSIONS
from malguard.common.types import FeatureVector, ValidationResult
from malguard.core.file_type_detector import file_type_detector
from malguard.security.limits import get_max_size_for_analyzer


class ArchiveAnalyzer(BaseAnalyzer):
    """Archives are not part of the universal model's training population.

    EMBER2024's ``ELF`` rows describe executable images, not containers, so a
    zip/rar/7z file is never handed to the universal model.
    """

    file_type = "archive"
    supported_extensions = ARCHIVE_EXTENSIONS
    max_file_size = get_max_size_for_analyzer("archive")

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
        return extract_archive_features(file_path)
