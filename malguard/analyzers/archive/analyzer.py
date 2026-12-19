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
    #: Member-inspection record from the last extraction (see extract_features).
    last_inspection: dict = {}
    max_file_size = get_max_size_for_analyzer("archive")

    def validate(self, file_path: Path) -> ValidationResult:
        return file_type_detector.detect(file_path)

    def extract_features(
        self,
        file_path: Path,
        *,
        defaults_out: set[str] | None = None,
        contract_defaults_out: set[str] | None = None,
        not_applicable_out: set[str] | None = None,
    ) -> FeatureVector:
        """Extract archive features with optional origin collection (M14 WS-C).

        ``defaults_out`` records the names whose values came from the
        extractor's fallback initialization rather than from an enumeration
        of the archive (scan-less and truncated-setup paths). The vector
        itself is always the extractor's untouched return value.
        ``contract_defaults_out`` stays ignored: no contract layer exists for
        archives (no model is compatible, so there is no contract zero-fill
        channel to classify).
        """
        record: dict = {}
        features = extract_archive_features(
            file_path,
            defaults_out=defaults_out,
            inspection_out=record,
            not_applicable_out=not_applicable_out,
        )
        # The bounded member-inspection record from this same pass, so the
        # worker never has to walk the archive twice to report it.
        self.last_inspection = record
        return features
