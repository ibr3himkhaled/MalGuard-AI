from __future__ import annotations

from pathlib import Path

from malguard.analyzers.base import BaseAnalyzer
from malguard.analyzers.msi.features import extract_msi_features
from malguard.common.constants import MSI_EXTENSIONS
from malguard.common.types import FeatureVector, ValidationResult
from malguard.core.file_type_detector import file_type_detector
from malguard.security.limits import get_max_size_for_analyzer


class MSIAnalyzer(BaseAnalyzer):
    """Windows Installer packages are analysed statically, nothing else.

    What this analyzer does is bounded directory inspection: the project's
    single CFB parser lists the database's stream names over the shared
    analysis window, and identity requires multiple structural indicators
    (system streams plus a table stream, or the name-mangled layout, or two
    known tables backed by the SummaryInformation property set). It never
    installs, executes, launches ``msiexec`` or the Windows Installer
    service, never runs a Custom Action, never reads a stream body, never
    extracts or decompresses a cabinet, and never touches a model: no MSI
    model is registered or active, the compatibility matrix refuses the
    type, inference is withheld, and the verdict stays ``inconclusive``.
    """

    file_type = "msi"
    supported_extensions = MSI_EXTENSIONS
    max_file_size = get_max_size_for_analyzer("msi")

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
        # MSI features include nested structures (lists/dicts) for static analysis;
        # they are not used by ML models. Cast to satisfy FeatureVector type.
        return extract_msi_features(file_path)  # type: ignore[return-value]
