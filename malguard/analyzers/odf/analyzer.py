from __future__ import annotations

from pathlib import Path

from malguard.analyzers.base import BaseAnalyzer
from malguard.analyzers.odf.features import extract_odf_features
from malguard.common.constants import ODF_EXTENSIONS
from malguard.common.types import FeatureVector, ValidationResult
from malguard.core.file_type_detector import file_type_detector
from malguard.security.limits import get_max_size_for_analyzer


class ODFAnalyzer(BaseAnalyzer):
    """OpenDocument packages are analysed statically, nothing else.

    The ``odf`` family was never part of the universal model's training
    population and no ODF model exists (trained, registered or active). The
    compatibility matrix refuses the type, inference is withheld and the
    verdict stays ``inconclusive``. What this analyzer produces is measured,
    bounded observation of the package: its declared mimetype, scripts,
    Basic libraries, event listeners, embedded objects, pictures and external
    references -- every one counted, none ever opened.
    """

    file_type = "odf"
    supported_extensions = ODF_EXTENSIONS
    max_file_size = get_max_size_for_analyzer("odf")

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
        return extract_odf_features(file_path)
