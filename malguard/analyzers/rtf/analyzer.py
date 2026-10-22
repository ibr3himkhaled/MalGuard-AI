from __future__ import annotations

from pathlib import Path

from malguard.analyzers.base import BaseAnalyzer
from malguard.analyzers.rtf.features import extract_rtf_features
from malguard.common.constants import RTF_EXTENSIONS
from malguard.common.types import FeatureVector, ValidationResult
from malguard.core.file_type_detector import file_type_detector
from malguard.security.limits import get_max_size_for_analyzer


class RTFAnalyzer(BaseAnalyzer):
    """Rich Text Format documents are analysed statically, nothing else.

    ``rtf`` files are plain-text markup with a long history as a malware
    delivery vehicle. What this analyzer does is the opposite of opening one:
    a bounded structural scan of the markup itself --- objects, fields,
    images, binary declarations, URL references --- each recorded as an
    observation by the existing risk-engine conventions. Embedded objects are
    never opened, scripts never run, URLs never resolved, payloads never
    extracted. ``rtf`` was never part of the universal model's training
    population and no RTF model exists: the compatibility matrix refuses the
    type, inference is withheld, and the verdict stays ``inconclusive``.
    """

    file_type = "rtf"
    supported_extensions = RTF_EXTENSIONS
    max_file_size = get_max_size_for_analyzer("rtf")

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
        return extract_rtf_features(file_path)
