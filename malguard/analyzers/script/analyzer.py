from __future__ import annotations

from pathlib import Path

from malguard.analyzers.base import BaseAnalyzer
from malguard.analyzers.script.features import extract_script_features
from malguard.common.constants import SCRIPT_EXTENSIONS
from malguard.common.types import FeatureVector, ValidationResult
from malguard.core.file_type_detector import file_type_detector
from malguard.security.limits import get_max_size_for_analyzer


class ScriptAnalyzer(BaseAnalyzer):
    """Scripts were never part of the universal model's training population.

    No EMBER2024 features are extracted here on purpose: the compatibility
    matrix refuses the ``script`` file type, so producing model-shaped
    features could only ever produce a fabricated model verdict.
    """

    file_type = "script"
    supported_extensions = SCRIPT_EXTENSIONS
    max_file_size = get_max_size_for_analyzer("script")

    def validate(self, file_path: Path) -> ValidationResult:
        return file_type_detector.detect(file_path)

    def extract_features(self, file_path: Path) -> FeatureVector:
        return extract_script_features(file_path)
