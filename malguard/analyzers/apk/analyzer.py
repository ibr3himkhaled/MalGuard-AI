from __future__ import annotations

from pathlib import Path

from malguard.analyzers.apk.features import extract_apk_features
from malguard.analyzers.base import BaseAnalyzer
from malguard.common.constants import APK_EXTENSIONS
from malguard.common.types import FeatureVector, ValidationResult
from malguard.core.file_type_detector import file_type_detector
from malguard.ml.universal_features import extract_universal_features_complete
from malguard.security.limits import get_max_size_for_analyzer


class APKAnalyzer(BaseAnalyzer):
    file_type = "apk"
    supported_extensions = APK_EXTENSIONS
    max_file_size = get_max_size_for_analyzer("apk")

    def validate(self, file_path: Path) -> ValidationResult:
        return file_type_detector.detect(file_path)

    def extract_features(
        self,
        file_path: Path,
        *,
        defaults_out: set[str] | None = None,
        contract_defaults_out: set[str] | None = None,
    ) -> FeatureVector:
        """Static APK features plus the complete 231-feature EMBER2024 vector.

        The universal extractor produces all 231 contract features, zero-filling
        the 38 PE-structural features that are legitimately absent for non-PE
        inputs. Those 38 names are recorded in ``contract_defaults_out`` so the
        extraction provenance can distinguish contract zero-fills from extractor
        fallbacks.
        """
        static = extract_apk_features(file_path)
        universal = extract_universal_features_complete(
            file_path,
            defaults_out=defaults_out,
            contract_defaults_out=contract_defaults_out,
        )
        return {**static, **universal}
