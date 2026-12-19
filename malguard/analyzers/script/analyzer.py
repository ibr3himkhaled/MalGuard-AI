from __future__ import annotations

from pathlib import Path

from malguard.analyzers.base import BaseAnalyzer
from malguard.analyzers.deobfuscation import run_static_deobfuscation
from malguard.analyzers.script.features import extract_script_features
from malguard.common.constants import SCRIPT_EXTENSIONS
from malguard.common.types import AnalysisResult, FeatureVector, ValidationResult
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

    def extract_features(
        self,
        file_path: Path,
        *,
        defaults_out: set[str] | None = None,
        contract_defaults_out: set[str] | None = None,
        not_applicable_out: set[str] | None = None,
    ) -> FeatureVector:
        """Extract script features with optional origin collection (M14 WS-C).

        ``defaults_out`` records the names whose values came from the
        extractor's fallback initialization rather than a measurement
        (failure paths, out-of-scan-branch names). The vector itself is
        always the extractor's untouched return value.
        ``contract_defaults_out`` stays ignored: the script layer is not a
        feature contract (the compatibility matrix refuses the type, so no
        contract zero-fill channel exists).
        """
        # No universal/contract layer exists here (M13 WS-C); what this
        # extractor can classify honestly is its own fallback fills.
        return extract_script_features(
            file_path,
            defaults_out=defaults_out,
            not_applicable_out=not_applicable_out,
        )

    def analyze(self, file_path: Path) -> AnalysisResult:
        result = super().analyze(file_path)
        deob = run_static_deobfuscation(file_path, file_type=self.file_type)
        if isinstance(deob, dict):
            result.deobfuscation = deob
            result.analysis_evidence = {"deobfuscation": deob}
        return result
