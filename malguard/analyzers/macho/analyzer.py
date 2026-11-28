from __future__ import annotations

from pathlib import Path

from malguard.analyzers.base import BaseAnalyzer
from malguard.analyzers.macho.features import extract_macho_features
from malguard.common.constants import MACHO_EXTENSIONS
from malguard.common.types import AnalysisResult, FeatureVector, ValidationResult
from malguard.core.file_type_detector import file_type_detector
from malguard.security.limits import get_max_size_for_analyzer


class MachOAnalyzer(BaseAnalyzer):
    """Static Mach-O analysis only.

    No execution, loading, linking, emulation, or dynamic inspection. Mach-O is
    not scored by ML unless a dedicated compatible validated model exists.
    """

    file_type = "macho"
    supported_extensions = MACHO_EXTENSIONS
    max_file_size = get_max_size_for_analyzer("macho")

    def validate(self, file_path: Path) -> ValidationResult:
        return file_type_detector.detect(file_path)

    def extract_features(
        self,
        file_path: Path,
        *,
        defaults_out: set[str] | None = None,
        contract_defaults_out: set[str] | None = None,
    ) -> FeatureVector:
        features, _ = extract_macho_features(
            file_path,
            defaults_out=defaults_out,
            contract_defaults_out=contract_defaults_out,
        )
        return features

    def analyze(self, file_path: Path) -> AnalysisResult:
        features, parsed = extract_macho_features(file_path)
        result = super().analyze(file_path)
        result.features = features
        result.features["macho"] = parsed
        result.features["macho_ml_available"] = False
        result.features["macho_ml_reason"] = (
            "No compatible, validated Mach-O ML model is registered; ML prediction withheld."
        )
        result.explanation = self._build_explanation(parsed)
        return result

    @staticmethod
    def _build_explanation(parsed: dict) -> str:
        kind = parsed.get("kind", "unknown")
        slices = parsed.get("analyzed_slices") or []
        archs = ", ".join(sorted({s.get("cpu_type_name", "unknown") for s in slices})) or "unknown"
        malformed = len(parsed.get("malformed_slices", []))
        unsupported = len(parsed.get("unsupported_slices", []))
        parts = [f"Mach-O static analysis ({kind}) completed."]
        parts.append(f"Architectures analyzed: {archs}.")
        if malformed:
            parts.append(f"Malformed/unreadable slices: {malformed}.")
        if unsupported:
            parts.append(f"Unsupported/not-inspected slices: {unsupported}.")
        parts.append("ML prediction withheld: no compatible validated Mach-O model.")
        return " ".join(parts)
