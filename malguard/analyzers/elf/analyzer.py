from __future__ import annotations

from pathlib import Path

from malguard.analyzers.base import BaseAnalyzer
from malguard.analyzers.elf.features import extract_elf_features
from malguard.common.constants import ELF_EXTENSIONS
from malguard.common.types import FeatureVector, ValidationResult
from malguard.core.file_type_detector import file_type_detector
from malguard.security.limits import get_max_size_for_analyzer


class ELFAnalyzer(BaseAnalyzer):
    """Linux ELF binaries are analysed statically, nothing else.

    What this analyzer does is bounded structural reading: header validation
    beyond the four magic bytes, program and section header tables within
    explicit caps, dynamic-linking tags with bounds-checked string tables, and
    a capped string scan of the shared analysis window. It never executes,
    loads, links, emulates, disassembles or unpacks an upload, and it never
    touches an experimental ELF model: no ELF model is registered or active,
    the compatibility matrix refuses the type, inference is withheld, and the
    verdict stays ``inconclusive``.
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
        # No universal/contract layer: provenance stays uncaptured here, so
        # the worker must treat these names' origins as unknown (M13 WS-C).
        return extract_elf_features(file_path)
