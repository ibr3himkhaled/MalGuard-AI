from __future__ import annotations

from pathlib import Path

from malguard.analyzers.base import BaseAnalyzer
from malguard.analyzers.pdf.features import extract_pdf_features
from malguard.common.constants import PDF_EXTENSIONS
from malguard.common.types import FeatureVector, ValidationResult
from malguard.core.file_type_detector import file_type_detector
from malguard.ml.universal_features import extract_universal_features_complete
from malguard.security.limits import get_max_size_for_analyzer


class PDFAnalyzer(BaseAnalyzer):
    file_type = "pdf"
    supported_extensions = PDF_EXTENSIONS
    max_file_size = get_max_size_for_analyzer("pdf")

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
        """Static PDF features plus the complete 231-feature EMBER2024 vector.

        The universal space is PE-derived: its PE header, section, import,
        export, datadirectory and Authenticode columns describe a Windows image,
        and no PDF can carry them. The universal extractor zero-fills them, and
        for a PDF that zero-fill is not a missing measurement but a column that
        cannot exist -- so the PE-structural names among them are recorded as not
        applicable rather than as policy defaults.

        Recording them as defaults made every fully analysed PDF read "extraction
        partial" with a reason naming ac_num_certs, ac_parse_error, checksum,
        dll_chars, file_align, image_base and machine: true of the contract, false
        of the file. Only the documented PE-structural names are reclassified; any
        other zero-fill stays a genuine default, so a PDF whose extraction really
        did miss something still reads Incomplete.
        """
        static = extract_pdf_features(file_path)
        universal_fills: set[str] = set()
        universal = extract_universal_features_complete(
            file_path,
            defaults_out=defaults_out,
            contract_defaults_out=universal_fills,
            not_applicable_out=not_applicable_out,
            pe_structure_applicable=False,
        )
        if contract_defaults_out is not None:
            contract_defaults_out.update(universal_fills)
        if not_applicable_out is not None:
            from malguard.ml.training_entrypoint import PE_STRUCTURAL_OPTIONAL

            not_applicable_out.update(
                name for name in universal_fills if name in PE_STRUCTURAL_OPTIONAL
            )
        return {**static, **universal}
