"""Explicit model-to-file-type compatibility matrix.

A model may only be handed file types whose feature distribution it was
trained and validated on. Anything outside that population is refused before
any feature vector is built, so a probability can never be invented for a
format the model has never seen.

The matrix is the single source of truth for routing: the API, the dashboard
and :class:`malguard.ml.inference.InferenceService` all read it from here.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from malguard.common.constants import FileType
from malguard.ml.universal_schema import SCHEMA_VERSION

#: The formats the capability contract and the router name. Re-exported from
#: :mod:`malguard.common.constants` rather than redeclared, so a format can never
#: mean one thing to the router and another to the detector.
FileFormat = FileType

#: Every file type MalGuard's detector can return.
KNOWN_FILE_TYPES: tuple[str, ...] = (
    FileType.PE.value,
    FileType.APK.value,
    FileType.PDF.value,
    FileType.SCRIPT.value,
    FileType.ARCHIVE.value,
    FileType.OOXML.value,
    FileType.LEGACY_OFFICE.value,
    FileType.ELF.value,
    FileType.MSI.value,
    FileType.UNKNOWN.value,
)


@dataclass(frozen=True)
class ModelCompatibility:
    """Which file types a model family is allowed to score."""

    target_analyzer: str
    supported_file_types: tuple[str, ...]
    schema_version: str
    rationale: str

    @property
    def unsupported_file_types(self) -> tuple[str, ...]:
        return tuple(ft for ft in KNOWN_FILE_TYPES if ft not in self.supported_file_types)

    def supports(self, file_type: str) -> bool:
        return file_type in self.supported_file_types

    def refusal_reason(self, file_type: str) -> str:
        return (
            f"model {self.target_analyzer!r} (schema {self.schema_version}) was not "
            f"trained on {file_type!r} files; supported file types: "
            f"{', '.join(self.supported_file_types)}"
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "target_analyzer": self.target_analyzer,
            "schema_version": self.schema_version,
            "supported_file_types": list(self.supported_file_types),
            "unsupported_file_types": list(self.unsupported_file_types),
            "rationale": self.rationale,
        }


UNIVERSAL_RATIONALE = (
    "train_universal.py read EMBER2024 Win32/Win64/.NET and PDF rows through "
    "the byte-level thrember extractor, so pe and pdf map onto that population. "
    "PDF uploads are now served exclusively by the dedicated `pdf` contract "
    "(the dedicated PDF model family integrated in the PDF pipeline separation "
    "task) and are therefore no longer routed here. PE uploads are served "
    "exclusively by the dedicated per-subtype model family (win32_candidate "
    "v0.3.0, win64_candidate v0.3.0, and the dedicated .NET candidate), so this "
    "record no longer declares pe coverage: a pooled six-format figure is not a "
    "per-subtype measurement, and PE routing is subtype-gated in "
    "malguard.ml.pe_routing. APK uploads are served exclusively by "
    "the dedicated `apk` contract (apk_candidate v0.3.0) and are therefore "
    "refused here. `script` was never part of the training set, and an archive "
    "is not an ELF, so neither may be scored. `ooxml` packages, `legacy_office` "
    "compound files are analysed statically "
    "only: no Office model handles those families here. `elf` "
    "uploads are served by the dedicated ELF model family. `msi` packages join "
    "the static-only families the same way: no MSI model is trained, registered "
    "or active, so an MSI database inspection never produces a model verdict."
)

PDF_RATIONALE = (
    "The dedicated PDF model family was trained on the integrated, "
    "leakage-safe PDF-only dataset: EMBER2024 PDF rows (temporal split, "
    "weeks 1-46 train / 47-52 validation / test weeks 1-6, external holdout "
    "weeks 7-12) plus the CIC-Trap4Phish 2025 PDF-only subset (stratified "
    "70/15/15 by unique SHA-256, seed 20261113), SHA-256 deduplicated with "
    "conflicting-label hashes excluded, never relabelled. Features are the "
    "production 231-feature EMBER2024 (thrember) contract (universal schema "
    "1.0.0, id d0382dd831d6348a) produced by the same extraction path used at "
    "PDF inference time, so training and serving features are identical. The "
    "contract only scores PDF uploads; PE, APK and every other family keep "
    "their own records. CIC labels are benchmark/directory-derived (CC BY-NC "
    "4.0, non-commercial) and EMBER labels are provider-derived; neither is "
    "AV-confirmed ground truth, so metrics are not real-world generalization "
    "claims. The frozen threshold recorded in the model sidecar is applied "
    "post-hoc at serving time."
)

ELF_RATIONALE = (
    "elf_candidate (formerly ember_elf_candidate) trained on EMBER2024 ELF rows through the official "
    "EMBER2024 feature extractor (general, histogram, byteentropy, strings). "
    "Only ELF files are supported. Other formats (pe, apk, pdf, script, archive, "
    "ooxml, legacy_office, msi, unknown) are not supported by this "
    "model family. The original experimental ELF candidate (elf_malware_candidate) "
    "remains inactive and is not affected by this compatibility record."
)

WIN64_RATIONALE = (
    "win64_candidate v0.3.0 was trained and evaluated on official EMBER2024 "
    "Win64 rows through the 2,568-column EMBER2024 PE Feature Version 3 "
    "extractor. The contract may only score PE uploads, and only the 'win64' "
    "subtype is validated; Win32 and .NET uploads stay with their own models. "
    "The candidate is experimental and inactive, so this record permits routing "
    "to consider it while activation still gates invocation."
)

APK_RATIONALE = (
    "apk_candidate v0.3.0 was trained and evaluated on LAMDA Android malware dataset "
    "through the official LAMDA-compatible apktool feature extractor (4,561 binary "
    "features, projected to the frozen 4,556-feature v0.3.0 vocabulary). "
    "The contract only scores APK uploads. The candidate is experimental and active, "
    "so this record permits routing to consider it for APK files while "
    "activation gates invocation."
)

SCRIPT_RATIONALE = (
    "powershell_candidate v0.1.0 (formerly script_candidate) was trained and evaluated on the "
    "wwe123/Benign_and_malicious_PowerShell_scripts corpus (30,595 rows, "
    "26,242 after deduplication and label-conflict exclusion) through the "
    "malguard.ml.script_features static lexical extractor (55 features). "
    "Only PowerShell content has training coverage; the candidate is served by "
    "the first-class `powershell` route. Other script languages are detected "
    "by the static analyzer but receive no ML verdict from this candidate. "
    "The `script` record remains for the legacy analyzer family and is not an "
    "automatic-selection route."
)

POWERSHELL_RATIONALE = (
    "powershell_candidate v0.1.0 was trained and evaluated on the "
    "wwe123/Benign_and_malicious_PowerShell_scripts corpus (30,595 rows, "
    "26,242 after deduplication and label-conflict exclusion) through the "
    "malguard.ml.script_features static lexical extractor (55 features, schema "
    "26869606c400d673). The contract scores PowerShell content only: PowerShell "
    "is the only language in the candidate's training population, and the "
    "serving path still gates on content-detected PowerShell. The candidate is "
    "experimental and active, so this record permits routing to consider it; "
    "experimental maturity keeps the effective enforcement mode report-only."
)

LEGACY_OFFICE_RATIONALE = (
    "excel_candidate v0.3.0 (formerly legacy_excel_macro_robust_candidate) was trained and validated on "
    "Govdocs1 legacy Excel (.xls, OLE CFB) data through the static "
    "document-malware extractor (document_malware schema 0.1.0, id "
    "21ea8c11811f05a1; the artifact consumes FEATURE_NAMES[:88]). The contract "
    "may only score legacy_office uploads, and only the .xls extension is "
    "routed to it: .doc and .ppt are .xls-model out-of-population formats and "
    "are refused by the routing branch, staying statically analysed only. "
    "Validation selection used validation data only (validation MCC 0.9846); "
    "the macro holdout evaluation (141/4,218 = 3.34%) was measured against "
    "provisional benign-candidate labels, not independently confirmed benign "
    "ground truth. Legacy Word AI remains inactive and is unaffected."
)

LEGACY_WORD_RATIONALE = (
    "word_candidate v0.3.0 (formerly legacy_word_macro_robust_candidate) was trained and validated on "
    "Govdocs1/CIC legacy Word data through the static document-malware "
    "extractor (document_malware schema 0.1.0, id 21ea8c11811f05a1; the "
    "artifact consumes FEATURE_NAMES[:88]). The model's benign training "
    "population is exclusively legacy .doc (OLE CFB), so the contract may only "
    "score legacy_office uploads, and only the .doc extension is routed to it: "
    ".docx/.docm are outside the validated benign population and stay on their "
    "existing static-analysis paths. Validation selection used validation data "
    "only (validation MCC 1.0); test data had already been inspected during "
    "repair_v2, so test metrics are not blind external validation, and the "
    "benign macro-bearing Word population is limited. Word macro robustness "
    "and broad real-world generalization are not established. The legacy "
    "Excel model (excel_candidate v0.3.0, analyzer "
    "'legacy_office') remains active and is a separate registry identity."
)

LEGACY_POWERPOINT_RATIONALE = (
    "ppt_candidate v0.1.0 was trained and evaluated on the consolidated "
    "PowerPoint corpus (MalwareBazaar confirmed-malware .ppt/.pps/.ppa "
    "samples, DikeDataset OLE PowerPoint-classified samples, LC Labs dot-gov "
    "public-domain benign .ppt) through the dedicated static PowerPoint "
    "extractor (PPT schema 0.1.0, id d0d9715316cf790d, 45 features). The "
    "contract may only score legacy_office uploads, and only the .ppt family "
    "extensions (.ppt/.pps/.ppa/.ppam/.pot) are routed to it: .xls and .doc "
    "stay with their own legacy models. Threshold and validation metrics were "
    "selected on validation data only; the held-out test split was read once. "
    "OOXML PowerPoint is a separate contract (powerpoint_ooxml)."
)

POWERPOINT_OOXML_RATIONALE = (
    "pptx_candidate v0.1.0 was trained and evaluated on the consolidated "
    "PowerPoint corpus (MalwareBazaar confirmed-malware .pptx samples, "
    "Zenodo10K CC BY 4.0 benign presentations, LC Labs dot-gov benign .pptx) "
    "through the dedicated static PowerPoint OOXML extractor (PPTX schema "
    "0.1.0, id 7edb422edbc004b5, 54 features). The contract may only score "
    "ooxml uploads whose package itself declares PresentationML; Word and "
    "Excel OOXML packages have their own dedicated contracts (docx_ooxml, "
    "docm_ooxml, xlsx_ooxml, xlsm_ooxml) and are never scored here. Threshold "
    "and validation metrics were selected on validation data only; the "
    "held-out test split was read once. Legacy OLE PowerPoint is a separate "
    "contract (legacy_powerpoint)."
)

DOCX_OOXML_RATIONALE = (
    "docx_candidate v0.1.0 was trained on the local dedicated DOCX corpus "
    "(11,276 benign / 56 high-confidence malicious structurally-DOCX packages) "
    "through a 43-feature WordprocessingML contract whose names are prefixed "
    "docx_. Only packages whose own [Content_Types].xml and part layout resolve "
    "to a macro-free WordprocessingML main part are scored; the .docx extension "
    "alone never selects this contract. Legacy .doc files stay on the "
    "legacy_word route, and DOCM/XLSX/XLSM/PPTX packages are refused before a "
    "vector is built. Weak-support activation policy: report-only until the "
    "held-out benign/malicious evidence floors are met."
)

DOCM_OOXML_RATIONALE = (
    "docm_candidate v0.1.0 was trained on the local dedicated DOCM corpus "
    "(3 benign / 326 high-confidence malicious macro-enabled Word packages) "
    "through a 43-feature WordprocessingML contract whose names are prefixed "
    "docm_. Only packages whose structure declares macro-enabled "
    "WordprocessingML are scored; a .docm extension on a macro-free package is "
    "routed to the DOCX contract by structure, not by extension. The benign "
    "support is too small to estimate false positives, so the candidate is "
    "active in report-only mode: scores and would-be verdicts are recorded, "
    "nothing is enforced."
)

XLSX_OOXML_RATIONALE = (
    "xlsx_candidate v0.1.0 was trained on the local dedicated XLSX corpus "
    "(11,349 benign / 266 high-confidence malicious structurally-XLSX "
    "workbooks) through a 44-feature SpreadsheetML contract whose names are "
    "prefixed xlsx_. Only macro-free SpreadsheetML packages are scored; "
    "macro-bearing or XLM-macro-sheet workbooks are routed to the XLSM "
    "contract by structure. Legacy .xls files stay on the legacy_office route."
)

XLSM_OOXML_RATIONALE = (
    "xlsm_candidate v0.1.0 was trained on the local dedicated XLSM corpus "
    "(20 benign / 489 high-confidence malicious macro-enabled workbooks) "
    "through a 44-feature SpreadsheetML contract whose names are prefixed "
    "xlsm_. Both VBA projects and XLM macro sheets count as macro evidence, so "
    "an XLM-only .xlsx-named workbook is routed here rather than to XLSX. The "
    "benign support is too small to estimate false positives, so the candidate "
    "is active in report-only mode: scores and would-be verdicts are recorded, "
    "nothing is enforced."
)

MSI_RATIONALE = (
    "msi_candidate v0.1.0 was trained on a local dedicated MSI corpus "
    "through a dedicated Windows Installer database feature contract whose "
    "names are prefixed msi_. The contract may only score msi uploads whose "
    "package structure is confirmed as a genuine MSI database by the MSI "
    "analyzer (malguard.analyzers.msi). The .msi extension alone never "
    "selects this contract; PE, legacy Office and every other format stay "
    "with their own routes. The candidate is active in report-only mode: "
    "scores and shadow verdicts are recorded, nothing is enforced."
)

# ---------------------------------------------------------------------------
# Archive-format rationale strings. Each archive format is a distinct
# population with its own dedicated candidate, schema, and serving route.
# No generic archive_candidate exists; no model is shared between formats.
# ---------------------------------------------------------------------------
ZIP_RATIONALE = (
    "zip_candidate is a dedicated ZIP-format ML candidate scored through the "
    "zip_* feature contract. Structural identification uses PK magic bytes, "
    "never the extension alone. Central-directory metadata is read in a "
    "bounded walk; member contents are never extracted and nothing is "
    "executed. The candidate is active in report-only mode: scores and "
    "shadow verdicts are recorded, nothing is enforced."
)

RAR_RATIONALE = (
    "rar_candidate is a dedicated RAR-format ML candidate scored through the "
    "rar_* feature contract. Structural identification uses Rar! magic bytes, "
    "never the extension alone. Header metadata is read in a bounded walk; "
    "member contents are never extracted and nothing is executed. The "
    "candidate is active in report-only mode: scores and shadow verdicts are "
    "recorded, nothing is enforced."
)

SEVENZIP_RATIONALE = (
    "sevenzip_candidate is a dedicated 7-Zip-format ML candidate scored "
    "through the sevenzip_* feature contract. Structural identification uses "
    "7z magic bytes, never the extension alone. Header metadata is read in a "
    "bounded walk; member contents are never extracted and nothing is "
    "executed. The candidate is active in report-only mode: scores and "
    "shadow verdicts are recorded, nothing is enforced."
)

TAR_RATIONALE = (
    "tar_candidate is a dedicated TAR-format ML candidate scored through the "
    "tar_* feature contract. Structural identification uses the ustar magic "
    "at offset 257, never the extension alone. Header metadata is read in a "
    "bounded walk; member contents are never extracted and nothing is "
    "executed. The candidate is active in report-only mode: scores and "
    "shadow verdicts are recorded, nothing is enforced."
)

GZIP_RATIONALE = (
    "gzip_candidate is a dedicated GZIP-format ML candidate scored through "
    "the gzip_* feature contract. Structural identification uses the 1f 8b "
    "magic bytes, never the extension alone. Header flags, CRC32 and ISIZE "
    "are read in a bounded walk; the inner stream is only peeked at to detect "
    "whether it is a TAR (.tar.gz outer container). Nothing is extracted or "
    "executed. The candidate is active in report-only mode: scores and shadow "
    "verdicts are recorded, nothing is enforced."
)


MODEL_COMPATIBILITY: dict[str, ModelCompatibility] = {
    "universal": ModelCompatibility(
        target_analyzer="universal",
        # Retired from PE production (PE model separation task): PE is answered
        # by the dedicated per-subtype model family, so this record declares no
        # supported file types. The record itself is kept so the compatibility
        # matrix still covers the universal contract honestly.
        supported_file_types=(),
        schema_version=SCHEMA_VERSION,
        rationale=UNIVERSAL_RATIONALE,
    ),
    "pdf": ModelCompatibility(
        target_analyzer="pdf",
        supported_file_types=(
            FileType.PDF.value,
        ),
        schema_version=SCHEMA_VERSION,
        rationale=PDF_RATIONALE,
    ),
    "apk": ModelCompatibility(
        target_analyzer="apk",
        supported_file_types=(
            FileType.APK.value,
        ),
        schema_version="1.0.0",
        rationale=APK_RATIONALE,
    ),
    "elf": ModelCompatibility(
        target_analyzer="elf",
        supported_file_types=(
            FileType.ELF.value,
        ),
        schema_version="0.2.0",
        rationale=ELF_RATIONALE,
    ),
    "win64": ModelCompatibility(
        target_analyzer="win64",
        supported_file_types=(
            FileType.PE.value,
        ),
        schema_version="3.0.0",
        rationale=WIN64_RATIONALE,
    ),
    "script": ModelCompatibility(
        target_analyzer="script",
        supported_file_types=(
            FileType.SCRIPT.value,
        ),
        schema_version="0.1.0",
        rationale=SCRIPT_RATIONALE,
    ),
    "powershell": ModelCompatibility(
        target_analyzer="powershell",
        supported_file_types=(
            FileType.SCRIPT.value,
        ),
        schema_version="0.1.0",
        rationale=POWERSHELL_RATIONALE,
    ),
    "legacy_office": ModelCompatibility(
        target_analyzer="legacy_office",
        supported_file_types=(
            FileType.LEGACY_OFFICE.value,
        ),
        schema_version="0.1.0",
        rationale=LEGACY_OFFICE_RATIONALE,
    ),
    "legacy_word": ModelCompatibility(
        target_analyzer="legacy_word",
        supported_file_types=(
            FileType.LEGACY_OFFICE.value,
        ),
        schema_version="0.1.0",
        rationale=LEGACY_WORD_RATIONALE,
    ),
    "legacy_powerpoint": ModelCompatibility(
        target_analyzer="legacy_powerpoint",
        supported_file_types=(
            FileType.LEGACY_OFFICE.value,
        ),
        schema_version="0.1.0",
        rationale=LEGACY_POWERPOINT_RATIONALE,
    ),
    "powerpoint_ooxml": ModelCompatibility(
        target_analyzer="powerpoint_ooxml",
        supported_file_types=(
            FileType.OOXML.value,
        ),
        schema_version="0.1.0",
        rationale=POWERPOINT_OOXML_RATIONALE,
    ),
    # Dedicated Word/Excel OOXML contracts. Each may be handed only ``ooxml``
    # uploads, and the executor further narrows the request to the package's
    # structural subtype before any of them is called. The compatibility record
    # is a format-level permission, not permission for every OOXML subtype: the
    # subtype decision is enforced in the routing layer and in the executor.
    "docx_ooxml": ModelCompatibility(
        target_analyzer="docx_ooxml",
        supported_file_types=(
            FileType.OOXML.value,
        ),
        schema_version="0.1.0",
        rationale=DOCX_OOXML_RATIONALE,
    ),
    "docm_ooxml": ModelCompatibility(
        target_analyzer="docm_ooxml",
        supported_file_types=(
            FileType.OOXML.value,
        ),
        schema_version="0.1.0",
        rationale=DOCM_OOXML_RATIONALE,
    ),
    "xlsx_ooxml": ModelCompatibility(
        target_analyzer="xlsx_ooxml",
        supported_file_types=(
            FileType.OOXML.value,
        ),
        schema_version="0.1.0",
        rationale=XLSX_OOXML_RATIONALE,
    ),
    "xlsm_ooxml": ModelCompatibility(
        target_analyzer="xlsm_ooxml",
        supported_file_types=(
            FileType.OOXML.value,
        ),
        schema_version="0.1.0",
        rationale=XLSM_OOXML_RATIONALE,
    ),
    "msi": ModelCompatibility(
        target_analyzer="msi",
        supported_file_types=(
            FileType.MSI.value,
        ),
        schema_version="1.0.0",
        rationale=MSI_RATIONALE,
    ),
    "zip": ModelCompatibility(
        target_analyzer="zip",
        supported_file_types=(
            FileType.ARCHIVE.value,
        ),
        schema_version="1.0.0",
        rationale=ZIP_RATIONALE,
    ),
    "rar": ModelCompatibility(
        target_analyzer="rar",
        supported_file_types=(
            FileType.ARCHIVE.value,
        ),
        schema_version="1.0.0",
        rationale=RAR_RATIONALE,
    ),
    "sevenzip": ModelCompatibility(
        target_analyzer="sevenzip",
        supported_file_types=(
            FileType.ARCHIVE.value,
        ),
        schema_version="1.0.0",
        rationale=SEVENZIP_RATIONALE,
    ),
    "tar": ModelCompatibility(
        target_analyzer="tar",
        supported_file_types=(
            FileType.ARCHIVE.value,
        ),
        schema_version="1.0.0",
        rationale=TAR_RATIONALE,
    ),
    "gzip": ModelCompatibility(
        target_analyzer="gzip",
        supported_file_types=(
            FileType.ARCHIVE.value,
        ),
        schema_version="1.0.0",
        rationale=GZIP_RATIONALE,
    ),
}


def get_compatibility(target_analyzer: str) -> ModelCompatibility | None:
    """Return the compatibility record for ``target_analyzer``, if any."""
    return MODEL_COMPATIBILITY.get(target_analyzer)


def permitted_formats(target_analyzer: str) -> tuple[str, ...]:
    """Formats ``target_analyzer``'s contract is permitted to score.

    The single accessor the capability contract reads, so there is exactly one
    statement of "which formats may this contract serve" and no second copy to
    drift. Returns the empty tuple for an unknown contract, which the capability
    layer maps to *no* permitted formats -- an unlabelled contract serves nothing
    rather than everything.
    """
    record = MODEL_COMPATIBILITY.get(target_analyzer)
    return record.supported_file_types if record else ()


def is_supported(target_analyzer: str, file_type: str) -> bool:
    record = MODEL_COMPATIBILITY.get(target_analyzer)
    return bool(record and record.supports(file_type))


def compatibility_matrix() -> list[dict[str, Any]]:
    """Full matrix, including explicit per-file-type verdicts."""
    rows: list[dict[str, Any]] = []
    for record in MODEL_COMPATIBILITY.values():
        row = record.as_dict()
        row["file_types"] = {
            file_type: ("supported" if record.supports(file_type) else "unsupported")
            for file_type in KNOWN_FILE_TYPES
        }
        rows.append(row)
    return rows
