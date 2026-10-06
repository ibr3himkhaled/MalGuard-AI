"""Versioned feature-schema contract for document-format type classification.

This is a *dedicated* schema for documents. It deliberately reuses neither the
231-key PE/APK contract nor the script contract: document formats are containers
first -- OLE compound files, ZIP-based Open Packaging Convention packages, PDF
object graphs, RTF token streams -- and their discriminating structure is
containers, signatures, entry lists and embedded-object markers, not imports,
sections or API tables.

The module owns the feature names, their order and the meaning of a value. The
extractor in :mod:`malguard.ml.document_features` produces exactly these keys;
a test asserts the extractor's output is this contract, key for key and in
order.

Bump ``SCHEMA_VERSION`` whenever a feature is added, removed or redefined --
``contract_schema_id`` is order- and content-sensitive, so any such change
produces a new ``schema_id`` and a model trained against the old contract will
refuse the new vector rather than silently score a different meaning.

Malware-label readiness
-----------------------
The classifier this schema feeds answers one question -- *what document format
is this?* -- and never *is it malicious?*. The design keeps the two labels
separate on purpose (``document_type`` and a future ``malicious`` column), so a
document-malware dataset can later train per-format benign/malicious
classifiers without disturbing type accuracy or the type model. That two-label
architecture is described in
docs/ml/DOCUMENT_TYPE_CLASSIFICATION_REPORT.md section 11; nothing in this
sprint trains a malicious/benign classifier.
"""

from __future__ import annotations

from malguard.ml.schema import FeatureSchema

#: Bump when the contract itself changes (new feature, new convention).
SCHEMA_VERSION = "0.1.0"

#: The extractor that produced these values.
EXTRACTOR_NAME = "malguard.ml.document_features.extract_document_features"
#: 0.1.1: changes forced by declared-vs-detected validation on the real
#: NapierOne corpus (feature names and semantics are unchanged, values are not):
#:  - OLE sub-format is decided from the parsed CFB *directory* (the outer
#:    file's own stream names), so DOC/PPT/XLS with embedded spreadsheets --
#:    and plain OLE container/mixed files -- are reported correctly instead of
#:    via byte scans that also see markers from embedded objects (0.1.0
#:    detected real DOC/PPT/XLS as generic OLE, and craft containers as XLS);
#:  - the analysis window widened from 8 MiB to 16 MiB because real producers
#:    place the CFB directory near the end of large files (observed ~14.5 MB);
#:  - OOXML sub-format is decided from the *root* package part
#:    (ppt/presentation.xml, xl/workbook.xml, word/document.xml) rather than any
#:    content-type substring, so a PPTX that embeds a spreadsheet with graph
#:    data is not mistaken for XLSX. Same reason for a contract-id bump: a
#:    model built against 0.1.0 vectors does not speak the 0.1.1 language.
EXTRACTOR_VERSION = "0.1.1"

#: Every model input is a float64.
FEATURE_DTYPE = "float64"

PREPROCESSING = (
    "raw file bytes -> bounded static inspection (signatures, entry lists, "
    "byte statistics, format-specific markers), never rendering, opening, "
    "executing, evaluating or activating any content -> safe_float() coercion "
    "to float64 -> vector assembled in FEATURE_NAMES order"
)

#: The extractor always emits every key. An empty or unreadable input still
#: yields a full vector (all measurements evaluate to 0.0), which means
#: "we measured nothing", not "we failed to look".
MISSING_VALUE_POLICY = (
    "every key in FEATURE_NAMES is always present and finite; an empty or "
    "undecodable input yields 0.0 for every measurement rather than an absent "
    "key, so no downstream code needs a zero-fill path and a missing value can "
    "never be confused with a measured zero"
)

#: Document formats the first candidate is trained to distinguish. Only the
#: types present with enough samples in the selected dataset (NapierOne) are
#: listed; DOCM/XLSM/PPTM/RTF/ODT/ODP are not shipped by that dataset and were
#: excluded rather than fabricated.
DOCUMENT_TYPE_CLASSES: tuple[str, ...] = (
    "doc",
    "docx",
    "ods",
    "oxps",
    "pdf",
    "ppt",
    "pptx",
    "xls",
    "xlsx",
)

#: Numeric class codes used inside the training matrix (docs order above).
CLASS_CODE = {name: i for i, name in enumerate(DOCUMENT_TYPE_CLASSES)}
CODE_CLASS = {i: name for name, i in CLASS_CODE.items()}

#: General byte statistics over the analysis window.
BYTE_STRUCTURE: tuple[str, ...] = (
    "size_bytes_log1p",
    "entropy_full",
    "entropy_head_4096",
    "null_byte_ratio",
    "printable_ratio",
    "high_byte_ratio",
    "alpha_ratio",
    "digit_ratio",
    "whitespace_ratio",
    "mean_byte",
)

#: Top-level container signatures and ZIP/OPC entry-list statistics.
CONTAINER_STRUCTURE: tuple[str, ...] = (
    "has_zip_magic",
    "has_ole_magic",
    "has_pdf_magic",
    "has_rtf_magic",
    "zip_entries_count_log1p",
    "zip_directory_entries_log1p",
    "zip_file_entries_log1p",
    "zip_compressed_bytes_log1p",
    "zip_uncompressed_bytes_log1p",
    "zip_mean_compression_ratio",
    "zip_mimetype_entry_present",
    "zip_content_types_present",
    "zip_rels_present",
    "zip_docprops_present",
    "zip_xml_entry_count_log1p",
    "zip_media_entry_count_log1p",
    "zip_embedded_object_count_log1p",
    "zip_vba_project_present",
)

#: OLE compound-file structural indicators (stream-name markers found in the
#: raw bytes; the OLE directory is read by signature scan only, never mounted).
OLE_STRUCTURE: tuple[str, ...] = (
    "ole_worddocument_marker",
    "ole_workbook_marker",
    "ole_powerpoint_marker",
    "ole_summaryinfo_marker",
    "ole_docsummaryinfo_marker",
    "ole_vba_marker",
)

#: PDF-specific structural indicators.
PDF_STRUCTURE: tuple[str, ...] = (
    "pdf_version_minor",
    "pdf_object_count_log1p",
    "pdf_stream_count_log1p",
    "pdf_endstream_count_log1p",
    "pdf_xref_count_log1p",
    "pdf_trailer_count_log1p",
    "pdf_javascript_marker",
    "pdf_embedded_file_marker",
    "pdf_openaction_marker",
    "pdf_encrypt_marker",
    "pdf_metadata_marker",
)

#: Format-specific structural assertions (OPC content-type markers, ODF
#: mimetype, macro indicators) -- the strongest *structural* discriminators.
FORMAT_SPECIFIC: tuple[str, ...] = (
    "xml_declaration_present",
    "ooxml_word_marker",
    "ooxml_sheet_marker",
    "ooxml_presentation_marker",
    "openxps_marker",
    "odf_spreadsheet_mimetype",
    "macro_vba_present_anywhere",
    "ole_encrypted_package_marker",
)

#: The complete contract, in vector order.
FEATURE_NAMES: tuple[str, ...] = (
    BYTE_STRUCTURE
    + CONTAINER_STRUCTURE
    + OLE_STRUCTURE
    + PDF_STRUCTURE
    + FORMAT_SPECIFIC
)

#: Every feature is a measurement, so all of them must be supplied.
REQUIRED_KEYS: frozenset[str] = frozenset(FEATURE_NAMES)

#: Models this contract was written against.
COMPATIBLE_MODELS: tuple[str, ...] = (
    "xgboost:3.0",
    "lightgbm:4.0",
    "random_forest:1.0",
)

DOCUMENT_SCHEMA = FeatureSchema(
    schema_version=SCHEMA_VERSION,
    label=f"document_static_{SCHEMA_VERSION}",
    feature_names=FEATURE_NAMES,
    required_keys=REQUIRED_KEYS,
    optional_keys=frozenset(),
    dtype=FEATURE_DTYPE,
    extractor=EXTRACTOR_NAME,
    extractor_version=EXTRACTOR_VERSION,
    preprocessing=PREPROCESSING,
    missing_value_policy=MISSING_VALUE_POLICY,
    compatible_models=COMPATIBLE_MODELS,
)

#: Short order-sensitive contract id, as written into every artifact sidecar.
SCHEMA_ID = DOCUMENT_SCHEMA.schema_id

#: Feature count the contract pins; a model claiming this schema must consume
#: exactly this many inputs.
FEATURE_COUNT = len(FEATURE_NAMES)
