"""Dedicated feature contracts for the four Word/Excel OOXML candidates.

Why four schemas and not one
----------------------------
The OOXML container is shared, but the *population* is not. A DOCX file and an
XLSM workbook have different canonical parts, different macro mechanisms (VBA in
Word/Excel, XLM macro sheets only in Excel) and different benign construction
practices. A model trained on one must not be handed the other: the scoring
branch resolves the package's structural subtype first, and each subtype has its
own target analyzer, artifact, threshold and feature-name namespace here.

Every feature name is prefixed with its format (``docx_``, ``docm_``,
``xlsx_``, ``xlsm_``). The engine binds a model to a contract by exact feature
names, so a DOCX artifact can never silently bind to the XLSX contract even if a
future extractor bug supplies the wrong vector. The schemas deliberately share
the low-level :func:`malguard.analyzers.ooxml.package.inspect_package` walk --
that is a parser, not a model -- while their contracts remain independent.

Values are always present, always finite, and always float64. The extractor
emits a measured zero for an absent part; it never emits a missing key.
"""

from __future__ import annotations

from malguard.ml.schema import FeatureSchema

#: Version of the shared measurement convention. A change to what a feature
#: means (not merely adding a format) requires a new version and new ids.
SCHEMA_VERSION = "1.0.0"
EXTRACTOR_VERSION = "1.0.0"
FEATURE_DTYPE = "float64"

PREPROCESSING = (
    "path -> bounded OPC central-directory walk (no member executed) -> "
    "name-level part counters and defusedxml relationship parse -> "
    "log1p(count) for unbounded counts -> fixed-order float64 vector"
)
MISSING_VALUE_POLICY = (
    "every key in each contract is always present and finite; an unreadable "
    "package yields measured zeros and package_readable=0, never an absent key"
)

#: Measurements every Word/Excel OOXML candidate receives. These are container
#: facts, not format identity.
BASE_FEATURES: tuple[str, ...] = (
    "package_readable",
    "content_types_present",
    "content_types_readable",
    "root_part_present",
    "entry_count_log1p",
    "file_count_log1p",
    "directory_count",
    "total_uncompressed_log1p",
    "raw_size_log1p",
    "uncompressed_to_raw_log1p_ratio",
    "max_member_compression_ratio",
    "xml_part_count_log1p",
    "relationships_parsed",
    "relationship_count_log1p",
    "external_relationship_count_log1p",
    "embedded_object_count",
    "active_x_count",
    "executable_member_count",
    "encrypted_member_count",
    "unreadable_member_count",
    "unsafe_path_count",
    "xml_parse_warning_count",
    "limits_truncated",
    "theme_part_count",
    "media_part_count_log1p",
    "comments_part_count",
    "custom_xml_part_count",
    "core_props_present",
    "app_props_present",
    "macro_enabled_content_type",
    "has_vba_project",
    "macro_part_count",
    "vba_project_part_count",
    "vba_data_part_count",
)

#: WordprocessingML-specific structure.
WORD_FEATURES: tuple[str, ...] = BASE_FEATURES + (
    "word_part_count_log1p",
    "word_document_xml_present",
    "word_styles_present",
    "word_settings_present",
    "word_font_table_present",
    "word_numbering_present",
    "word_footnotes_present",
    "word_endnotes_present",
    "header_footer_part_count",
)

#: SpreadsheetML-specific structure. XLM macro sheets are counted separately
#: from VBA because an XLSM can be macro-enabled through either mechanism and
#: the runtime's VBA-part counters are blind to XLM-only workbooks.
EXCEL_FEATURES: tuple[str, ...] = BASE_FEATURES + (
    "xl_part_count_log1p",
    "workbook_xml_present",
    "worksheet_part_count_log1p",
    "chartsheet_part_count",
    "macrosheet_part_count",
    "xlm_macro_present",
    "external_link_part_count",
    "pivot_part_count",
    "shared_strings_present",
    "calc_chain_present",
)


def _prefixed(prefix: str, names: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(f"{prefix}_{name}" for name in names)


DOCX_FEATURE_NAMES = _prefixed("docx", WORD_FEATURES)
DOCM_FEATURE_NAMES = _prefixed("docm", WORD_FEATURES)
XLSX_FEATURE_NAMES = _prefixed("xlsx", EXCEL_FEATURES)
XLSM_FEATURE_NAMES = _prefixed("xlsm", EXCEL_FEATURES)


def _schema(
    *,
    label: str,
    names: tuple[str, ...],
    extractor: str,
) -> FeatureSchema:
    return FeatureSchema(
        schema_version=SCHEMA_VERSION,
        label=label,
        feature_names=names,
        required_keys=frozenset(names),
        optional_keys=frozenset(),
        dtype=FEATURE_DTYPE,
        extractor=extractor,
        extractor_version=EXTRACTOR_VERSION,
        preprocessing=PREPROCESSING,
        missing_value_policy=MISSING_VALUE_POLICY,
        compatible_models=(f"{label}_candidate",),
    )


DOCX_SCHEMA = _schema(
    label="docx_ooxml",
    names=DOCX_FEATURE_NAMES,
    extractor="malguard.ml.ooxml_document_features.extract_docx_features",
)
DOCM_SCHEMA = _schema(
    label="docm_ooxml",
    names=DOCM_FEATURE_NAMES,
    extractor="malguard.ml.ooxml_document_features.extract_docm_features",
)
XLSX_SCHEMA = _schema(
    label="xlsx_ooxml",
    names=XLSX_FEATURE_NAMES,
    extractor="malguard.ml.ooxml_document_features.extract_xlsx_features",
)
XLSM_SCHEMA = _schema(
    label="xlsm_ooxml",
    names=XLSM_FEATURE_NAMES,
    extractor="malguard.ml.ooxml_document_features.extract_xlsm_features",
)

OOXML_DOCUMENT_SCHEMAS: tuple[FeatureSchema, ...] = (
    DOCX_SCHEMA,
    DOCM_SCHEMA,
    XLSX_SCHEMA,
    XLSM_SCHEMA,
)

#: The contract for each structural subtype. Exactly one entry per format, and
#: exactly one target analyzer per entry; the serving resolver reads this map.
SCHEMA_BY_SUBTYPE: dict[str, FeatureSchema] = {
    "docx": DOCX_SCHEMA,
    "docm": DOCM_SCHEMA,
    "xlsx": XLSX_SCHEMA,
    "xlsm": XLSM_SCHEMA,
}

#: Structural subtype -> the single registry target allowed to answer it.
#: PresentationML is deliberately absent: it has its own long-standing route
#: (``powerpoint_ooxml`` -> ``pptx_candidate``) and is not part of this dispatcher.
TARGET_BY_SUBTYPE: dict[str, str] = {
    subtype: f"{subtype}_ooxml" for subtype in SCHEMA_BY_SUBTYPE
}

#: Inverse map, used by routing to reject a Word/Excel candidate for the wrong
#: structural subtype instead of letting it compete on the generic ``ooxml``
#: format label.
SUBTYPE_BY_TARGET: dict[str, str] = {
    target: subtype for subtype, target in TARGET_BY_SUBTYPE.items()
}
