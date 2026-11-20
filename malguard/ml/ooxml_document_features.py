"""Numeric feature extraction for the dedicated Word/Excel OOXML candidates.

One bounded package inspection produces all measurements; each format then
projects those measurements onto its own contract in
:mod:`malguard.ml.ooxml_document_schema`. Nothing is opened beyond the
``[Content_Types].xml`` and ``.rels`` parts the shared inspector already reads,
and nothing is executed.

The four public extractors are deliberately separate entry points so a serving
branch cannot ask for "the OOXML vector" and receive a vector whose prefix does
not match the model it is about to call. Each function is cheap enough to call
once per upload and is the exact function recorded in the artifact provenance.
"""

from __future__ import annotations

import math
from pathlib import Path

from malguard.analyzers.ooxml.package import PackageSummary, inspect_package
from malguard.ml.ooxml_document_schema import (
    DOCM_FEATURE_NAMES,
    DOCX_FEATURE_NAMES,
    XLSM_FEATURE_NAMES,
    XLSX_FEATURE_NAMES,
)

FeatureDict = dict[str, float]


def _log1p(value: float) -> float:
    return math.log1p(max(0.0, float(value)))


def _measure(summary: PackageSummary) -> dict[str, float]:
    """Every measurement available to the four contracts, unprefixed."""
    raw_size = max(0, int(summary.raw_size))
    ratio = (
        float(summary.total_uncompressed) / float(raw_size) if raw_size else 0.0
    )
    return {
        "package_readable": float(summary.package_readable),
        "content_types_present": float(summary.has_content_types),
        "content_types_readable": float(summary.content_types_readable),
        "root_part_present": float(summary.root_part_present),
        "entry_count_log1p": _log1p(summary.entry_count),
        "file_count_log1p": _log1p(summary.file_count),
        "directory_count": float(summary.directory_count),
        "total_uncompressed_log1p": _log1p(summary.total_uncompressed),
        "raw_size_log1p": _log1p(raw_size),
        "uncompressed_to_raw_log1p_ratio": _log1p(ratio),
        "max_member_compression_ratio": float(summary.max_member_ratio),
        "xml_part_count_log1p": _log1p(summary.xml_parts),
        "relationships_parsed": float(summary.relationships_parsed),
        "relationship_count_log1p": _log1p(summary.relationship_count),
        "external_relationship_count_log1p": _log1p(
            summary.external_relationship_count
        ),
        "embedded_object_count": float(summary.embedded_objects),
        "active_x_count": float(summary.active_x_count),
        "executable_member_count": float(summary.executable_members),
        "encrypted_member_count": float(summary.encrypted_members),
        "unreadable_member_count": float(summary.unreadable_members),
        "unsafe_path_count": float(summary.unsafe_paths),
        "xml_parse_warning_count": float(summary.xml_parse_warnings),
        "limits_truncated": float(summary.limits_truncated),
        "theme_part_count": float(summary.theme_part_count),
        "media_part_count_log1p": _log1p(summary.media_part_count),
        "comments_part_count": float(summary.comments_part_count),
        "custom_xml_part_count": float(summary.custom_xml_part_count),
        "core_props_present": float(summary.core_props_present),
        "app_props_present": float(summary.app_props_present),
        "macro_enabled_content_type": float(summary.macro_enabled_content_type),
        "has_vba_project": float(summary.has_vba_project),
        "macro_part_count": float(summary.macro_part_count),
        "vba_project_part_count": float(summary.vba_project_part_count),
        "vba_data_part_count": float(summary.vba_data_part_count),
        "word_part_count_log1p": _log1p(summary.word_part_count),
        "word_document_xml_present": float(
            summary.family == "word" and summary.root_part_present
        ),
        "word_styles_present": float(summary.word_styles_present),
        "word_settings_present": float(summary.word_settings_present),
        "word_font_table_present": float(summary.word_font_table_present),
        "word_numbering_present": float(summary.word_numbering_present),
        "word_footnotes_present": float(summary.word_footnotes_present),
        "word_endnotes_present": float(summary.word_endnotes_present),
        "header_footer_part_count": float(summary.header_footer_part_count),
        "xl_part_count_log1p": _log1p(summary.xl_part_count),
        "workbook_xml_present": float(
            summary.family == "xl" and summary.root_part_present
        ),
        "worksheet_part_count_log1p": _log1p(summary.worksheet_part_count),
        "chartsheet_part_count": float(summary.chartsheet_part_count),
        "macrosheet_part_count": float(summary.macrosheet_part_count),
        "xlm_macro_present": float(summary.macrosheet_part_count > 0),
        "external_link_part_count": float(summary.external_link_part_count),
        "pivot_part_count": float(summary.pivot_part_count),
        "shared_strings_present": float(summary.shared_strings_present),
        "calc_chain_present": float(summary.calc_chain_present),
    }


def _project(
    summary: PackageSummary, *, prefix: str, names: tuple[str, ...]
) -> FeatureDict:
    measured = _measure(summary)
    vector: FeatureDict = {}
    for name in names:
        key = name[len(prefix) + 1 :]
        vector[name] = min(float(measured[key]), 1.0e12)
    return vector


def extract_docx_features(file_path: Path | str) -> FeatureDict:
    return _project(
        inspect_package(Path(file_path)), prefix="docx", names=DOCX_FEATURE_NAMES
    )


def extract_docm_features(file_path: Path | str) -> FeatureDict:
    return _project(
        inspect_package(Path(file_path)), prefix="docm", names=DOCM_FEATURE_NAMES
    )


def extract_xlsx_features(file_path: Path | str) -> FeatureDict:
    return _project(
        inspect_package(Path(file_path)), prefix="xlsx", names=XLSX_FEATURE_NAMES
    )


def extract_xlsm_features(file_path: Path | str) -> FeatureDict:
    return _project(
        inspect_package(Path(file_path)), prefix="xlsm", names=XLSM_FEATURE_NAMES
    )


#: Exactly one extractor per structural subtype. The serving resolver uses this
#: map, so a format cannot reach another format's vector builder by accident.
EXTRACTOR_BY_SUBTYPE = {
    "docx": extract_docx_features,
    "docm": extract_docm_features,
    "xlsx": extract_xlsx_features,
    "xlsm": extract_xlsm_features,
}

_NAMES_BY_SUBTYPE = {
    "docx": DOCX_FEATURE_NAMES,
    "docm": DOCM_FEATURE_NAMES,
    "xlsx": XLSX_FEATURE_NAMES,
    "xlsm": XLSM_FEATURE_NAMES,
}


def features_from_summary(summary: PackageSummary, subtype: str) -> FeatureDict:
    """Project an already-inspected package onto one format contract.

    The serving dispatcher needs the summary to decide the structural subtype
    before it knows which contract to build. Re-inspecting the package after that
    decision would double the bounded walk for every upload, so the projection is
    exposed as a pure function of the summary.
    """
    names = _NAMES_BY_SUBTYPE[subtype]
    return _project(summary, prefix=subtype, names=names)


def extract_with_summary(
    file_path: Path | str, subtype: str
) -> tuple[FeatureDict, PackageSummary]:
    """One inspection, one format projection, plus the summary it came from.

    Training needs the structural digest and the macro counters for grouping and
    leakage accounting; serving needs only the vector. Exposing the pair keeps
    the training cache on exactly the same extraction path as production.
    """
    summary = inspect_package(Path(file_path))
    return features_from_summary(summary, subtype), summary
