"""Feature vector for one Office Open XML package: bounded, static, honest.

The vector carries every measured observation under its own ``ooxml``-scoped
name, plus the handful of keys the risk engine already understands where the
mapping is exact -- embedded OLE objects are embedded objects, external
relationship targets are network pointers. Nothing here is invented to make a
score look meaningful, and no key is produced that the engine would read
wrongly (notably: package entropy is *not* emitted -- a ZIP container is
compressed, so a high byte entropy is the format, not a threat).
"""

from __future__ import annotations

from pathlib import Path

from malguard.analyzers.ooxml.package import PackageSummary, inspect_package
from malguard.common.types import FeatureVector

ANALYSIS_MODE_STATIC_HEURISTIC = "static_heuristic"

#: Non-numeric labels carried beside the measurements. They identify how the
#: package was inspected; none is a model input, so diagnostics must not judge
#: their string values as feature types.
OOXML_METADATA_KEYS: tuple[str, ...] = (
    "analysis_mode",
    "ooxml_subtype",
    "ooxml_family",
    "truncated_reason",
)

#: Every feature key this extractor can emit, so the observable contract is
#: enumerable in one place.
OOXML_FEATURE_KEYS: tuple[str, ...] = (
    "analysis_mode",
    "ooxml_subtype",
    "ooxml_family",
    "package_readable",
    "has_content_types",
    "content_types_readable",
    "has_vba_project",
    "macro_part_count",
    "relationship_count",
    "external_relationship_count",
    "embedded_object_count",
    "active_x_count",
    "executable_member_count",
    "encrypted_member_count",
    "unreadable_member_count",
    "unsafe_path_count",
    "xml_part_count",
    "relationships_parsed",
    "xml_parse_warning_count",
    "entry_count",
    "file_count",
    "directory_count",
    "total_uncompressed_size",
    "max_member_compression_ratio",
    "limits_truncated",
    "truncated_reason",
    # ------ risk-engine-facing keys (exact existing conventions) ------
    "num_embedded_files",
    "network_indicators",
)


def extract_ooxml_features(file_path: Path) -> FeatureVector:
    """Run the bounded package inspection and lay out the feature vector."""
    summary = inspect_package(file_path)
    return _features_from_summary(summary)


def _features_from_summary(summary: PackageSummary) -> FeatureVector:
    subtype = summary.subtype or "undetermined"
    embedded_total = summary.embedded_objects + summary.active_x_count
    return {
        "analysis_mode": ANALYSIS_MODE_STATIC_HEURISTIC,
        "ooxml_subtype": subtype,
        "ooxml_family": summary.family if summary.family else "unknown",
        "package_readable": summary.package_readable,
        "has_content_types": summary.has_content_types,
        # Legacy OOXML (an OLE-wrapped encrypted package, for example) is
        # refused upstream by the detector; when content types still failed to
        # read here (ZIP-level encryption, truncation) that is kept honest.
        "content_types_readable": summary.content_types_readable,
        "has_vba_project": summary.has_vba_project,
        "macro_part_count": summary.macro_part_count,
        "relationship_count": summary.relationship_count,
        "external_relationship_count": summary.external_relationship_count,
        "embedded_object_count": summary.embedded_objects,
        "active_x_count": summary.active_x_count,
        "executable_member_count": summary.executable_members,
        "encrypted_member_count": summary.encrypted_members,
        "unreadable_member_count": summary.unreadable_members,
        "unsafe_path_count": summary.unsafe_paths,
        "xml_part_count": summary.xml_parts,
        "relationships_parsed": summary.relationships_parsed,
        "xml_parse_warning_count": summary.xml_parse_warnings,
        "entry_count": summary.entry_count,
        "file_count": summary.file_count,  # type: ignore[dict-item]
        "directory_count": summary.directory_count,
        "total_uncompressed_size": summary.total_uncompressed,
        "max_member_compression_ratio": round(summary.max_member_ratio, 2),
        "limits_truncated": summary.limits_truncated,
        "truncated_reason": summary.truncated_reason,
        # ------ risk-engine mapping (observations the engine already scores) ------
        "num_embedded_files": embedded_total,
        "network_indicators": summary.external_relationship_count,
    }  # type: ignore[return-value]
