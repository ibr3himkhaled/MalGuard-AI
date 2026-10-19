"""Feature vector for one OpenDocument package: bounded, static, honest.

The vector carries every measured observation under its own ``odf``-scoped
name, plus the handful of keys the risk engine already understands where the
mapping is exact: ``draw:object``/``draw:object-ole`` elements declare an
embedded object (never opened), and ``xlink:href`` targets referencing an
external scheme are network pointers -- the same semantics the OOXML
``external_relationship_count`` mapping carries. Script involvement in ODF is
*not* mapped onto any risk rule: the only engine rule about document macros is
named "Office Macro Project (VBA)", and LibreOffice Basic or script-provider
event listeners are not VBA, so the observation is reported unscored rather
than miscategorised.
"""

from __future__ import annotations

from pathlib import Path

from malguard.analyzers.odf.package import OdfSummary, inspect_odf_package
from malguard.common.types import FeatureVector

ANALYSIS_MODE_STATIC_HEURISTIC = "static_heuristic"

#: Every feature key this extractor can emit, so the observable contract is
#: enumerable in one place.
ODF_FEATURE_KEYS: tuple[str, ...] = (
    "analysis_mode",
    "odf_subtype",
    "package_readable",
    "mimetype_entry_present",
    "mimetype_first_member",
    "mimetype_stored_uncompressed",
    "mimetype_declared",
    "content_fallback_accepted",
    "has_content_xml",
    "has_styles_xml",
    "has_manifest",
    "manifest_entry_count",
    "manifest_script_media_types",
    "script_member_count",
    "script_member_names",
    "event_listener_count",
    "event_listener_languages",
    "external_link_count",
    "external_targets",
    "picture_count",
    "embedded_object_count",
    "entry_count",
    "file_count",
    "directory_count",
    "total_uncompressed_size",
    "max_member_compression_ratio",
    "duplicate_member_count",
    "encrypted_member_count",
    "unreadable_member_count",
    "unsafe_path_count",
    "executable_member_count",
    "xml_part_count",
    "xml_parse_warning_count",
    "limits_truncated",
    "truncated_reason",
    # ------ risk-engine-facing keys (exact existing conventions) ------
    "num_embedded_files",
    "network_indicators",
)


def extract_odf_features(file_path: Path) -> FeatureVector:
    """Run the bounded package inspection and lay out the feature vector."""
    return _features_from_summary(inspect_odf_package(file_path))


def _features_from_summary(summary: OdfSummary) -> FeatureVector:
    subtype = summary.subtype if summary.package_readable else "undetermined"
    return {
        "analysis_mode": ANALYSIS_MODE_STATIC_HEURISTIC,
        "odf_subtype": subtype,
        "package_readable": summary.package_readable,
        "mimetype_entry_present": summary.mimetype_entry_present,
        "mimetype_first_member": summary.mimetype_first_member,
        "mimetype_stored_uncompressed": summary.mimetype_stored_uncompressed,
        "mimetype_declared": summary.mimetype_declared,
        "content_fallback_accepted": summary.content_fallback_accepted,
        "has_content_xml": summary.has_content_xml,
        "has_styles_xml": summary.has_styles_xml,
        "has_manifest": summary.has_manifest,
        "manifest_entry_count": summary.manifest_entry_count,
        "manifest_script_media_types": summary.manifest_script_media_types,
        # Script involvement: reported, never scored (the engine's only
        # document-macro rule is VBA-specific and does not mean this).
        "script_member_count": summary.script_member_count,
        "script_member_names": summary.script_member_names,
        "event_listener_count": summary.event_listener_count,
        "event_listener_languages": summary.event_listener_languages,
        "external_link_count": summary.external_link_count,
        "external_targets": summary.external_targets,
        "picture_count": summary.picture_count,
        "embedded_object_count": summary.embedded_object_count,
        "entry_count": summary.entry_count,
        "file_count": summary.file_count,
        "directory_count": summary.directory_count,
        "total_uncompressed_size": summary.total_uncompressed,
        "max_member_compression_ratio": round(summary.max_member_ratio, 2),
        "duplicate_member_count": summary.duplicate_member_count,
        "encrypted_member_count": summary.encrypted_members,
        "unreadable_member_count": summary.unreadable_members,
        "unsafe_path_count": summary.unsafe_paths,
        "executable_member_count": summary.executable_members,
        "xml_part_count": summary.xml_parts,
        "xml_parse_warning_count": summary.xml_parse_warnings,
        "limits_truncated": summary.limits_truncated,
        "truncated_reason": summary.truncated_reason,
        # ------ risk-engine mapping (observations the engine already scores) ------
        "num_embedded_files": summary.embedded_object_count,
        "network_indicators": summary.external_link_count,
    }
