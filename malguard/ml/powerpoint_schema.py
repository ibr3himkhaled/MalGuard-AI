"""PowerPoint feature schema: two specialist contracts, one per format branch.

The legacy OLE branch (``.ppt``) and the modern OOXML branch (``.pptx`` /
``.pptm``) have structurally incompatible containers, so each gets its own
versioned contract. Feature names are frozen once a schema version ships: any
change bumps ``SCHEMA_VERSION`` and therefore ``schema_id`` so a trained
artifact can never silently be served with a drifted vector.

Like every MalGuard contract, both schemas are static-only: the extractors in
:mod:`malguard.ml.powerpoint_features` read bytes and package structure, and
never execute, render, activate or evaluate any content.
"""
from __future__ import annotations

from malguard.ml.schema import FeatureSchema

# ---------------------------------------------------------------------------
# Legacy OLE PowerPoint (".ppt", also ".pps"/".ppa" legacy show/add-in)
# ---------------------------------------------------------------------------

PPT_SCHEMA_VERSION = "0.1.0"

EXTRACTOR_NAME = "malguard.ml.powerpoint_features.extract_ppt_features"
PPTX_EXTRACTOR_NAME = "malguard.ml.powerpoint_features.extract_pptx_features"
EXTRACTOR_VERSION = "0.1.0"

FEATURE_DTYPE = "float64"

PREPROCESSING = (
    "raw file bytes -> bounded static inspection (CFB directory walk with "
    "PowerPoint stream recognition, bounded record walk of the PowerPoint "
    "Document stream, bounded OPC entry/relationship pass, byte statistics, "
    "format-specific and obfuscation token counts), never rendering, opening, "
    "executing, evaluating or activating any content -> safe_float() coercion "
    "to float64 -> vector assembled in FEATURE_NAMES order"
)

MISSING_VALUE_POLICY = (
    "every key in FEATURE_NAMES is always present and finite; an empty or "
    "undecodable input yields 0.0 for every measurement rather than an absent "
    "key, so a missing value can never be confused with a measured zero"
)

PPT_FEATURES: tuple[str, ...] = (
    # container / directory shape
    "ppt_cfb_valid",
    "ppt_stream_count",
    "ppt_storage_count",
    "ppt_file_size_log1p",
    # PowerPoint-specific stream markers
    "ppt_has_powerpoint_document_stream",
    "ppt_has_current_user_stream",
    "ppt_pictures_stream_count",
    "ppt_font_stream_count",
    "ppt_table_stream_count",
    "ppt_persist_directory_present",
    # macro / VBA related storages and streams
    "ppt_vba_storage_count",
    "ppt_vba_stream_markers",
    "ppt_macros_storage_present",
    "ppt_project_stream_markers",
    # embedded objects / OLE embeddings
    "ppt_object_storage_count",
    "ppt_ole_stream_count",
    "ppt_package_stream_markers",
    "ppt_embedding_storage_count",
    "ppt_link_marker_count",
    # metadata streams
    "ppt_summary_info_stream_count",
    "ppt_compobj_present",
    "ppt_preview_marker_count",
    # content security indicators inside bounded windows
    "ppt_entropy_mean",
    "ppt_entropy_max",
    "ppt_high_entropy_block_ratio",
    "ppt_printable_ratio",
    "ppt_mz_marker_count",
    "ppt_pe_string_markers",
    "ppt_url_marker_count",
    "ppt_url_suspicious_count",
    "ppt_powershell_marker_count",
    "ppt_cmd_marker_count",
    "ppt_vbscript_marker_count",
    "ppt_base64_blob_count",
    "ppt_ip_literal_count",
    "ppt_long_numeric_count",
    "ppt_shell_object_markers",
    "ppt_registry_markers",
    "ppt_download_markers",
    "ppt_xor_hexblob_ratio",
    "ppt_record_walk_count",
    "ppt_record_len_anomaly_count",
    "ppt_record_suspicious_type_count",
    "ppt_stream_window_entropy",
    "ppt_dde_marker_count",
)

PPT_SCHEMA = FeatureSchema(
    schema_version=PPT_SCHEMA_VERSION,
    label=f"powerpoint_ppt_legacy_{PPT_SCHEMA_VERSION}",
    feature_names=tuple(PPT_FEATURES),
    required_keys=frozenset(PPT_FEATURES),
    optional_keys=frozenset(),
    dtype=FEATURE_DTYPE,
    extractor=EXTRACTOR_NAME,
    extractor_version=EXTRACTOR_VERSION,
    preprocessing=PREPROCESSING,
    missing_value_policy=MISSING_VALUE_POLICY,
)

# ---------------------------------------------------------------------------
# Modern OOXML PowerPoint (".pptx", ".pptm", ".ppsx", ".potx", ".potm")
# ---------------------------------------------------------------------------

PPTX_SCHEMA_VERSION = "0.2.0"

PPTX_FEATURES: tuple[str, ...] = (
    # package shape
    "pptx_zip_valid",
    "pptx_entry_count",
    "pptx_content_types_valid",
    "pptx_compression_ratio",
    "pptx_max_entry_size_log1p",
    "pptx_total_uncompressed_log1p",
    "pptx_file_size_log1p",
    "pptx_encrypted_marker",
    # presentation package parts
    "pptx_has_presentation_part",
    "pptx_slide_count",
    "pptx_slide_layout_count",
    "pptx_slide_master_count",
    "pptx_notes_slide_count",
    "pptx_media_part_count",
    "pptx_theme_part_count",
    "pptx_view_props_present",
    "pptx_tablestyles_present",
    "pptx_presprops_present",
    # macro / ActiveX / embedded objects
    "pptx_vba_project_present",
    "pptx_vba_bin_count",
    "pptx_macro_enabled_content_type",
    "pptx_activex_part_count",
    "pptx_embedded_package_count",
    "pptx_ole_object_part_count",
    "pptx_external_data_part_count",
    "pptx_odata_marker_count",
    # relationships
    "pptx_rels_part_count",
    "pptx_external_rel_count",
    "pptx_rel_target_ext_bin",
    "pptx_rel_target_ext_exe_like",
    "pptx_rel_target_url_count",
    "pptx_rel_target_file_scheme",
    "pptx_rel_traversal_marker",
    "pptx_rel_unc_path_marker",
    # slide-level relationship-graph features (v0.2.0: targets structurally
    # clean malicious decks — external hyperlinks, program actions, embedded
    # OLE objects declared inside slide XML rather than package structure)
    "pptx_slide_ext_rel_count",
    "pptx_slide_ext_rel_ratio",
    "pptx_hlink_click_count",
    "pptx_hlink_external_count",
    "pptx_ppaction_count",
    "pptx_ppaction_program_count",
    "pptx_oleobj_tag_count",
    "pptx_oleobj_prog_id_suspicious",
    # suspicious package structure
    "pptx_double_extension_entries",
    "pptx_exe_in_package",
    "pptx_windows_path_marker",
    "pptx_unusual_content_type_count",
    "pptx_custom_xml_part_count",
    "pptx_zip_anomaly_count",
    "pptx_slide_xml_size_mean",
    # content security indicators inside bounded windows
    "pptx_url_marker_count",
    "pptx_url_suspicious_count",
    "pptx_powershell_marker_count",
    "pptx_cmd_marker_count",
    "pptx_vbscript_marker_count",
    "pptx_base64_blob_count",
    "pptx_ip_literal_count",
    "pptx_registry_markers",
    "pptx_download_markers",
    "pptx_shell_object_markers",
    "pptx_entropy_mean",
    "pptx_high_entropy_block_ratio",
    "pptx_dde_marker_count",
)

PPTX_SCHEMA = FeatureSchema(
    schema_version=PPTX_SCHEMA_VERSION,
    label=f"powerpoint_pptx_ooxml_{PPTX_SCHEMA_VERSION}",
    feature_names=tuple(PPTX_FEATURES),
    required_keys=frozenset(PPTX_FEATURES),
    optional_keys=frozenset(),
    dtype=FEATURE_DTYPE,
    extractor=PPTX_EXTRACTOR_NAME,
    extractor_version=EXTRACTOR_VERSION,
    preprocessing=PREPROCESSING,
    missing_value_policy=MISSING_VALUE_POLICY,
)

#: Short order-sensitive contract ids, as written into every artifact sidecar.
PPT_SCHEMA_ID = PPT_SCHEMA.schema_id
PPTX_SCHEMA_ID = PPTX_SCHEMA.schema_id

FEATURE_COUNT_PPT = len(PPT_FEATURES)
FEATURE_COUNT_PPTX = len(PPTX_FEATURES)

SCHEMA_SUMMARY = {
    "ppt": {
        "schema_id": PPT_SCHEMA_ID,
        "schema_version": PPT_SCHEMA_VERSION,
        "feature_count": FEATURE_COUNT_PPT,
        "label": PPT_SCHEMA.label,
    },
    "pptx": {
        "schema_id": PPTX_SCHEMA_ID,
        "schema_version": PPTX_SCHEMA_VERSION,
        "feature_count": FEATURE_COUNT_PPTX,
        "label": PPTX_SCHEMA.label,
    },
}
