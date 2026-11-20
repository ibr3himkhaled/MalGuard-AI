"""Dedicated feature contract for the msi_candidate.

MSI is a Windows Installer database (Compound File Binary), not a PE executable.
This schema defines a bounded, numeric feature vector derived solely from static
MSI structural inspection. No PE features are reused, no stream bodies are read,
and no CustomAction payloads are executed or decoded.

Every feature name is prefixed with ``msi_``. Values are always present,
always finite, and always float64. The extractor emits measured zeros for
absent structures; an unreadable package yields package_readable=0 and zeros
elsewhere, never an absent key.
"""

from __future__ import annotations

from malguard.ml.schema import FeatureSchema

SCHEMA_VERSION = "1.0.0"
EXTRACTOR_VERSION = "1.0.0"
FEATURE_DTYPE = "float64"

PREPROCESSING = (
    "path -> bounded CFB directory walk (msi_streams.inspect_msi_file, no "
    "member executed) -> bounded table decode (database.py, allowlisted "
    "tables only) -> normalized counts and bool flags -> fixed-order "
    "float64 vector"
)
MISSING_VALUE_POLICY = (
    "every key in this contract is always present and finite; an unreadable "
    "package yields msi_package_readable=0.0 and measured zeros elsewhere"
)

#: Base structural features shared by every MSI package.
BASE_FEATURES: tuple[str, ...] = (
    "msi_package_readable",
    "msi_structurally_confirmed",
    "msi_summary_information_stream_present",
    "msi_system_stream_count",
    "msi_stream_count",
    "msi_storage_count",
    "msi_duplicate_stream_names",
    "msi_mangled_string_pool_present",
    "msi_mangled_table_streams_present",
    "msi_table_contents_decoded",
    "msi_window_truncated",
)

#: Table presence booleans (structural observations, never verdicts).
TABLE_FEATURES: tuple[str, ...] = (
    "msi_has_property_table",
    "msi_has_file_table",
    "msi_has_component_table",
    "msi_has_directory_table",
    "msi_has_media_table",
    "msi_has_binary_table",
    "msi_has_customaction_table",
    "msi_has_installexecutesequence_table",
    "msi_has_installuisequence_table",
    "msi_has_upgrade_table",
    "msi_has_condition_table",
    "msi_has_registry_table",
    "msi_has_environment_table",
    "msi_has_icon_table",
    "msi_has_shortcut_table",
    "msi_has_progid_table",
    "msi_has_extension_table",
    "msi_has_verb_table",
    "msi_has_msifilehash_table",
    "msi_has_class_table",
    "msi_has_mime_table",
    "msi_has_typelib_table",
    "msi_has_appid_table",
    "msi_has_selfreg_table",
    "msi_has_removefile_table",
    "msi_has_removefolder_table",
    "msi_has_inifile_table",
    "msi_has_removeinifile_table",
    "msi_has_createfolder_table",
    "msi_has_featurecomponents_table",
)

#: Property-table decode features (allowlisted metadata only).
PROPERTY_FEATURES: tuple[str, ...] = (
    "msi_package_properties_attempted",
    "msi_package_properties_decoded",
    "msi_package_properties_count",
)

#: File-table inventory features (bounded, metadata only).
FILE_FEATURES: tuple[str, ...] = (
    "msi_file_table_attempted",
    "msi_file_table_decoded",
    "msi_file_rows_read",
    "msi_file_rows_decoded",
    "msi_file_rows_invalid",
    "msi_file_entries_truncated",
    "msi_file_extension_count",
    "msi_file_declared_size_total_log1p",
    "msi_component_status_decoded",
    "msi_component_rows_read",
    "msi_component_references_resolved",
    "msi_component_references_missing",
)

#: Media-table features (embedded cabinet declarations only).
MEDIA_FEATURES: tuple[str, ...] = (
    "msi_media_table_attempted",
    "msi_media_table_decoded",
    "msi_media_entries",
    "msi_embedded_cabinet_declared_count",
)

#: CustomAction / sequence features (declarations only).
CUSTOM_ACTION_FEATURES: tuple[str, ...] = (
    "msi_custom_action_attempted",
    "msi_custom_action_decoded",
    "msi_custom_action_rows",
    "msi_custom_action_embedded_binary_count",
    "msi_custom_action_script_count",
    "msi_custom_action_deferred_count",
    "msi_custom_action_immediate_count",
    "msi_install_execute_sequence_present",
    "msi_install_ui_sequence_present",
)

#: Registry / service / shortcut / feature / directory aggregate features.
STRUCTURAL_FEATURES: tuple[str, ...] = (
    "msi_registry_rows",
    "msi_service_install_rows",
    "msi_service_control_rows",
    "msi_shortcut_rows",
    "msi_shortcut_file_table_refs",
    "msi_feature_rows",
    "msi_directory_rows",
    "msi_directory_cycle_count",
    "msi_upgrade_rows",
    "msi_launch_condition_rows",
    "msi_environment_rows",
    "msi_progid_rows",
    "msi_extension_rows",
    "msi_verb_rows",
    "msi_msifilehash_rows",
    "msi_class_rows",
    "msi_mime_rows",
    "msi_typelib_rows",
    "msi_appid_rows",
    "msi_selfreg_rows",
    "msi_removefile_rows",
    "msi_removefolder_table_rows",
    "msi_inifile_rows",
    "msi_removeinifile_rows",
    "msi_createfolder_rows",
    "msi_feature_components_rows",
    "msi_icon_rows",
    "msi_consistency_findings",
)

#: Complete MSI feature contract (all names, in vector order).
MSI_FEATURE_NAMES: tuple[str, ...] = (
    BASE_FEATURES
    + TABLE_FEATURES
    + PROPERTY_FEATURES
    + FILE_FEATURES
    + MEDIA_FEATURES
    + CUSTOM_ACTION_FEATURES
    + STRUCTURAL_FEATURES
)

MSI_SCHEMA = FeatureSchema(
    schema_version=SCHEMA_VERSION,
    label="msi",
    feature_names=MSI_FEATURE_NAMES,
    required_keys=frozenset(MSI_FEATURE_NAMES),
    optional_keys=frozenset(),
    dtype=FEATURE_DTYPE,
    extractor="malguard.ml.msi_document_features.extract_msi_ml_features",
    extractor_version=EXTRACTOR_VERSION,
    preprocessing=PREPROCESSING,
    missing_value_policy=MISSING_VALUE_POLICY,
    compatible_models=("msi_candidate",),
)

#: Registered schema for the engine to bind against.
MSI_SCHEMAS: tuple[FeatureSchema, ...] = (MSI_SCHEMA,)


#: Schema v2 derived features.  Each is computed *only* from existing v1
#: extracted values (no new file, stream, or payload reads), is finite by
#: construction (guarded denominators), and is a deterministic function of
#: the v1 vector.  They are additive: v2 keeps every v1 feature so v0.2.0
#: remains byte-compatible, while v0.3.0 may opt into the richer contract.
DERIVED_FEATURE_NAMES: tuple[str, ...] = (
    # Stream complexity per declared file (avoid divide-by-zero).
    "msi_stream_per_file_row",
    # Average declared file size (log1p total / file rows).
    "msi_avg_declared_file_size_log1p",
    # Components per declared file.
    "msi_component_per_file_row",
    # Custom action density per declared file.
    "msi_custom_action_per_file_row",
    # Breadth of decoded structural families present (0..10).
    "msi_decoded_structure_breadth",
    # Stream-count residual not explained by declared files.
    "msi_stream_residual_vs_files",
    # File-row residual not explained by streams.
    "msi_file_residual_vs_streams",
)

#: Complete MSI feature contract v2: all 97 v1 features plus 7 derived.
MSI_FEATURE_NAMES_V2: tuple[str, ...] = MSI_FEATURE_NAMES + DERIVED_FEATURE_NAMES

#: Index of each derived feature within the v2 vector, for the extractor.
DERIVED_FEATURE_INDICES: dict[str, int] = {
    name: MSI_FEATURE_NAMES_V2.index(name) for name in DERIVED_FEATURE_NAMES
}

SCHEMA_VERSION_V2 = "2.0.0"
EXTRACTOR_VERSION_V2 = "2.0.0"

PREPROCESSING_V2 = (
    "path -> bounded CFB directory walk (msi_streams.inspect_msi_file, no "
    "member executed) -> bounded table decode (database.py, allowlisted "
    "tables only) -> normalized counts and bool flags -> fixed-order "
    "float64 v1 vector -> 7 finite derived ratios/aggregates appended -> "
    "fixed-order float64 v2 vector"
)

MSI_SCHEMA_V2 = FeatureSchema(
    schema_version=SCHEMA_VERSION_V2,
    label="msi_v2",
    feature_names=MSI_FEATURE_NAMES_V2,
    required_keys=frozenset(MSI_FEATURE_NAMES_V2),
    optional_keys=frozenset(),
    dtype=FEATURE_DTYPE,
    extractor="malguard.ml.msi_document_features.extract_msi_ml_features_v2",
    extractor_version=EXTRACTOR_VERSION_V2,
    preprocessing=PREPROCESSING_V2,
    missing_value_policy=(
        "every key in this contract is always present and finite; derived "
        "features use guarded denominators so no division-by-zero can occur"
    ),
    compatible_models=("msi_candidate",),
)

#: All registered MSI schemas; v1 and v2 coexist so v0.2.0 and v0.3.0 can
#: each bind to their own contract without byte-level changes to the other.
MSI_SCHEMAS: tuple[FeatureSchema, ...] = (MSI_SCHEMA, MSI_SCHEMA_V2)
