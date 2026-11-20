"""ML feature extraction for MSI packages.

Converts the bounded static MSI analyzer output (``MsiSummary``) into a
fixed-order, all-float64 feature vector matching the ``msi`` feature schema
contract (``malguard.ml.msi_document_schema``).

No PE features are reused. No stream bodies, cabinet payloads, or
CustomAction content are ever read or decoded. All values are structural
observations or bounded metadata aggregates -- never risk inputs and never
verdicts.
"""

from __future__ import annotations

import math
from pathlib import Path
from typing import Any

from malguard.analyzers.msi.package import inspect_msi_file
from malguard.analyzers.msi.database import (
    EXTENSION_STATUSES,
    SHORTCUT_TARGET_CATEGORIES,
)

#: Log1p helper for unbounded counts.
def _log1p(value: int | float) -> float:
    return math.log1p(float(value))


def _count_from_inventory(inventory: dict[str, Any], key: str) -> int:
    """Safely read an integer count from a bounded inventory dict."""
    try:
        v = inventory.get(key, 0)
        if v is None:
            return 0
        return int(v)
    except (TypeError, ValueError):
        return 0


def _bool_from_status(status: str | None) -> float:
    """1.0 when status is 'decoded', else 0.0."""
    return 1.0 if status == "decoded" else 0.0


def _attempted_from_status(status: str | None) -> float:
    """1.0 when attempted (status not 'not_attempted'), else 0.0."""
    return 0.0 if status in (None, "not_attempted") else 1.0


def _decode_bool(summary_attr: str) -> float:
    """1.0 when the summary attribute indicates decoded, else 0.0."""
    val = getattr(summary_attr, None) if False else None  # placeholder
    return 0.0


def extract_msi_ml_features(file_path: Path) -> dict[str, float]:
    """Extract a fixed-order numeric feature vector from one MSI package.

    Returns a dict mapping MSI-schema feature names to float64 values. Every
    key in the schema is present; missing structures yield measured zeros.
    """
    summary = inspect_msi_file(file_path)

    # ---- Base structural features ----
    features: dict[str, float] = {
        "msi_package_readable": 1.0 if summary.inventory_readable else 0.0,
        "msi_structurally_confirmed": 1.0 if summary.confirmed else 0.0,
        "msi_summary_information_stream_present": 1.0 if summary.summary_information_stream else 0.0,
        "msi_system_stream_count": float(len(summary.system_stream_names)),
        "msi_stream_count": float(summary.stream_count),
        "msi_storage_count": float(summary.storage_count),
        "msi_duplicate_stream_names": float(summary.duplicate_stream_names),
        "msi_mangled_string_pool_present": 1.0 if summary.mangled_string_pool_present else 0.0,
        "msi_mangled_table_streams_present": 1.0 if summary.mangled_table_streams_present else 0.0,
        "msi_table_contents_decoded": 1.0 if summary.table_contents_decoded else 0.0,
        "msi_window_truncated": 1.0 if summary.window_truncated else 0.0,
    }

    # ---- Table presence booleans ----
    recognized = set(summary.recognized_tables)
    table_map = {
        "msi_has_property_table": "property",
        "msi_has_file_table": "file",
        "msi_has_component_table": "component",
        "msi_has_directory_table": "directory",
        "msi_has_media_table": "media",
        "msi_has_binary_table": "binary",
        "msi_has_customaction_table": "customaction",
        "msi_has_installexecutesequence_table": "installexecutesequence",
        "msi_has_installuisequence_table": "installuisequence",
        "msi_has_upgrade_table": "upgrade",
        "msi_has_condition_table": "launchcondition",
        "msi_has_registry_table": "registry",
        "msi_has_environment_table": "environment",
        "msi_has_icon_table": "icon",
        "msi_has_shortcut_table": "shortcut",
        "msi_has_progid_table": "progid",
        "msi_has_extension_table": "extension",
        "msi_has_verb_table": "verb",
        "msi_has_msifilehash_table": "msifilehash",
        "msi_has_class_table": "class",
        "msi_has_mime_table": "mime",
        "msi_has_typelib_table": "typelib",
        "msi_has_appid_table": "appid",
        "msi_has_selfreg_table": "selfreg",
        "msi_has_removefile_table": "removefile",
        "msi_has_removefolder_table": "removefolder",
        "msi_has_inifile_table": "inifile",
        "msi_has_removeinifile_table": "removeinifile",
        "msi_has_createfolder_table": "createfolder",
        "msi_has_featurecomponents_table": "featurecomponents",
    }
    for fname, tname in table_map.items():
        features[fname] = 1.0 if tname in recognized else 0.0

    # ---- Property-table features ----
    features["msi_package_properties_attempted"] = _attempted_from_status(summary.package_properties_status)
    features["msi_package_properties_decoded"] = _bool_from_status(summary.package_properties_status)
    features["msi_package_properties_count"] = float(len(summary.package_properties))

    # ---- File-table features ----
    file_inv = summary.file_table_inventory or {}
    features["msi_file_table_attempted"] = _attempted_from_status(summary.file_table_status)
    features["msi_file_table_decoded"] = _bool_from_status(summary.file_table_status)
    features["msi_file_rows_read"] = float(_count_from_inventory(file_inv, "rows_read"))
    features["msi_file_rows_decoded"] = float(_count_from_inventory(file_inv, "rows_decoded"))
    features["msi_file_rows_invalid"] = float(_count_from_inventory(file_inv, "rows_invalid"))
    features["msi_file_entries_truncated"] = 1.0 if file_inv.get("entries_truncated") else 0.0
    features["msi_file_extension_count"] = float(len(file_inv.get("extension_counts") or {}))
    features["msi_file_declared_size_total_log1p"] = _log1p(file_inv.get("declared_size_total", 0))
    comp_status = file_inv.get("component_status", "")
    features["msi_component_status_decoded"] = 1.0 if comp_status == "decoded" else 0.0
    features["msi_component_rows_read"] = float(_count_from_inventory(file_inv, "component_rows_read"))
    features["msi_component_references_resolved"] = float(_count_from_inventory(file_inv, "references_resolved"))
    features["msi_component_references_missing"] = float(_count_from_inventory(file_inv, "references_missing"))

    # ---- Media-table features ----
    media_inv = summary.media_inventory or {}
    features["msi_media_table_attempted"] = _attempted_from_status(summary.media_table_status)
    features["msi_media_table_decoded"] = _bool_from_status(summary.media_table_status)
    features["msi_media_entries"] = float(_count_from_inventory(media_inv, "entries"))
    features["msi_embedded_cabinet_declared_count"] = float(_count_from_inventory(media_inv, "embedded_cabinets"))

    # ---- CustomAction / sequence features ----
    ca_inv = summary.custom_action_inventory or {}
    features["msi_custom_action_attempted"] = _attempted_from_status(summary.custom_action_status)
    features["msi_custom_action_decoded"] = _bool_from_status(summary.custom_action_status)
    features["msi_custom_action_rows"] = float(_count_from_inventory(ca_inv, "rows"))
    features["msi_custom_action_embedded_binary_count"] = float(_count_from_inventory(ca_inv, "embedded_binary_count"))
    features["msi_custom_action_script_count"] = float(_count_from_inventory(ca_inv, "script_count"))
    features["msi_custom_action_deferred_count"] = float(_count_from_inventory(ca_inv, "deferred_count"))
    features["msi_custom_action_immediate_count"] = float(_count_from_inventory(ca_inv, "immediate_count"))
    features["msi_install_execute_sequence_present"] = 1.0 if "installexecutesequence" in recognized else 0.0
    features["msi_install_ui_sequence_present"] = 1.0 if "installuisequence" in recognized else 0.0

    # ---- Structural aggregate features ----
    def _rows(inv: dict[str, Any] | None) -> float:
        return float(_count_from_inventory(inv or {}, "rows"))

    features["msi_registry_rows"] = _rows(summary.registry_inventory)
    features["msi_service_install_rows"] = _rows(summary.service_install_inventory)
    features["msi_service_control_rows"] = _rows(summary.service_control_inventory)
    features["msi_shortcut_rows"] = _rows(summary.shortcut_inventory)
    shortcut_inv = summary.shortcut_inventory or {}
    features["msi_shortcut_file_table_refs"] = float(_count_from_inventory(shortcut_inv, "file_table_refs"))
    features["msi_feature_rows"] = _rows(summary.feature_inventory)
    features["msi_directory_rows"] = _rows(summary.directory_inventory)
    dir_inv = summary.directory_inventory or {}
    features["msi_directory_cycle_count"] = float(_count_from_inventory(dir_inv, "cycle_count"))
    features["msi_upgrade_rows"] = _rows(summary.upgrade_inventory)
    features["msi_launch_condition_rows"] = _rows(summary.launch_condition_inventory)
    features["msi_environment_rows"] = _rows(summary.environment_inventory)
    features["msi_progid_rows"] = _rows(summary.prog_ids_inventory)
    features["msi_extension_rows"] = _rows(summary.extensions_inventory)
    features["msi_verb_rows"] = _rows(summary.verbs_inventory)
    features["msi_msifilehash_rows"] = _rows(summary.msi_file_hash_inventory)
    features["msi_class_rows"] = _rows(summary.class_inventory)
    features["msi_mime_rows"] = _rows(summary.mime_inventory)
    features["msi_typelib_rows"] = _rows(summary.typelib_inventory)
    features["msi_appid_rows"] = _rows(summary.app_ids_inventory)
    features["msi_selfreg_rows"] = _rows(summary.selfreg_inventory)
    features["msi_removefile_rows"] = _rows(summary.remove_files_inventory)
    features["msi_removefolder_table_rows"] = _rows(summary.remove_folders_inventory)
    features["msi_inifile_rows"] = _rows(summary.ini_files_inventory)
    features["msi_removeinifile_rows"] = _rows(summary.remove_ini_files_inventory)
    features["msi_createfolder_rows"] = _rows(summary.create_folder_inventory)
    features["msi_feature_components_rows"] = _rows(summary.feature_components_inventory)
    features["msi_icon_rows"] = _rows(summary.icon_inventory)
    consistency_inv = summary.consistency_report or {}
    features["msi_consistency_findings"] = float(_count_from_inventory(consistency_inv, "findings"))

    # ---- Finalize: ensure every schema key is present and finite ----
    from malguard.ml.msi_document_schema import MSI_FEATURE_NAMES

    result: dict[str, float] = {}
    for name in MSI_FEATURE_NAMES:
        v = features.get(name, 0.0)
        try:
            v = float(v)
        except (TypeError, ValueError):
            v = 0.0
        if not math.isfinite(v):
            v = 0.0
        result[name] = v

    return result


def _safe_div(numerator: float, denominator: float) -> float:
    """Divide with a guarded denominator; always finite, zero when undefined."""
    if denominator == 0.0 or not math.isfinite(denominator):
        return 0.0
    value = numerator / denominator
    if not math.isfinite(value):
        return 0.0
    return value


def extract_msi_ml_features_v2(file_path: Path) -> dict[str, float]:
    """Extract the schema v2 feature vector from one MSI package.

    Returns every schema v1 feature plus seven defensible derived features,
    each computed solely from v1 extracted values (no additional file, stream,
    cabinet, or payload reads).  Derived features use guarded denominators so
    every value is finite.

    Derived features:

    * ``msi_stream_per_file_row`` -- stream count per declared file (complexity
      density; benign installers tend to have more streams per file).
    * ``msi_avg_declared_file_size_log1p`` -- average declared file size.
    * ``msi_component_per_file_row`` -- components per declared file (malware
      droppers tend to pack more components per declared file).
    * ``msi_custom_action_per_file_row`` -- custom action density per file.
    * ``msi_decoded_structure_breadth`` -- count of decoded structural
      families present (property, file, custom action, media, icon, service,
      shortcut, directory, upgrade, launch condition, registry).
    * ``msi_stream_residual_vs_files`` -- stream count minus file rows.
    * ``msi_file_residual_vs_streams`` -- file rows minus stream count.
    """
    base = extract_msi_ml_features(file_path)

    stream_count = base.get("msi_stream_count", 0.0)
    file_rows = base.get("msi_file_rows_read", 0.0)
    component_rows = base.get("msi_component_rows_read", 0.0)
    declared_size_total = base.get("msi_file_declared_size_total_log1p", 0.0)
    custom_action_rows = base.get("msi_custom_action_rows", 0.0)
    file_table_decoded = base.get("msi_file_table_decoded", 0.0)
    properties_decoded = base.get("msi_package_properties_decoded", 0.0)
    custom_action_decoded = base.get("msi_custom_action_decoded", 0.0)
    extension_rows = base.get("msi_extension_rows", 0.0)
    icon_rows = base.get("msi_icon_rows", 0.0)
    service_install_rows = base.get("msi_service_install_rows", 0.0)
    shortcut_rows = base.get("msi_shortcut_rows", 0.0)
    directory_rows = base.get("msi_directory_rows", 0.0)
    upgrade_rows = base.get("msi_upgrade_rows", 0.0)
    launch_condition_rows = base.get("msi_launch_condition_rows", 0.0)
    registry_rows = base.get("msi_registry_rows", 0.0)

    decoded_structure_breadth = (
        (1.0 if file_table_decoded > 0 else 0.0)
        + (1.0 if properties_decoded > 0 else 0.0)
        + (1.0 if custom_action_decoded > 0 else 0.0)
        + (1.0 if extension_rows > 0 else 0.0)
        + (1.0 if icon_rows > 0 else 0.0)
        + (1.0 if service_install_rows > 0 else 0.0)
        + (1.0 if shortcut_rows > 0 else 0.0)
        + (1.0 if directory_rows > 0 else 0.0)
        + (1.0 if upgrade_rows > 0 else 0.0)
        + (1.0 if launch_condition_rows > 0 else 0.0)
        + (1.0 if registry_rows > 0 else 0.0)
    )

    derived: dict[str, float] = {
        "msi_stream_per_file_row": _safe_div(stream_count, max(file_rows, 1.0)),
        "msi_avg_declared_file_size_log1p": _safe_div(
            declared_size_total, max(file_rows, 1.0)
        ),
        "msi_component_per_file_row": _safe_div(
            component_rows, max(file_rows, 1.0)
        ),
        "msi_custom_action_per_file_row": _safe_div(
            custom_action_rows, max(file_rows, 1.0)
        ),
        "msi_decoded_structure_breadth": float(decoded_structure_breadth),
        "msi_stream_residual_vs_files": stream_count - file_rows,
        "msi_file_residual_vs_streams": file_rows - stream_count,
    }

    result: dict[str, float] = {}
    result.update(base)
    result.update(derived)

    # ---- Finalize: ensure every schema v2 key is present and finite ----
    from malguard.ml.msi_document_schema import MSI_FEATURE_NAMES_V2

    final: dict[str, float] = {}
    for name in MSI_FEATURE_NAMES_V2:
        v = result.get(name, 0.0)
        try:
            v = float(v)
        except (TypeError, ValueError):
            v = 0.0
        if not math.isfinite(v):
            v = 0.0
        final[name] = v

    return final
