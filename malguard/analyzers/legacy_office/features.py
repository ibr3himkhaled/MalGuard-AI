"""Feature vector for one legacy Office (OLE/CFB) package: bounded, honest.

Every observable carries its own ``legacy``-scoped name. The only keys the
risk engine reads are the exact ones it already understands:
``has_vba_project`` (the same single +12 factor the OOXML analysis path uses,
never applied twice) and ``num_embedded_files``. Nothing else is mapped, so
malformed-ness stays a recorded warning and never becomes a score.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, cast

from malguard.analyzers.legacy_office.package import CfbSummary, inspect_cfb_file
from malguard.common.types import FeatureVector

ANALYSIS_MODE_STATIC_HEURISTIC = "static_heuristic"

#: Non-numeric labels carried beside the measurements. They identify how the
#: package was inspected; none is a model input, so diagnostics must not judge
#: their string values as feature types.
LEGACY_OFFICE_METADATA_KEYS: tuple[str, ...] = (
    "analysis_mode",
    "legacy_subtype",
    "subtype_evidence",
    "embedded_object_entries",
)

LEGACY_OFFICE_FEATURE_KEYS: tuple[str, ...] = (
    "analysis_mode",
    "legacy_subtype",
    "cfb_signature_valid",
    "directory_readable",
    "window_truncated",
    "directory_entry_count",
    "stream_count",
    "storage_count",
    "root_entry_present",
    "has_word_document_stream",
    "has_workbook_stream",
    "has_powerpoint_document_stream",
    "has_current_user_stream",
    "subtype_conflict",
    "subtype_evidence",
    "has_vba_project",
    "vba_name_count",
    "has_object_pool",
    "has_ole10native",
    "embedded_object_count",
    "embedded_object_entries",
    # ------ risk-engine-facing keys (exact existing conventions) ------
    "num_embedded_files",
)


def extract_legacy_office_features(file_path: Path) -> FeatureVector:
    """Run the bounded CFB inspection and lay out the feature vector."""
    summary = inspect_cfb_file(file_path)
    return cast(FeatureVector, _features_from_summary(summary))


def _features_from_summary(summary: CfbSummary) -> dict[str, Any]:
    return {
        "analysis_mode": ANALYSIS_MODE_STATIC_HEURISTIC,
        "legacy_subtype": summary.subtype,
        "cfb_signature_valid": summary.signature_valid,
        "directory_readable": summary.directory_readable,
        "window_truncated": summary.window_truncated,
        "directory_entry_count": len(summary.storages) + len(summary.streams),
        "stream_count": len(summary.streams),
        "storage_count": len(summary.storages),
        "root_entry_present": summary.root_entry_present,
        "has_word_document_stream": "worddocument" in set(summary.streams),
        "has_workbook_stream": "workbook" in set(summary.streams)
        or "book" in set(summary.streams),
        "has_powerpoint_document_stream": "powerpoint document" in set(summary.streams),
        "has_current_user_stream": "current user" in set(summary.streams),
        "subtype_conflict": summary.subtype_conflict,
        "subtype_evidence": summary.subtype_evidence,
        "has_vba_project": any(
            marker in set(summary.streams) | set(summary.storages)
            for marker in ("_vba_project_cur", "_vba_project", "vba")
        ),
        "vba_name_count": sum(
            1
            for name in set(summary.streams) | set(summary.storages)
            for marker in ("_vba_project_cur", "_vba_project", "vba")
            if marker in name
        ),
        "has_object_pool": "objectpool" in set(summary.storages),
        "has_ole10native": "ole10native" in set(summary.streams),
        "embedded_object_count": sum(
            1
            for name in set(summary.streams) | set(summary.storages)
            if name.startswith(("obj", "mbd", "ole10native"))
        ),
        # Directory paths beneath ObjectPool, so the finding cites the object and
        # its streams by name. Presence is structural context, never execution.
        "embedded_object_entries": [
            {"path": path, "type": kind, "size": size}
            for path, kind, size in summary.object_entries
        ],
        "num_embedded_files": sum(
            1
            for name in set(summary.streams) | set(summary.storages)
            if name.startswith(("obj", "mbd"))
        ),
    }
