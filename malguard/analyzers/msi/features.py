"""Feature vector for one MSI package: bounded, honest directory observations.

Same ``static_heuristic`` convention as the OOXML, legacy-Office, RTF, ODF and
ELF paths. Every key is a directory-level observation; two honesty keys state
the boundaries outright:

* ``table_contents_decoded`` is always ``False`` -- the database tables are
  inventoried by stream name only, never row-parsed, so no ``ProductName`` /
  ``CustomAction`` field content is ever reported this sprint.
* There is deliberately NO ``num_embedded_files`` key and NO
  ``network_indicators`` key: embedded cabinets, ``File`` table payloads and
  URL-like references live in stream bodies that the inventory never reads.

Nothing here turns an observation into a malware verdict: a ``CustomAction``
or ``InstallExecuteSequence`` table is as ordinary in legitimate installers
as it is in malicious ones, so none of the existing risk rules is applied.
"""

from __future__ import annotations

from pathlib import Path

from malguard.analyzers.msi.package import inspect_msi_file
from malguard.common.types import FeatureVector

MSI_ANALYSIS_MODE = "static_heuristic"

_HEADLINE_TABLES = (
    "property",
    "file",
    "component",
    "media",
    "binary",
    "customaction",
    "installexecutesequence",
    "installuisequence",
)


def extract_msi_features(file_path: Path) -> FeatureVector:
    summary = inspect_msi_file(file_path)
    recognized = set(summary.recognized_tables)
    return {
        "analysis_mode": MSI_ANALYSIS_MODE,
        "msi_cfb_inventory_readable": summary.inventory_readable,
        "msi_structurally_confirmed": summary.confirmed,
        "summary_information_stream_present": summary.summary_information_stream,
        "system_stream_count": len(summary.system_stream_names),
        "system_stream_names": summary.system_stream_names,
        "recognized_table_count": len(summary.recognized_tables),
        # headliner bools: observations only, never a verdict
        **{
            f"has_{table}_table": table in recognized
            for table in _HEADLINE_TABLES
        },
        "mangled_string_pool_present": summary.mangled_string_pool_present,
        "mangled_table_streams_present": summary.mangled_table_streams_present,
        "directory_stream_count": summary.stream_count,
        "directory_storage_count": summary.storage_count,
        "duplicate_stream_names": summary.duplicate_stream_names,
        "directory_stream_names": summary.stream_names,
        # ---- honesty keys: contents never read, properties never decoded ----
        "table_contents_decoded": summary.table_contents_decoded,
        "package_properties_decoded": False,
        # ---- structural validation and window honesty ----
        "structural_warnings": summary.structural_warnings,
        "file_size": summary.file_size,
        "in_window_bytes": summary.in_window_bytes,
        "window_truncated": summary.window_truncated,
    }
