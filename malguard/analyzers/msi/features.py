"""Feature vector for one MSI package: bounded, honest database observations.

Same ``static_heuristic`` convention as the OOXML, legacy-Office, RTF, ODF and
ELF paths. Every key is a structural observation or explicitly allowlisted
package metadata; the honesty keys state the boundaries outright:

* ``package_properties`` carries the *only* decoded values — the five
  allowlisted product metadata rows (``ProductName``, ``Manufacturer``,
  ``ProductVersion``, ``ProductCode``, ``UpgradeCode``) from a real read of
  the database structures, never from a byte-string scan. ``decoded`` is
  ``True`` only when the decode completed; ``status``/``detail``/``attempted``
  report every other outcome honestly. These are package *text*: they are
  never evidence of publisher identity (Authenticode is) and they never
  contribute to a risk score.
* ``table_contents_decoded`` is still always ``False`` — outside that
  Property allowlist no database table row (``CustomAction`` targets,
  ``File`` entries, ...) is ever decoded.
* There is deliberately NO ``num_embedded_files`` key and NO
  ``network_indicators`` key: embedded cabinets, ``File`` table payloads and
  URL-like references live in stream bodies the inventory never reads and
  no risk rule consumes.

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
        # ---- honesty keys: beyond the Property allowlist nothing is read ----
        "table_contents_decoded": summary.table_contents_decoded,
        # ---- allowlisted static package metadata (never a risk input) ----
        "package_properties_attempted": summary.package_properties_attempted,
        "package_properties_status": summary.package_properties_status,
        "package_properties_decoded": summary.package_properties_status == "decoded",
        "package_properties": dict(summary.package_properties),
        # ---- structural validation and window honesty ----
        "structural_warnings": summary.structural_warnings,
        "file_size": summary.file_size,
        "in_window_bytes": summary.in_window_bytes,
        "window_truncated": summary.window_truncated,
    }
