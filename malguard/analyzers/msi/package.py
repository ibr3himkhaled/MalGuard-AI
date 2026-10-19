"""Bounded static inventory of a Windows Installer database package.

An ``.msi`` is a Compound File Binary container whose directory lists the
database's system streams (``_Tables``, ``_StringPool``, ...) and table
streams (``Property``, ``CustomAction``, ...). This module reads *only* the
directory, with the project's single bounded CFB parser
(``malguard.ml.document_features._ole_directory_inventory``) over the shared
16 MiB analysis window, plus the MSI identity rules in
``malguard.ml.msi_streams``.

Deliberate boundaries, stated up front:

* **No table row is ever decoded.** Reading a table's *contents* requires the
  string pool, sector-chain stream reads and the row schema in
  ``_Columns`` -- a Windows Installer database engine in miniature. This
  sprint inventories the directory only, so every summary and feature key
  below is a directory-level observation; ``table_contents_decoded`` is
  permanently ``False`` and property values (``ProductName``,
  ``ProductVersion``, ...) are never reported.
* **No embedded cabinet is counted.** Cabinets live in stream *bodies*
  (and are referenced from the ``File`` table, which is inventory-only), so
  no honest count exists without stream reads. No ``num_embedded_files`` key
  is emitted and nothing is extracted, decompressed or followed.
* **No stream body is ever read**, so no content can execute, install or
  leave the machine.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from malguard.ml.document_features import _ole_directory_inventory
from malguard.ml.msi_streams import msi_identity_from_names

#: Directory names recorded per summary; the inventory of a real installer is
#: dozens of entries, so this cap is generous without being unbounded.
_MAX_RECORDED_STREAM_NAMES = 48


@dataclass
class MsiSummary:
    """One bounded, honest structural read of an MSI package."""

    inventory_readable: bool
    confirmed: bool
    summary_information_stream: bool
    system_stream_names: list[str] = field(default_factory=list)
    recognized_tables: list[str] = field(default_factory=list)
    mangled_string_pool_present: bool = False
    mangled_table_streams_present: bool = False
    stream_count: int = 0
    storage_count: int = 0
    duplicate_stream_names: int = 0
    stream_names: list[str] = field(default_factory=list)
    structural_warnings: list[str] = field(default_factory=list)
    table_contents_decoded: bool = False
    file_size: int = 0
    in_window_bytes: int = 0
    window_truncated: bool = False


def inspect_msi_file(file_path: Path) -> MsiSummary:
    """Structurally inspect, never execute or install, one MSI package.

    Reads the family's bounded inspection window (``MSI_INSPECTION_WINDOW``,
    aligned with the 50 MiB upload cap): real installer databases place the
    directory beyond the shared 16 MiB analysis window.
    """
    from malguard.ml.msi_streams import MSI_INSPECTION_WINDOW

    file_size = file_path.stat().st_size
    with open(file_path, "rb") as handle:
        window = handle.read(MSI_INSPECTION_WINDOW)
    return inspect_msi_bytes(window, file_size)


def inspect_msi_bytes(window: bytes, file_size: int | None = None) -> MsiSummary:
    """Inspect an in-memory analysis window of one MSI package."""
    size = file_size if file_size is not None else len(window)
    window_truncated = size > len(window)
    inventory = _ole_directory_inventory(window)
    if inventory is None:
        # Malformed, truncated or non-CFB content: an honest unreadable
        # summary, never a guessed structure.
        return MsiSummary(
            inventory_readable=False,
            confirmed=False,
            summary_information_stream=False,
            structural_warnings=["cfb_directory_unreadable"],
            file_size=size,
            in_window_bytes=len(window),
            window_truncated=window_truncated,
        )
    streams, storages, _ = inventory
    identity = msi_identity_from_names(streams, storages)
    return MsiSummary(
        inventory_readable=True,
        confirmed=identity.confirmed,
        summary_information_stream=identity.summary_information_stream,
        system_stream_names=identity.system_stream_names,
        recognized_tables=identity.recognized_tables,
        mangled_string_pool_present=identity.mangled_string_pool_present,
        mangled_table_streams_present=identity.mangled_table_streams_present,
        stream_count=identity.stream_count,
        storage_count=identity.storage_count,
        duplicate_stream_names=identity.duplicate_stream_names,
        stream_names=streams[:_MAX_RECORDED_STREAM_NAMES],
        file_size=size,
        in_window_bytes=len(window),
        window_truncated=window_truncated,
    )
