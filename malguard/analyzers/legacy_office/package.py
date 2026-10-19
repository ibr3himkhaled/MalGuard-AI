"""Bounded static inspection of OLE Compound File Binary packages.

Only the already-bounded CFB directory walker from
:class:`malguard.ml.document_features` is used -- there is no second parser,
and nothing here reads a stream body. The file's byte content is read once,
up to the shared 16 MiB analysis window (the same prefix the document-feature
path uses, because real OLE producers can place the directory sector late in
large files); every measurement outside the window is recorded as truncation
rather than guessed.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from malguard.ml.document_features import ANALYSIS_WINDOW, _ole_directory_inventory

#: (subtype, entry-name) markers. A marker must be the file's own *directory
#: entry*: embedded objects' internal streams never appear there, which is the
#: property that keeps a DOC embedding a spreadsheet from reading as XLS.
_LEGACY_SUBTYPE_MARKERS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("doc", ("worddocument",)),
    ("xls", ("workbook", "book")),
    ("ppt", ("powerpoint document", "current user")),
)

#: Storage-name prefixes counted as embedded-object entries inside an
#: ObjectPool, and the Ole10Native stream marker. Counted by name only.
_OBJECT_STORAGE_PREFIXES: tuple[str, ...] = ("obj", "mbd")
_OLE10NATIVE_MARKER = "ole10native"


@dataclass(frozen=True)
class CfbSummary:
    """Measured, bounded observations of one CFB container. Nothing invented."""

    signature_valid: bool
    directory_readable: bool
    window_truncated: bool
    file_size: int
    streams: tuple[str, ...]
    storages: tuple[str, ...]
    root_entry_present: bool
    subtype: str  # "doc" | "xls" | "ppt" | "undetermined"
    subtype_conflict: bool
    subtype_evidence: str


def _window(path: Path) -> bytes:
    """The bounded prefix the analyzer is allowed to parse."""
    with path.open("rb") as handle:
        return handle.read(ANALYSIS_WINDOW)


def inspect_cfb_file(file_path: Path) -> CfbSummary:
    window = _window(file_path)
    file_size = file_path.stat().st_size
    signature_valid = window.startswith(
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    )
    inventory = _ole_directory_inventory(window)
    if inventory is None:
        return CfbSummary(
            signature_valid=signature_valid,
            directory_readable=False,
            window_truncated=file_size > len(window),
            file_size=file_size,
            streams=(),
            storages=(),
            root_entry_present=False,
            subtype="undetermined",
            subtype_conflict=False,
            subtype_evidence="",
        )
    streams, storages, saw_root = inventory
    lowered = set(streams) | set(storages)

    families = [
        subtype
        for subtype, markers in _LEGACY_SUBTYPE_MARKERS
        if any(marker in lowered for marker in markers)
    ]
    evidence = ",".join(
        marker
        for subtype in families
        for marker in next(
            markers for known, markers in _LEGACY_SUBTYPE_MARKERS if known == subtype
        )
        if marker in lowered
    )
    subtype: str = families[0] if len(families) == 1 else "undetermined"
    return CfbSummary(
        signature_valid=signature_valid,
        directory_readable=True,
        window_truncated=file_size > len(window),
        file_size=file_size,
        streams=tuple(streams),
        storages=tuple(storages),
        root_entry_present=saw_root,
        subtype=subtype,
        subtype_conflict=len(families) > 1,
        subtype_evidence=evidence,
    )
