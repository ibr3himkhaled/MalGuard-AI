"""Content-first archive format identification.

The uploaded filename is never evidence of the container format: the same
bytes can arrive under any suffix. Both the analyzer's generic archive scan and
the executor's model routing use this single detector so they cannot disagree
about which parser is compatible with the upload.
"""

from __future__ import annotations

from pathlib import Path

#: Shortest header we need for TAR's ``ustar`` marker.
HEADER_BYTES = 262


def detect_archive_format_from_bytes(header: bytes) -> str | None:
    """Return ``zip``, ``rar``, ``7z``, ``tar``, ``gzip`` or ``None``."""
    if len(header) < 4:
        return None
    if header[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return "zip"
    if header[:6] == b"Rar!\x1a\x07":
        return "rar"
    if header[:6] == b"7z\xbc\xaf\x27\x1c":
        return "7z"
    if header[:2] == b"\x1f\x8b":
        return "gzip"
    if header[257:262] == b"ustar":
        return "tar"
    return None


def detect_archive_format(path: Path) -> str | None:
    """Identify an archive by magic bytes only; unreadable files are unknown."""
    try:
        with open(path, "rb") as fh:
            header = fh.read(HEADER_BYTES)
    except OSError:
        return None
    return detect_archive_format_from_bytes(header)
