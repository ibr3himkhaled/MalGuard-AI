from __future__ import annotations

import struct
import time
import zlib
from dataclasses import dataclass, replace
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

from config.settings import settings
from malguard.core.exceptions import FileTooLarge

PER_ANALYZER_MAX_SIZE: dict[str, int] = {
    "pe": 100 * 1024 * 1024,
    "apk": 200 * 1024 * 1024,
    "pdf": 50 * 1024 * 1024,
    "script": 10 * 1024 * 1024,
    "archive": 200 * 1024 * 1024,
    # Office Open XML packages and legacy Office OLE/CFB files sit with
    # documents, not with archives: the same ceiling as PDF, and nothing in
    # the upload or analysis pipelines changes.
    # Linux ELF binaries join the static-analysis families with the same
    # ceiling; nothing in the upload or analysis pipelines changes for any
    # other type.
    "elf": 50 * 1024 * 1024,
    # Windows Installer databases join the static-only families with the same
    # ceiling; nothing in the upload or analysis pipelines changes for any
    # other type.
    "msi": 50 * 1024 * 1024,
    "ooxml": 50 * 1024 * 1024,
    "legacy_office": 50 * 1024 * 1024,
}


def get_max_size_for_analyzer(analyzer_type: str) -> int:
    return PER_ANALYZER_MAX_SIZE.get(analyzer_type, settings.max_upload_bytes)


def enforce_size_limit(size: int, analyzer_type: str) -> int:
    """Reject a file that exceeds the central per-format ceiling.

    Raises the established :class:`FileTooLarge` so every caller reports a
    controlled rejection instead of feeding an oversized sample to a parser.
    """
    limit = get_max_size_for_analyzer(analyzer_type)
    if size > limit:
        raise FileTooLarge(size, limit)
    return size


def analyze_path_type(file_path: str | Path, declared_type: str | None = None) -> str:
    """Return the content-detected analyzer family for ``file_path``.

    The extension is never the basis when content can be inspected. Falls back
    to ``declared_type`` only when detection cannot make a valid decision.
    """
    from malguard.core.file_type_detector import file_type_detector

    try:
        validation = file_type_detector.detect(Path(file_path))
    except Exception:  # noqa: BLE001 - detection itself must not crash the check
        validation = None
    if validation is not None and validation.valid and validation.file_type:
        return validation.file_type
    return declared_type or "unknown"


def enforce_path_size_limit(
    file_path: str | Path,
    declared_type: str | None = None,
    *,
    detected_type: str | None = None,
) -> int:
    """Filesystem-metadata size check against the detected format's ceiling.

    The global upload ceiling is checked first, from ``stat`` alone, so a body
    far beyond every format limit is refused before content classification.
    Callers that already classified the content (the upload boundary, the
    analysed job) pass ``detected_type``: the detector is then not run a second
    time in the API process, the executor, or the worker.

    A path that cannot be statted is not a size violation: the caller's own
    missing-upload handling reports it, and the size policy stays about size.
    """
    path = Path(file_path)
    try:
        size = path.stat().st_size
    except OSError:
        return 0
    if size > settings.max_upload_bytes:
        raise FileTooLarge(size, settings.max_upload_bytes)
    detected = detected_type or analyze_path_type(path, declared_type)
    return enforce_size_limit(size, detected)


#: ZIP end-of-central-directory and ZIP64 records. All little-endian.
_ZIP_EOCD = b"PK\x05\x06"
_ZIP64_EOCD = b"PK\x06\x06"
_ZIP64_LOCATOR = b"PK\x06\x07"
_ZIP_EOCD_SIZE = 22
_ZIP64_EOCD_SIZE = 56
_ZIP64_LOCATOR_SIZE = 20
_ZIP_EOCD_MAX_COMMENT = 65_535
_ZIP_TAIL_BYTES = _ZIP_EOCD_SIZE + _ZIP64_LOCATOR_SIZE + _ZIP_EOCD_MAX_COMMENT


@dataclass(frozen=True)
class ArchiveExtractionStatus:
    """Completeness of one archive ML feature extraction.

    Numeric features cannot carry "the walk stopped early" without inventing a
    value, so the authoritative completeness signal travels beside the vector.
    A model is never asked to score a status that is not ``complete``.
    """

    readable: bool = False
    truncated: bool = False
    reason: str | None = None

    @property
    def complete(self) -> bool:
        return self.readable and not self.truncated

    def to_dict(self) -> dict[str, Any]:
        return {
            "readable": self.readable,
            "truncated": self.truncated,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class ZipMetadata:
    """Declared central-directory shape, read without materialising it."""

    entries: int | None = None
    central_directory_size: int | None = None
    central_directory_offset: int | None = None
    truncated: bool = False
    reason: str | None = None
    error: str | None = None


def _source_size(source: Any) -> int | None:
    if isinstance(source, (bytes, bytearray, memoryview)):
        return len(source)
    if hasattr(source, "seek") and hasattr(source, "tell"):
        try:
            position = source.tell()
            source.seek(0, 2)
            size = source.tell()
            source.seek(position)
            return int(size)
        except (OSError, ValueError):
            return None
    try:
        return Path(source).stat().st_size
    except OSError:
        return None


def _read_region(source: Any, offset: int, size: int) -> bytes | None:
    if offset < 0 or size < 0:
        return None
    if isinstance(source, (bytes, bytearray, memoryview)):
        data = bytes(source)
        return data[offset : offset + size]
    if hasattr(source, "seek") and hasattr(source, "read"):
        try:
            position = source.tell()
            source.seek(offset)
            data = source.read(size)
            source.seek(position)
            return data if isinstance(data, bytes) else bytes(data)
        except (OSError, ValueError):
            return None
    try:
        with open(source, "rb") as handle:
            handle.seek(offset)
            return handle.read(size)
    except OSError:
        return None


def inspect_zip_metadata(
    source: Any,
    *,
    max_entries: int | None = None,
    max_directory_bytes: int | None = None,
) -> ZipMetadata:
    """Read the EOCD/ZIP64 declaration before ``zipfile.ZipFile`` materialises it.

    ``zipfile`` reads every declared central-directory record when it is
    constructed. An attacker controls both the entry count and the record
    lengths, so the declaration is checked here first: the walk and digest are
    then bounded by the configured entry and metadata budgets rather than by
    whatever the file claims. A preflight failure is an explicit truncation,
    not a silent empty archive.
    """
    total = _source_size(source)
    if total is None:
        return ZipMetadata(error="unreadable_source")
    if total < _ZIP_EOCD_SIZE:
        return ZipMetadata(error="end_of_central_directory_missing")

    tail_start = max(0, total - _ZIP_TAIL_BYTES)
    tail = _read_region(source, tail_start, total - tail_start)
    if not tail:
        return ZipMetadata(error="unreadable_source")
    index = tail.rfind(_ZIP_EOCD)
    if index < 0 or index + _ZIP_EOCD_SIZE > len(tail):
        return ZipMetadata(error="end_of_central_directory_missing")

    eocd = tail[index : index + _ZIP_EOCD_SIZE]
    entries = struct.unpack_from("<H", eocd, 10)[0]
    directory_size = struct.unpack_from("<I", eocd, 12)[0]
    directory_offset = struct.unpack_from("<I", eocd, 16)[0]

    if (
        entries == 0xFFFF
        or directory_size == 0xFFFFFFFF
        or directory_offset == 0xFFFFFFFF
    ):
        locator_index = index - _ZIP64_LOCATOR_SIZE
        locator = (
            tail[locator_index:index] if locator_index >= 0 else b""
        )
        if not locator.startswith(_ZIP64_LOCATOR):
            return ZipMetadata(
                truncated=True, reason="zip64_locator_missing"
            )
        zip64_offset = struct.unpack_from("<Q", locator, 8)[0]
        record = _read_region(source, zip64_offset, _ZIP64_EOCD_SIZE)
        if (
            record is None
            or len(record) < _ZIP64_EOCD_SIZE
            or not record.startswith(_ZIP64_EOCD)
        ):
            return ZipMetadata(
                truncated=True, reason="zip64_end_of_central_directory_invalid"
            )
        entries = struct.unpack_from("<Q", record, 32)[0]
        directory_size = struct.unpack_from("<Q", record, 40)[0]
        directory_offset = struct.unpack_from("<Q", record, 48)[0]

    metadata = ZipMetadata(
        entries=int(entries),
        central_directory_size=int(directory_size),
        central_directory_offset=int(directory_offset),
    )

    limit_entries = (
        settings.max_archive_entries if max_entries is None else max_entries
    )
    limit_directory = (
        settings.max_zip_central_directory_bytes
        if max_directory_bytes is None
        else max_directory_bytes
    )

    if metadata.entries > limit_entries:
        return replace(metadata, truncated=True, reason="max_archive_entries")
    if metadata.central_directory_size > limit_directory:
        return replace(
            metadata,
            truncated=True,
            reason="max_zip_central_directory_bytes",
        )
    if metadata.central_directory_offset + metadata.central_directory_size > total:
        return replace(
            metadata,
            truncated=True,
            reason="central_directory_out_of_bounds",
        )
    return metadata


@dataclass(frozen=True)
class SevenZipMetadata:
    """Bounded 7z start-header declaration, read before py7zr is constructed."""

    next_header_offset: int | None = None
    next_header_size: int | None = None
    truncated: bool = False
    reason: str | None = None
    error: str | None = None


_SEVEN_ZIP_MAGIC = b"7z\xbc\xaf\x27\x1c"
_SEVEN_ZIP_START_HEADER_SIZE = 32


def inspect_7z_metadata(
    source: Any, *, max_header_bytes: int | None = None
) -> SevenZipMetadata:
    """Validate and bound the 7z start header before a parser materialises it.

    py7zr decodes the next header during ``SevenZipFile`` construction. The
    encoded next-header length is attacker-controlled, so this check refuses
    oversized declarations before that constructor can allocate from them.
    """
    total = _source_size(source)
    if total is None:
        return SevenZipMetadata(
            truncated=True,
            reason="7z_source_unreadable",
            error="unreadable_source",
        )
    if total < _SEVEN_ZIP_START_HEADER_SIZE:
        return SevenZipMetadata(truncated=True, reason="7z_start_header_missing")
    header = _read_region(source, 0, _SEVEN_ZIP_START_HEADER_SIZE)
    if header is None or len(header) != _SEVEN_ZIP_START_HEADER_SIZE:
        return SevenZipMetadata(truncated=True, reason="7z_start_header_unreadable")
    if not header.startswith(_SEVEN_ZIP_MAGIC):
        return SevenZipMetadata(truncated=True, reason="7z_signature_invalid")

    expected_crc = struct.unpack_from("<I", header, 8)[0]
    start_header = header[12:32]
    if (zlib.crc32(start_header) & 0xFFFFFFFF) != expected_crc:
        return SevenZipMetadata(truncated=True, reason="7z_start_header_crc_invalid")

    next_offset, next_size, _next_crc = struct.unpack_from("<QQI", header, 12)
    limit = (
        settings.max_zip_central_directory_bytes
        if max_header_bytes is None
        else max_header_bytes
    )
    if next_size > limit:
        return SevenZipMetadata(
            next_header_offset=next_offset,
            next_header_size=next_size,
            truncated=True,
            reason="max_7z_header_bytes",
        )
    next_header_start = _SEVEN_ZIP_START_HEADER_SIZE + next_offset
    if next_header_start > total or next_size > total - next_header_start:
        return SevenZipMetadata(
            next_header_offset=next_offset,
            next_header_size=next_size,
            truncated=True,
            reason="7z_next_header_out_of_bounds",
        )
    return SevenZipMetadata(
        next_header_offset=next_offset,
        next_header_size=next_size,
    )


def is_within_archive_depth(current_depth: int) -> bool:
    return current_depth <= settings.max_archive_depth


def is_within_decompression_ratio(original_size: int, decompressed_size: int) -> bool:
    if original_size == 0:
        return True
    ratio = decompressed_size / original_size
    return ratio <= settings.max_decompression_ratio


def is_safe_archive_member_name(name: str) -> bool:
    """True only for member names that resolve inside the extraction root.

    Rejects absolute paths, drive letters, UNC prefixes and any ``..`` hop, so
    a crafted archive cannot write outside the temporary directory it is
    inspected in.
    """
    if not name or name.startswith(("/", "\\")):
        return False
    if ".." in PurePosixPath(name).parts or ".." in PureWindowsPath(name).parts:
        return False
    if ":" in name:
        return False
    return True


class ArchiveBudget:
    """Truncating budget for one archive inspection.

    The loops in :mod:`malguard.analyzers.archive.features` stop as soon as a
    budget is spent and set ``truncated``; they never keep reading just to
    produce a complete-looking number.
    """

    def __init__(self, raw_size: int, *, max_entries: int | None = None) -> None:
        self.raw_size = raw_size
        # Resolved at construction from the live settings so a test or an
        # operator tuning the bound is honoured; the generic archive budget is
        # the default and an APK caller passes its own ceiling.
        self.max_entries = (
            settings.max_archive_entries if max_entries is None else max_entries
        )
        self.started = time.monotonic()
        self.entries = 0
        self.total_uncompressed = 0
        self.unsafe_paths = 0
        self.truncated = False
        self.reason: str | None = None
        #: Member-head inspection accounting, separate from the listing budget:
        #: the listing is cheap and must not be starved by the head reads.
        self.inspected = 0
        self.inspection_bytes = 0
        self.inspection_started = time.monotonic()

    def member_inspection_blocked(self) -> str | None:
        """Why no further member head may be read, or ``None`` when it may."""
        if self.inspected >= int(settings.max_archive_members_inspected):
            return "budget_count"
        if self.inspection_bytes >= int(settings.max_archive_inspection_bytes):
            return "budget_bytes"
        if (
            time.monotonic() - self.inspection_started
            > float(settings.max_archive_inspection_seconds)
        ):
            return "budget_time"
        return None

    def charge_member_inspection(self, size: int) -> None:
        self.inspected += 1
        self.inspection_bytes += max(int(size), 0)

    def _spend(self, reason: str) -> bool:
        self.truncated = True
        self.reason = reason
        return False

    def count_entry(self, name: str, declared_size: int) -> bool:
        """Account for one member. Returns False when inspection must stop."""
        if self.truncated:
            return False
        if self.entries >= self.max_entries:
            return self._spend("max_archive_entries")
        self.entries += 1
        if not is_safe_archive_member_name(name):
            self.unsafe_paths += 1
            return True
        self.total_uncompressed += max(declared_size, 0)
        if self.total_uncompressed > settings.max_total_extracted_bytes:
            return self._spend("max_total_extracted_mb")
        if not is_within_decompression_ratio(self.raw_size, self.total_uncompressed):
            return self._spend("max_decompression_ratio")
        return True

    def within_time_budget(self) -> bool:
        if self.truncated:
            return False
        if time.monotonic() - self.started > settings.archive_time_budget_seconds:
            return self._spend("archive_time_budget_seconds")
        return True


ARCHIVE_DEPTH_LIMIT = settings.max_archive_depth
DECOMPRESSION_RATIO_LIMIT = settings.max_decompression_ratio
ANALYSIS_TIMEOUT = settings.analysis_timeout_seconds
ARCHIVE_ENTRY_LIMIT = settings.max_archive_entries
ARCHIVE_TOTAL_EXTRACTED_LIMIT = settings.max_total_extracted_bytes
ARCHIVE_TIME_BUDGET = settings.archive_time_budget_seconds
