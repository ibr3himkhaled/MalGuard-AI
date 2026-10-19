from __future__ import annotations

import time
from pathlib import PurePosixPath, PureWindowsPath

from config.settings import settings

PER_ANALYZER_MAX_SIZE: dict[str, int] = {
    "pe": 100 * 1024 * 1024,
    "apk": 200 * 1024 * 1024,
    "pdf": 50 * 1024 * 1024,
    "script": 10 * 1024 * 1024,
    "archive": 200 * 1024 * 1024,
    # Office Open XML packages and legacy Office OLE/CFB files sit with
    # documents, not with archives: the same ceiling as PDF, and nothing in
    # the upload or analysis pipelines changes.
    # Rich Text Format sits with the document formats as well: the same
    # ceiling as PDF, and nothing in the upload or analysis pipelines changes.
    "rtf": 50 * 1024 * 1024,
    # OpenDocument joins the document formats with the same ceiling; nothing
    # in the upload or analysis pipelines changes for any other type.
    "odf": 50 * 1024 * 1024,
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

    def __init__(self, raw_size: int) -> None:
        self.raw_size = raw_size
        self.started = time.monotonic()
        self.entries = 0
        self.total_uncompressed = 0
        self.unsafe_paths = 0
        self.truncated = False
        self.reason: str | None = None

    def _spend(self, reason: str) -> bool:
        self.truncated = True
        self.reason = reason
        return False

    def count_entry(self, name: str, declared_size: int) -> bool:
        """Account for one member. Returns False when inspection must stop."""
        if self.truncated:
            return False
        if self.entries >= settings.max_archive_entries:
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
