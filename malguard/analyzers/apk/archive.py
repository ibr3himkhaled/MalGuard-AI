"""Bounded, read-only inspection of an APK's ZIP entries.

An APK is a ZIP container. Its whole-file Shannon entropy is therefore mostly a
measurement of how well the package happened to compress, not evidence about
the code inside. This module adds the missing distinction:

* the container entropy is reported as measured (by the universal extractor),
  and is never treated as a malicious structural signal by itself;
* each entry gets its declared sizes, method, compression ratio, measured
  entropy (over a bounded sample), and explicit encrypted/over-compressed flags;
* only encrypted or over-compressed entries are surfaced as suspicious, because
  ordinary compressed DEX/resource/asset entries are expected to look dense.

Safety: the central directory is checked by the shared ``inspect_zip_metadata``
preflight, entries are charged against ``ArchiveBudget`` (count, declared
decompressed total, ratio, time), decompression reads are capped per entry and
in total, member names are checked for traversal, and nothing is written to
disk. Nested archives are recorded but never traversed.
"""

from __future__ import annotations

import math
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from config.settings import settings
from malguard.common.utils.logger import get_logger
from malguard.security.limits import (
    ArchiveBudget,
    inspect_zip_metadata,
    is_safe_archive_member_name,
)

logger = get_logger("apk_archive")

#: Per-entry decompression sample used for the entropy measurement. Entropy over
#: the first 256 KiB is enough to tell a dense/encrypted blob from ordinary
#: content without paying for the whole entry.
ENTROPY_SAMPLE_BYTES = 256 * 1024
#: Total decompressed bytes read across one archive inspection.
MAX_TOTAL_SAMPLE_BYTES = 16 * 1024 * 1024
#: Bound for the manifest entry read (the permission parser has its own bound).
MANIFEST_READ_BOUND = 2 * 1024 * 1024

#: Entries serialized into the stored feature payload. The inspection itself
#: still walks every bounded entry (``has_dex``/``has_native_code`` need the
#: full list); this only keeps one analysis row from carrying a multi-megabyte
#: JSON document.
MAX_REPORTED_ENTRIES = 512
#: Suspicious entries are rare by construction, but a crafted package could
#: declare thousands of unsafe names. The count stays exact; the names are
#: bounded for display.
MAX_REPORTED_SUSPICIOUS = 64

_ARCHIVE_MEMBER_EXTS = (".zip", ".jar", ".apk", ".aar", ".apks")


@dataclass(frozen=True)
class ApkEntry:
    name: str
    compressed_size: int
    uncompressed_size: int
    method: int
    ratio: float | None
    entropy: float | None
    encrypted: bool
    over_compressed: bool
    unsafe_name: bool
    nested_archive: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "compressed_size": self.compressed_size,
            "uncompressed_size": self.uncompressed_size,
            "method": self.method,
            "ratio": None if self.ratio is None else round(self.ratio, 2),
            "entropy": None if self.entropy is None else round(self.entropy, 4),
            "encrypted": self.encrypted,
            "over_compressed": self.over_compressed,
            "unsafe_name": self.unsafe_name,
            "nested_archive": self.nested_archive,
        }


@dataclass
class ApkArchiveInspection:
    readable: bool = False
    truncated: bool = False
    reason: str | None = None
    entry_count: int = 0
    total_uncompressed: int = 0
    entries: list[ApkEntry] = field(default_factory=list)
    max_entry_entropy: float | None = None
    mean_entry_entropy: float | None = None
    suspicious_entries: list[ApkEntry] = field(default_factory=list)
    manifest_payload: bytes | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "readable": self.readable,
            "truncated": self.truncated,
            "reason": self.reason,
            "entry_count": self.entry_count,
            # Entries actually inspected (walked) for this report. Equal to
            # ``entry_count`` unless a safety budget stopped the walk early.
            "inspected_entry_count": len(self.entries),
            "reported_entry_count": min(len(self.entries), MAX_REPORTED_ENTRIES),
            # ``entries_truncated`` is the historical name for "the detailed
            # listing was cut by the reporting cap". ``truncated`` above means
            # the archive itself could not be fully inspected. Keep both apart.
            "entries_truncated": len(self.entries) > MAX_REPORTED_ENTRIES,
            "evidence_listing_limit": MAX_REPORTED_ENTRIES,
            "evidence_listing_truncated": len(self.entries) > MAX_REPORTED_ENTRIES,
            "total_uncompressed": self.total_uncompressed,
            "entries": [
                entry.to_dict()
                for entry in self.entries[:MAX_REPORTED_ENTRIES]
            ],
            "max_entry_entropy": (
                None
                if self.max_entry_entropy is None
                else round(self.max_entry_entropy, 4)
            ),
            "mean_entry_entropy": (
                None
                if self.mean_entry_entropy is None
                else round(self.mean_entry_entropy, 4)
            ),
            "suspicious_entry_count": len(self.suspicious_entries),
            "suspicious_entries_truncated": (
                len(self.suspicious_entries) > MAX_REPORTED_SUSPICIOUS
            ),
            "suspicious_entries": [
                entry.to_dict()
                for entry in self.suspicious_entries[:MAX_REPORTED_SUSPICIOUS]
            ],
        }


def shannon_entropy(data: bytes) -> float:
    """Shannon entropy in bits/byte (0.0 for empty input)."""
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    length = len(data)
    entropy = 0.0
    for count in counts:
        if count:
            probability = count / length
            entropy -= probability * math.log2(probability)
    return entropy


def inspect_apk_archive(file_path: Path) -> ApkArchiveInspection:
    """Inspect an APK's ZIP entries without extracting or executing anything."""
    try:
        raw_size = file_path.stat().st_size
    except OSError:
        return ApkArchiveInspection(reason="file could not be statted")

    metadata = inspect_zip_metadata(
        file_path, max_entries=settings.max_apk_archive_entries
    )
    if metadata.error:
        return ApkArchiveInspection(
            readable=False, reason=f"central directory: {metadata.error}"
        )
    if metadata.truncated:
        return ApkArchiveInspection(
            readable=False,
            truncated=True,
            reason=metadata.reason or "central directory exceeds the bound",
        )

    result = ApkArchiveInspection(readable=True)
    budget = ArchiveBudget(
        raw_size, max_entries=settings.max_apk_archive_entries
    )
    entropies: list[float] = []
    sampled_total = 0
    manifest: bytes | None = None

    try:
        with zipfile.ZipFile(file_path, "r") as archive:
            for info in archive.infolist():
                if info.is_dir():
                    continue
                if not budget.within_time_budget():
                    break

                compressed = max(int(info.compress_size), 0)
                uncompressed = max(int(info.file_size), 0)
                ratio = (uncompressed / compressed) if compressed else None
                encrypted = bool(info.flag_bits & 0x1)
                over_compressed = (
                    ratio is not None
                    and ratio > settings.max_decompression_ratio
                )
                unsafe = not is_safe_archive_member_name(info.filename)
                nested = info.filename.lower().endswith(_ARCHIVE_MEMBER_EXTS)

                if (
                    manifest is None
                    and info.filename == "AndroidManifest.xml"
                    and uncompressed <= MANIFEST_READ_BOUND
                ):
                    manifest = _read_member(
                        archive, info, MANIFEST_READ_BOUND
                    )

                entropy: float | None = None
                if (
                    not encrypted
                    and uncompressed > 0
                    and sampled_total < MAX_TOTAL_SAMPLE_BYTES
                ):
                    sample_cap = min(
                        uncompressed,
                        ENTROPY_SAMPLE_BYTES,
                        MAX_TOTAL_SAMPLE_BYTES - sampled_total,
                    )
                    sample = _read_member(archive, info, sample_cap)
                    if sample:
                        entropy = shannon_entropy(sample)
                        sampled_total += len(sample)
                        entropies.append(entropy)

                entry = ApkEntry(
                    name=info.filename,
                    compressed_size=compressed,
                    uncompressed_size=uncompressed,
                    method=int(info.compress_type),
                    ratio=ratio,
                    entropy=entropy,
                    encrypted=encrypted,
                    over_compressed=over_compressed,
                    unsafe_name=unsafe,
                    nested_archive=nested,
                )
                # Record the entry before charging the budget: when an entry
                # itself trips a bound, it is the evidence worth reporting, not
                # a silently missing row.
                result.entries.append(entry)
                if encrypted or over_compressed or unsafe:
                    result.suspicious_entries.append(entry)
                if not budget.count_entry(info.filename, info.file_size):
                    break
    except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
        logger.warning("APK archive inspection failed for %s: %s", file_path, exc)
        result.truncated = True
        result.reason = f"{type(exc).__name__}: {exc}"
        return result

    result.manifest_payload = manifest
    result.entry_count = budget.entries
    result.total_uncompressed = budget.total_uncompressed
    if budget.truncated:
        result.truncated = True
        result.reason = budget.reason
    if entropies:
        result.max_entry_entropy = max(entropies)
        result.mean_entry_entropy = sum(entropies) / len(entropies)
    return result


def _read_member(
    archive: zipfile.ZipFile, info: zipfile.ZipInfo, limit: int
) -> bytes | None:
    """Read at most ``limit`` decompressed bytes from one member."""
    if limit <= 0:
        return None
    try:
        with archive.open(info) as member:
            return member.read(limit)
    except (RuntimeError, zipfile.BadZipFile, OSError):
        # RuntimeError is how zipfile reports an encrypted member.
        return None


__all__ = [
    "ApkArchiveInspection",
    "ApkEntry",
    "ENTROPY_SAMPLE_BYTES",
    "MAX_TOTAL_SAMPLE_BYTES",
    "inspect_apk_archive",
    "shannon_entropy",
]
