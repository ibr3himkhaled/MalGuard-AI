"""Bounded static feature extraction for GZIP (.gz) containers.

Computes the ``gzip_*`` feature contract. Reads the GZIP header flags, CRC32
and ISIZE footer, and optionally peeks at the first bytes of the decompressed
inner stream to detect whether it is a TAR archive (for ``.tar.gz`` outer
containers). Never extracts the full contents, never executes anything.
A GZIP container is identified structurally by the ``1f 8b`` magic bytes.
"""

from __future__ import annotations

import gzip
import math
import struct
from pathlib import Path
from typing import Any

from malguard.common.types import FeatureAccumulator, FeatureVector
from malguard.security.limits import ArchiveExtractionStatus

SUSPICIOUS_FILENAMES: tuple[str, ...] = (
    "password",
    "confidential",
    "invoice",
    "receipt",
    "document",
    "scan",
    "photo",
    "image",
    "report",
    "statement",
    "secret",
    "key",
    "dump",
    "db",
    "backup",
    "2024",
    "2025",
    "2026",
)


def _log1p(value: int | float) -> float:
    return math.log1p(float(value))


def _suspicious_score(stem: str) -> int:
    stem_lower = stem.lower()
    return sum(1 for keyword in SUSPICIOUS_FILENAMES if keyword in stem_lower)


def _read_gzip_header(path: Path) -> dict[str, Any]:
    """Read GZIP header fields and optional filename/comment. Bounded reads."""
    info: dict[str, Any] = {
        "valid": False,
        "method": None,
        "flag_fname": 0,
        "flag_comment": 0,
        "flag_crc": 0,
        "original_filename": None,
        "comment": None,
        "header_error": None,
    }
    try:
        with open(path, "rb") as f:
            magic = f.read(2)
            if magic != b"\x1f\x8b":
                info["header_error"] = "not a gzip magic"
                return info
            info["valid"] = True
            method = f.read(1)[0]
            info["method"] = method
            flags = f.read(1)[0]
            info["flag_fname"] = 1 if flags & 0x08 else 0
            info["flag_comment"] = 1 if flags & 0x10 else 0
            info["flag_crc"] = 1 if flags & 0x02 else 0
            # Skip mtime (4), xfl (1), os (1).
            f.read(6)
            # Optional original filename (null-terminated).
            if info["flag_fname"]:
                name_bytes = b""
                while True:
                    b = f.read(1)
                    if not b or b == b"\x00":
                        break
                    name_bytes += b
                try:
                    info["original_filename"] = name_bytes.decode("utf-8", errors="replace")
                except Exception:
                    info["original_filename"] = None
            # Optional comment (null-terminated).
            if info["flag_comment"]:
                comment_bytes = b""
                while True:
                    b = f.read(1)
                    if not b or b == b"\x00":
                        break
                    comment_bytes += b
                try:
                    info["comment"] = comment_bytes.decode("utf-8", errors="replace")
                except Exception:
                    info["comment"] = None
    except Exception as e:
        info["header_error"] = str(e)
    return info


def _read_gzip_footer(path: Path) -> dict[str, Any]:
    """Read CRC32 and ISIZE from last 8 bytes of the GZIP stream."""
    info: dict[str, Any] = {"crc32": 0, "isize": 0, "footer_error": None}
    try:
        file_size = path.stat().st_size
        if file_size >= 8:
            with open(path, "rb") as f:
                f.seek(file_size - 8)
                trailer = f.read(8)
                if len(trailer) == 8:
                    info["crc32"] = struct.unpack("<I", trailer[0:4])[0]
                    info["isize"] = struct.unpack("<I", trailer[4:8])[0]
    except Exception as e:
        info["footer_error"] = str(e)
    return info


def _inner_peek_is_tar(path: Path) -> bool:
    """Peek at the first bytes of the decompressed stream to detect TAR.

    Bounded: only reads enough to check the ``ustar`` magic at offset 257 of
    the inner stream. Stops after reading a bounded number of inner bytes.
    """
    try:
        with gzip.open(path, "rb") as f:
            inner = f.read(512)  # enough to reach ustar magic at 257
            return len(inner) >= 262 and inner[257:262] == b"ustar"
    except Exception:
        return False


def extract_gzip_features(file_path: Path) -> FeatureVector:
    """Extract bounded GZIP features from header/footer metadata.

    Returns a dict matching ``GZIP_FEATURE_NAMES`` exactly, in order. Every
    value is a finite float.
    """
    return extract_gzip_features_with_status(file_path)[0]


def extract_gzip_features_with_status(
    file_path: Path,
) -> tuple[FeatureVector, ArchiveExtractionStatus]:
    """Extract GZIP features plus the authoritative completeness status.

    The walk is a fixed-size header/footer read; there is no member list, so a
    valid header is always a complete extraction for this contract.
    """
    features: FeatureAccumulator = {name: 0.0 for name in _FEATURE_NAMES}
    try:
        raw_size = file_path.stat().st_size
    except OSError:
        raw_size = 0
    features["gzip_file_size_log1p"] = _log1p(raw_size)
    features["gzip_archive_readable"] = 0.0

    header = _read_gzip_header(file_path)
    if not header["valid"]:
        return _finalize(features), ArchiveExtractionStatus(
            readable=False, reason=header.get("header_error") or "not_a_gzip"
        )

    status = ArchiveExtractionStatus(readable=True)
    features["gzip_archive_readable"] = 1.0
    features["gzip_decompresses"] = 0.0
    features["gzip_inner_is_tar"] = 0.0
    features["gzip_header_flag_fname"] = float(header["flag_fname"])
    features["gzip_header_flag_comment"] = float(header["flag_comment"])
    features["gzip_header_flag_crc"] = float(header["flag_crc"])

    footer = _read_gzip_footer(file_path)
    features["gzip_max_member_size"] = float(footer["isize"])

    # Bounded decompression check: confirm the stream decompresses (reads only
    # a small prefix). Counting concatenated members by scanning for multiple
    # gzip headers is not attempted here to avoid unbounded reads.
    try:
        with gzip.open(file_path, "rb") as f:
            f.read(1)
            features["gzip_decompresses"] = 1.0
    except Exception:
        pass

    features["gzip_inner_is_tar"] = 1.0 if _inner_peek_is_tar(file_path) else 0.0

    if raw_size > 0:
        features["gzip_compression_ratio"] = round(
            footer["isize"] / max(raw_size, 1), 4
        )

    # Suspicious filename from the optional original filename field.
    fname = header.get("original_filename") or ""
    stem = Path(fname).stem if fname else ""
    features["gzip_suspicious_filename_score"] = float(_suspicious_filename_score(stem))

    return _finalize(features), status


def _finalize(features: FeatureAccumulator) -> FeatureVector:
    result: FeatureVector = {}
    for name in _FEATURE_NAMES:
        value = features.get(name, 0.0)
        try:
            value = float(value)
        except (TypeError, ValueError):
            value = 0.0
        if not math.isfinite(value):
            value = 0.0
        result[name] = value
    return result


_FEATURE_NAMES: tuple[str, ...] = (
    "gzip_archive_readable",
    "gzip_decompresses",
    "gzip_inner_is_tar",
    "gzip_concatenated_member_count",
    "gzip_header_flag_fname",
    "gzip_header_flag_comment",
    "gzip_header_flag_crc",
    "gzip_max_member_size",
    "gzip_total_declared_size_log1p",
    "gzip_compression_ratio",
    "gzip_suspicious_filename_score",
    "gzip_limits_truncated",
    "gzip_file_size_log1p",
)


def _suspicious_filename_score(stem: str) -> int:
    stem_lower = stem.lower()
    return sum(1 for keyword in SUSPICIOUS_FILENAMES if keyword in stem_lower)
