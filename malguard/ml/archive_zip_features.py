"""Bounded static feature extraction for ZIP archives.

Computes the ``zip_*`` feature contract (``malguard.ml.archive_schemas``) from
the ZIP central directory only -- never extracts member contents, never reads
beyond the end-of-central-directory bounds implied by the file size, and never
executes anything. All values are finite floats.

A ZIP is identified structurally by the ``PK\x03\x04`` / ``PK\x05\x06`` /
``PK\x07\x08`` magic bytes, never by extension alone.
"""

from __future__ import annotations

import math
import zipfile
from pathlib import Path

from malguard.common.types import FeatureAccumulator, FeatureVector
from malguard.security.limits import ArchiveExtractionStatus, inspect_zip_metadata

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

EXECUTABLE_EXTS: tuple[str, ...] = (".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl", ".com", ".msi")
SCRIPT_EXTS: tuple[str, ...] = (".ps1", ".bat", ".cmd", ".vbs", ".js", ".jse", ".wsf")
ARCHIVE_MEMBER_EXTS: tuple[str, ...] = (".zip", ".rar", ".7z", ".tar", ".gz")


def _log1p(value: int | float) -> float:
    return math.log1p(float(value))


def _suspicious_score(stem: str) -> int:
    stem_lower = stem.lower()
    return sum(1 for keyword in SUSPICIOUS_FILENAMES if keyword in stem_lower)


def extract_zip_features(file_path: Path) -> FeatureVector:
    """Extract bounded ZIP features from central directory metadata.

    Returns a dict matching ``ZIP_FEATURE_NAMES`` exactly, in order. Every
    value is a finite float. Missing/unreadable structures yield measured
    zeros.
    """
    return extract_zip_features_with_status(file_path)[0]


def extract_zip_features_with_status(
    file_path: Path,
) -> tuple[FeatureVector, ArchiveExtractionStatus]:
    """Extract ZIP features plus the authoritative completeness status.

    The EOCD declaration is refused before ``zipfile`` materialises it, so a
    truncated result is never a partial directory walk: the vector is all
    zeros and the status carries the refusal reason.
    """
    features: FeatureAccumulator = {name: 0.0 for name in _FEATURE_NAMES}
    try:
        raw_size = file_path.stat().st_size
    except OSError:
        raw_size = 0
    features["zip_file_size_log1p"] = _log1p(raw_size)
    features["zip_archive_readable"] = 0.0

    # Do not let an attacker-sized declaration make ``zipfile`` materialise the
    # whole central directory. A refused declaration stays unreadable so the
    # executor withholds the model instead of scoring a partial vector.
    metadata = inspect_zip_metadata(file_path)
    if metadata.truncated or metadata.error:
        return _finalize(features), ArchiveExtractionStatus(
            readable=False,
            truncated=True,
            reason=metadata.reason or metadata.error,
        )

    status = ArchiveExtractionStatus()
    try:
        with zipfile.ZipFile(file_path, "r") as zf:
            features["zip_archive_readable"] = 1.0
            infolist = zf.infolist()
            entry_count = 0
            directory_count = 0
            file_count = 0
            encrypted_count = 0
            executable_count = 0
            script_count = 0
            nested_count = 0
            max_compressed = 0
            max_declared = 0
            total_declared = 0
            total_compressed = 0
            zip64_used = 0
            data_descriptor_count = 0
            duplicate_filename_count = 0
            absolute_path_count = 0
            path_traversal_count = 0
            suspicious_score = 0
            seen_names: set[str] = set()

            for info in infolist:
                entry_count += 1
                name = info.filename
                stem = Path(name).stem
                ext = Path(name).suffix.lower()

                if info.is_dir():
                    directory_count += 1
                    continue
                file_count += 1

                # Encryption flag (bit 0 of general purpose bit flag).
                if info.flag_bits & 0x1:
                    encrypted_count += 1
                if info.flag_bits & 0x8:
                    data_descriptor_count += 1

                if ext in EXECUTABLE_EXTS:
                    executable_count += 1
                if ext in SCRIPT_EXTS:
                    script_count += 1
                if ext in ARCHIVE_MEMBER_EXTS:
                    nested_count += 1

                comp_size = info.compress_size
                dec_size = info.file_size
                if comp_size > max_compressed:
                    max_compressed = comp_size
                if dec_size > max_declared:
                    max_declared = dec_size
                total_declared += dec_size
                total_compressed += comp_size

                # ZIP64: extra field present or 0xFFFF sentinel sizes.
                if info.extra or comp_size == 0xFFFFFFFF or dec_size == 0xFFFFFFFF:
                    zip64_used = 1

                if name.startswith("/") or (len(name) > 1 and name[1] == ":"):
                    absolute_path_count += 1
                if ".." in Path(name).parts:
                    path_traversal_count += 1
                suspicious_score += _suspicious_score(stem)
                if name in seen_names:
                    duplicate_filename_count += 1
                seen_names.add(name)

            features["zip_entry_count"] = float(entry_count)
            features["zip_directory_count"] = float(directory_count)
            features["zip_file_count"] = float(file_count)
            features["zip_encrypted_entry_count"] = float(encrypted_count)
            features["zip_executable_entry_count"] = float(executable_count)
            features["zip_script_entry_count"] = float(script_count)
            features["zip_nested_archive_count"] = float(nested_count)
            features["zip_max_compressed_size"] = float(max_compressed)
            features["zip_max_declared_size"] = float(max_declared)
            features["zip_total_declared_size_log1p"] = _log1p(total_declared)
            features["zip_total_compressed_size_log1p"] = _log1p(total_compressed)
            if raw_size > 0:
                features["zip_compression_ratio"] = round(total_compressed / max(raw_size, 1), 4)
            features["zip_zip64_used"] = float(zip64_used)
            features["zip_data_descriptor_count"] = float(data_descriptor_count)
            features["zip_duplicate_filename_count"] = float(duplicate_filename_count)
            features["zip_absolute_path_count"] = float(absolute_path_count)
            features["zip_path_traversal_count"] = float(path_traversal_count)
            features["zip_suspicious_filename_score"] = float(suspicious_score)
            features["zip_has_executable"] = 1.0 if executable_count > 0 else 0.0
            features["zip_has_script"] = 1.0 if script_count > 0 else 0.0
    except Exception:
        # Malformed or unsupported ZIP: leave measured zeros.
        pass

    features["zip_limits_truncated"] = 0.0  # bounded central-directory walk never truncates
    status = ArchiveExtractionStatus(
        readable=bool(features["zip_archive_readable"]),
        reason=None if features["zip_archive_readable"] else "zip_structure_unreadable",
    )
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
    "zip_archive_readable",
    "zip_entry_count",
    "zip_directory_count",
    "zip_file_count",
    "zip_encrypted_entry_count",
    "zip_executable_entry_count",
    "zip_script_entry_count",
    "zip_nested_archive_count",
    "zip_max_compressed_size",
    "zip_max_declared_size",
    "zip_total_declared_size_log1p",
    "zip_total_compressed_size_log1p",
    "zip_compression_ratio",
    "zip_zip64_used",
    "zip_data_descriptor_count",
    "zip_duplicate_filename_count",
    "zip_absolute_path_count",
    "zip_path_traversal_count",
    "zip_suspicious_filename_score",
    "zip_has_executable",
    "zip_has_script",
    "zip_limits_truncated",
    "zip_file_size_log1p",
)
