"""Bounded static feature extraction for TAR archives.

Computes the ``tar_*`` feature contract. Uses the standard library ``tarfile``
module with bounded iteration -- never extracts member contents, never
executes anything. A TAR is identified structurally by the ``ustar`` magic at
offset 257, never by extension alone.
"""

from __future__ import annotations

import math
import tarfile
from pathlib import Path

from malguard.common.types import FeatureAccumulator, FeatureVector
from malguard.security.limits import ArchiveBudget, ArchiveExtractionStatus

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


def _log1p(value: int | float) -> float:
    return math.log1p(float(value))


def _suspicious_score(stem: str) -> int:
    stem_lower = stem.lower()
    return sum(1 for keyword in SUSPICIOUS_FILENAMES if keyword in stem_lower)


def extract_tar_features(file_path: Path) -> FeatureVector:
    """Extract bounded TAR features from header metadata.

    Returns a dict matching ``TAR_FEATURE_NAMES`` exactly, in order. Every
    value is a finite float.
    """
    return extract_tar_features_with_status(file_path)[0]


def extract_tar_features_with_status(
    file_path: Path,
) -> tuple[FeatureVector, ArchiveExtractionStatus]:
    """Extract TAR features plus the authoritative completeness status.

    Every member -- regular, directory, link, device or sparse -- is charged to
    the shared :class:`ArchiveBudget` before it is classified. Only regular
    files contribute size/content statistics. A spent budget stops the walk and
    is reported as ``truncated`` with its reason; the caller must not score the
    partial vector.
    """
    features: FeatureAccumulator = {name: 0.0 for name in _FEATURE_NAMES}
    try:
        raw_size = file_path.stat().st_size
    except OSError:
        raw_size = 0
    features["tar_file_size_log1p"] = _log1p(raw_size)
    features["tar_archive_readable"] = 0.0
    status = ArchiveExtractionStatus()
    budget = ArchiveBudget(raw_size)

    try:
        with tarfile.open(file_path, "r:") as tf:
            features["tar_archive_readable"] = 1.0
            status = ArchiveExtractionStatus(readable=True)
            entry_count = 0
            directory_count = 0
            file_count = 0
            symlink_count = 0
            hardlink_count = 0
            pax_header_count = 0
            gnu_longname_count = 0
            sparse_file_count = 0
            duplicate_name_count = 0
            absolute_path_count = 0
            path_traversal_count = 0
            max_declared = 0
            total_declared = 0
            suspicious_score = 0
            executable_count = 0
            script_count = 0
            seen_names: set[str] = set()

            # Bounded iteration: read members one at a time, stop on error.
            for member in tf:
                if not budget.within_time_budget():
                    break
                if not budget.count_entry(member.name, member.size or 0):
                    break
                entry_count += 1
                name = member.name
                stem = Path(name).stem
                ext = Path(name).suffix.lower()

                # Path indicators apply to every enumerated member, including
                # directories and links, not only regular files.
                if name.startswith("/") or (len(name) > 1 and name[1] == ":"):
                    absolute_path_count += 1
                if ".." in Path(name).parts:
                    path_traversal_count += 1
                if name in seen_names:
                    duplicate_name_count += 1
                seen_names.add(name)
                link_target = (
                    member.linkname if (member.issym() or member.islnk()) else ""
                )
                if link_target:
                    if link_target.startswith("/") or (
                        len(link_target) > 1 and link_target[1] == ":"
                    ):
                        absolute_path_count += 1
                    if ".." in Path(link_target).parts:
                        path_traversal_count += 1

                if member.isdir():
                    directory_count += 1
                    continue
                if member.issym():
                    symlink_count += 1
                    continue
                if member.islnk():
                    hardlink_count += 1
                    continue
                if not member.isfile():
                    # Other member types (device, fifo, etc.) were charged to
                    # the entry budget; they carry no content statistics.
                    continue
                file_count += 1

                # PAX / GNU long-name detection via pax_headers presence.
                if member.pax_headers:
                    pax_header_count += 1
                # GNU long-name/link records appear as special members named
                # ./@LongLink; detect by name pattern.
                if name.endswith("./@LongLink") or "@LongLink" in name:
                    gnu_longname_count += 1
                if member.issparse():
                    sparse_file_count += 1

                dec_size = member.size or 0
                if dec_size > max_declared:
                    max_declared = dec_size
                total_declared += dec_size
                suspicious_score += _suspicious_score(stem)

                if ext in EXECUTABLE_EXTS:
                    executable_count += 1
                if ext in SCRIPT_EXTS:
                    script_count += 1

            features["tar_entry_count"] = float(entry_count)
            features["tar_directory_count"] = float(directory_count)
            features["tar_file_count"] = float(file_count)
            features["tar_symlink_count"] = float(symlink_count)
            features["tar_hardlink_count"] = float(hardlink_count)
            features["tar_pax_header_count"] = float(pax_header_count)
            features["tar_gnu_longname_count"] = float(gnu_longname_count)
            features["tar_sparse_file_count"] = float(sparse_file_count)
            features["tar_duplicate_name_count"] = float(duplicate_name_count)
            features["tar_absolute_path_count"] = float(absolute_path_count)
            features["tar_path_traversal_count"] = float(path_traversal_count)
            features["tar_max_declared_size"] = float(max_declared)
            features["tar_total_declared_size_log1p"] = _log1p(total_declared)
            features["tar_suspicious_filename_score"] = float(suspicious_score)
            features["tar_has_executable"] = 1.0 if executable_count > 0 else 0.0
            features["tar_has_script"] = 1.0 if script_count > 0 else 0.0
    except tarfile.TarError:
        status = ArchiveExtractionStatus(
            readable=status.readable, truncated=True, reason="tar_read_error"
        )
    except Exception:
        status = ArchiveExtractionStatus(
            readable=status.readable, truncated=True, reason="tar_extraction_error"
        )

    features["tar_limits_truncated"] = 1.0 if budget.truncated else 0.0
    if budget.truncated:
        status = ArchiveExtractionStatus(
            readable=True, truncated=True, reason=budget.reason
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
    "tar_archive_readable",
    "tar_entry_count",
    "tar_directory_count",
    "tar_file_count",
    "tar_symlink_count",
    "tar_hardlink_count",
    "tar_pax_header_count",
    "tar_gnu_longname_count",
    "tar_sparse_file_count",
    "tar_duplicate_name_count",
    "tar_absolute_path_count",
    "tar_path_traversal_count",
    "tar_max_declared_size",
    "tar_total_declared_size_log1p",
    "tar_suspicious_filename_score",
    "tar_has_executable",
    "tar_has_script",
    "tar_limits_truncated",
    "tar_file_size_log1p",
)
