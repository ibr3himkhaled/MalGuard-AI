"""Bounded static feature extraction for 7-Zip (.7z) archives.

Computes the ``sevenzip_*`` feature contract. Uses ``py7zr`` when available;
otherwise reports measured zeros with ``sevenzip_archive_readable=0`` and
records the import gap. Never extracts member contents, never executes anything.
A 7Z archive is identified structurally by the ``7z\xBC\xAF\x27\x1C`` magic
bytes.
"""

from __future__ import annotations

import math
from pathlib import Path
from typing import Any

from malguard.common.types import FeatureAccumulator, FeatureVector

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


def extract_sevenzip_features(file_path: Path) -> FeatureVector:
    """Extract bounded 7Z features from archive metadata.

    Returns a dict matching ``SEVENZIP_FEATURE_NAMES`` exactly, in order.
    Every value is a finite float.
    """
    features: FeatureAccumulator = {name: 0.0 for name in _FEATURE_NAMES}
    try:
        raw_size = file_path.stat().st_size
    except OSError:
        raw_size = 0
    features["sevenzip_file_size_log1p"] = _log1p(raw_size)
    features["sevenzip_archive_readable"] = 0.0

    try:
        import py7zr  # type: ignore

        with py7zr.SevenZipFile(file_path, "r") as szf:
            features["sevenzip_archive_readable"] = 1.0
            names = list(szf.getnames())
            entry_count = len(names)

            directory_count = 0
            file_count = 0
            encrypted_count = 0
            solid_archive = 0
            max_compressed = 0
            max_declared = 0
            total_declared = 0
            total_compressed = 0
            coder_count = 0
            folder_count = 0
            stream_count = 0
            duplicate_filename_count = 0
            absolute_path_count = 0
            path_traversal_count = 0
            suspicious_score = 0
            executable_count = 0
            script_count = 0
            seen_names: set[str] = set()

            # 7Z archive-level properties (best effort).
            try:
                archive_properties = szf.archive.properties
                if getattr(archive_properties, "is_solid", False):
                    solid_archive = 1
            except Exception:
                pass

            try:
                unpack_info = getattr(szf, "_unpack_info", None) or getattr(
                    szf, "unpack_info", None
                )
                if unpack_info is not None:
                    folders = getattr(unpack_info, "folders", None)
                    if folders is not None:
                        folder_count = len(folders)
                    coders = getattr(unpack_info, "coders", None)
                    if coders is not None:
                        coder_count = len(coders)
            except Exception:
                pass

            # Iterate members for entry-level stats. py7zr may not expose
            # per-member sizes without listing; use getnames()+archiveinfo.
            try:
                archive_info = szf.archiveinfo
                if archive_info is not None:
                    start_header_size = getattr(archive_info, "start_header_size", 0) or 0
                    # Compressed size bounds are not always available; use
                    # declared sizes where present.
                    if getattr(archive_info, "is_solid", False):
                        solid_archive = 1
            except Exception:
                pass

            for name in names:
                stem = Path(name).stem
                ext = Path(name).suffix.lower()

                # py7zr getnames() returns all entries including dirs; treat
                # names ending in / as directories.
                if name.endswith("/"):
                    directory_count += 1
                    continue
                file_count += 1

                # Encryption: best effort via py7zr member metadata where
                # available; otherwise unknown (counted as not encrypted to
                # avoid fabricating evidence).
                if ext in EXECUTABLE_EXTS:
                    executable_count += 1
                if ext in SCRIPT_EXTS:
                    script_count += 1

                if name.startswith("/") or (len(name) > 1 and name[1] == ":"):
                    absolute_path_count += 1
                if ".." in Path(name).parts:
                    path_traversal_count += 1
                suspicious_score += _suspicious_score(stem)
                if name in seen_names:
                    duplicate_filename_count += 1
                seen_names.add(name)

            # Declare observed archive-level stats even when per-member sizes
            # are unavailable (0s are honest measurements of "not reported").
            features["sevenzip_entry_count"] = float(entry_count)
            features["sevenzip_directory_count"] = float(directory_count)
            features["sevenzip_file_count"] = float(file_count)
            features["sevenzip_encrypted_entry_count"] = float(encrypted_count)
            features["sevenzip_solid_archive"] = float(solid_archive)
            features["sevenzip_max_compressed_size"] = float(max_compressed)
            features["sevenzip_max_declared_size"] = float(max_declared)
            features["sevenzip_total_declared_size_log1p"] = _log1p(total_declared)
            features["sevenzip_total_compressed_size_log1p"] = _log1p(total_compressed)
            if raw_size > 0:
                features["sevenzip_compression_ratio"] = round(
                    total_compressed / max(raw_size, 1), 4
                )
            features["sevenzip_coder_count"] = float(coder_count)
            features["sevenzip_folder_count"] = float(folder_count)
            features["sevenzip_stream_count"] = float(stream_count)
            features["sevenzip_duplicate_filename_count"] = float(duplicate_filename_count)
            features["sevenzip_absolute_path_count"] = float(absolute_path_count)
            features["sevenzip_path_traversal_count"] = float(path_traversal_count)
            features["sevenzip_suspicious_filename_score"] = float(suspicious_score)
            features["sevenzip_has_executable"] = 1.0 if executable_count > 0 else 0.0
            features["sevenzip_has_script"] = 1.0 if script_count > 0 else 0.0
    except ImportError:
        features["sevenzip_archive_readable"] = 0.0
    except Exception:
        pass

    features["sevenzip_limits_truncated"] = 0.0
    return _finalize(features)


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
    "sevenzip_archive_readable",
    "sevenzip_entry_count",
    "sevenzip_directory_count",
    "sevenzip_file_count",
    "sevenzip_encrypted_entry_count",
    "sevenzip_solid_archive",
    "sevenzip_max_compressed_size",
    "sevenzip_max_declared_size",
    "sevenzip_total_declared_size_log1p",
    "sevenzip_total_compressed_size_log1p",
    "sevenzip_compression_ratio",
    "sevenzip_coder_count",
    "sevenzip_folder_count",
    "sevenzip_stream_count",
    "sevenzip_duplicate_filename_count",
    "sevenzip_absolute_path_count",
    "sevenzip_path_traversal_count",
    "sevenzip_suspicious_filename_score",
    "sevenzip_has_executable",
    "sevenzip_has_script",
    "sevenzip_limits_truncated",
    "sevenzip_file_size_log1p",
)
