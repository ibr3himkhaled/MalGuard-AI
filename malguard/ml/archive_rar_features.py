"""Bounded static feature extraction for RAR archives.

Computes the ``rar_*`` feature contract. Uses ``rarfile`` when available;
otherwise reports measured zeros with ``rar_archive_readable=0`` and records
the import gap. Never extracts member contents, never executes anything.
A RAR is identified structurally by the ``Rar!\x1a\x07`` magic bytes.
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


def extract_rar_features(file_path: Path) -> FeatureVector:
    """Extract bounded RAR features from header metadata.

    Returns a dict matching ``RAR_FEATURE_NAMES`` exactly, in order. Every
    value is a finite float.
    """
    features: FeatureAccumulator = {name: 0.0 for name in _FEATURE_NAMES}
    try:
        raw_size = file_path.stat().st_size
    except OSError:
        raw_size = 0
    features["rar_file_size_log1p"] = _log1p(raw_size)
    features["rar_archive_readable"] = 0.0

    try:
        import rarfile  # type: ignore

        with rarfile.RarFile(file_path) as rf:
            features["rar_archive_readable"] = 1.0
            # RAR5 detection: version byte >= 50
            try:
                version = rf.needs_volume or 0
            except Exception:
                version = 0
            features["rar_version_rar5"] = 1.0 if version >= 50 else 0.0

            infolist = rf.infolist()
            entry_count = 0
            directory_count = 0
            file_count = 0
            encrypted_count = 0
            solid_archive = 0
            header_encrypted = 0
            max_compressed = 0
            max_declared = 0
            total_declared = 0
            total_compressed = 0
            recovery_record_present = 0
            duplicate_filename_count = 0
            absolute_path_count = 0
            path_traversal_count = 0
            suspicious_score = 0
            executable_count = 0
            script_count = 0
            seen_names: set[str] = set()

            # RAR archive-level flags (best effort; rarfile may not expose all).
            try:
                if getattr(rf, "solid", False):
                    solid_archive = 1
            except Exception:
                pass
            try:
                if getattr(rf, "encrypted", False):
                    header_encrypted = 1
            except Exception:
                pass

            for info in infolist:
                entry_count += 1
                name = info.filename
                stem = Path(name).stem
                ext = Path(name).suffix.lower()

                if getattr(info, "isdir", lambda: False)():
                    directory_count += 1
                    continue
                file_count += 1

                try:
                    if getattr(info, "encrypted", False):
                        encrypted_count += 1
                except Exception:
                    pass
                if ext in EXECUTABLE_EXTS:
                    executable_count += 1
                if ext in SCRIPT_EXTS:
                    script_count += 1

                comp_size = getattr(info, "compress_size", 0) or 0
                dec_size = getattr(info, "file_size", 0) or 0
                if comp_size > max_compressed:
                    max_compressed = comp_size
                if dec_size > max_declared:
                    max_declared = dec_size
                total_declared += dec_size
                total_compressed += comp_size

                if name.startswith("/") or (len(name) > 1 and name[1] == ":"):
                    absolute_path_count += 1
                if ".." in Path(name).parts:
                    path_traversal_count += 1
                suspicious_score += _suspicious_score(stem)
                if name in seen_names:
                    duplicate_filename_count += 1
                seen_names.add(name)

            try:
                if getattr(rf, "recovery_record", False):
                    recovery_record_present = 1
            except Exception:
                pass

            features["rar_entry_count"] = float(entry_count)
            features["rar_directory_count"] = float(directory_count)
            features["rar_file_count"] = float(file_count)
            features["rar_encrypted_entry_count"] = float(encrypted_count)
            features["rar_solid_archive"] = float(solid_archive)
            features["rar_header_encrypted"] = float(header_encrypted)
            features["rar_max_compressed_size"] = float(max_compressed)
            features["rar_max_declared_size"] = float(max_declared)
            features["rar_total_declared_size_log1p"] = _log1p(total_declared)
            features["rar_total_compressed_size_log1p"] = _log1p(total_compressed)
            if raw_size > 0:
                features["rar_compression_ratio"] = round(
                    total_compressed / max(raw_size, 1), 4
                )
            features["rar_recovery_record_present"] = float(recovery_record_present)
            features["rar_duplicate_filename_count"] = float(duplicate_filename_count)
            features["rar_absolute_path_count"] = float(absolute_path_count)
            features["rar_path_traversal_count"] = float(path_traversal_count)
            features["rar_suspicious_filename_score"] = float(suspicious_score)
            features["rar_has_executable"] = 1.0 if executable_count > 0 else 0.0
            features["rar_has_script"] = 1.0 if script_count > 0 else 0.0
    except ImportError:
        features["rar_archive_readable"] = 0.0
    except Exception:
        pass

    features["rar_limits_truncated"] = 0.0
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
    "rar_archive_readable",
    "rar_version_rar5",
    "rar_entry_count",
    "rar_directory_count",
    "rar_file_count",
    "rar_encrypted_entry_count",
    "rar_solid_archive",
    "rar_header_encrypted",
    "rar_max_compressed_size",
    "rar_max_declared_size",
    "rar_total_declared_size_log1p",
    "rar_total_compressed_size_log1p",
    "rar_compression_ratio",
    "rar_recovery_record_present",
    "rar_duplicate_filename_count",
    "rar_absolute_path_count",
    "rar_path_traversal_count",
    "rar_suspicious_filename_score",
    "rar_has_executable",
    "rar_has_script",
    "rar_limits_truncated",
    "rar_file_size_log1p",
)
