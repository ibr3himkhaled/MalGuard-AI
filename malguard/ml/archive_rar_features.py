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


class _BudgetStop(Exception):
    """Raised from ``rarfile``'s info callback when the budget is spent."""


def extract_rar_features(file_path: Path) -> FeatureVector:
    """Extract bounded RAR features from header metadata.

    Returns a dict matching ``RAR_FEATURE_NAMES`` exactly, in order. Every
    value is a finite float.
    """
    return extract_rar_features_with_status(file_path)[0]


def extract_rar_features_with_status(
    file_path: Path,
) -> tuple[FeatureVector, ArchiveExtractionStatus]:
    """Extract RAR features plus the authoritative completeness status.

    ``rarfile`` parses headers inside ``RarFile.__init__`` and exposes no
    incremental iterator, so the shared :class:`ArchiveBudget` is charged from
    its ``info_callback``: the callback stops the header parse as soon as the
    entry/byte/ratio/time budget is spent. The archive's own size is bounded by
    the worker's preflight, so this is a bounded walk over an already bounded
    container. A spent budget is reported as ``truncated`` with its reason.
    """
    features: FeatureAccumulator = {name: 0.0 for name in _FEATURE_NAMES}
    try:
        raw_size = file_path.stat().st_size
    except OSError:
        raw_size = 0
    features["rar_file_size_log1p"] = _log1p(raw_size)
    features["rar_archive_readable"] = 0.0
    features["rar_version_rar5"] = 1.0 if _is_rar5(file_path) else 0.0
    status = ArchiveExtractionStatus()
    budget = ArchiveBudget(raw_size)

    state: dict[str, Any] = {
        "entry_count": 0,
        "directory_count": 0,
        "file_count": 0,
        "encrypted_count": 0,
        "max_compressed": 0,
        "max_declared": 0,
        "total_declared": 0,
        "total_compressed": 0,
        "duplicate_filename_count": 0,
        "absolute_path_count": 0,
        "path_traversal_count": 0,
        "suspicious_score": 0,
        "executable_count": 0,
        "script_count": 0,
        "seen_names": set(),
    }

    def charge(info) -> None:
        if not budget.within_time_budget():
            raise _BudgetStop
        # RAR5 main/end-of-archive headers carry ``filename=None``; they are
        # container records, not members. Counting them inflated the entry
        # count and put a ``None`` into the member walk.
        name = getattr(info, "filename", None)
        if not name:
            return
        is_dir = bool(getattr(info, "is_dir", lambda: False)())
        declared = 0 if is_dir else int(getattr(info, "file_size", 0) or 0)
        if not budget.count_entry(name, declared):
            raise _BudgetStop

        state["entry_count"] += 1
        if is_dir:
            state["directory_count"] += 1
            return
        is_file = bool(getattr(info, "is_file", lambda: not is_dir)())
        if not is_file:
            return

        stem = Path(name).stem
        ext = Path(name).suffix.lower()
        state["file_count"] += 1

        try:
            if getattr(info, "encrypted", False):
                state["encrypted_count"] += 1
        except Exception:
            pass
        if ext in EXECUTABLE_EXTS:
            state["executable_count"] += 1
        if ext in SCRIPT_EXTS:
            state["script_count"] += 1

        comp_size = int(getattr(info, "compress_size", 0) or 0)
        dec_size = int(getattr(info, "file_size", 0) or 0)
        state["max_compressed"] = max(state["max_compressed"], comp_size)
        state["max_declared"] = max(state["max_declared"], dec_size)
        state["total_declared"] += dec_size
        state["total_compressed"] += comp_size

        if name.startswith("/") or (len(name) > 1 and name[1] == ":"):
            state["absolute_path_count"] += 1
        if ".." in Path(name).parts:
            state["path_traversal_count"] += 1
        state["suspicious_score"] += _suspicious_score(stem)
        if name in state["seen_names"]:
            state["duplicate_filename_count"] += 1
        state["seen_names"].add(name)

    try:
        import rarfile  # type: ignore

        rf = None
        try:
            rf = rarfile.RarFile(file_path, info_callback=charge)
        except _BudgetStop:
            features["rar_archive_readable"] = 1.0
            status = ArchiveExtractionStatus(
                readable=True, truncated=True, reason=budget.reason
            )
        else:
            features["rar_archive_readable"] = 1.0
            status = ArchiveExtractionStatus(readable=True)
            with rf:
                try:
                    if getattr(rf, "solid", False):
                        features["rar_solid_archive"] = 1.0
                except Exception:
                    pass
                try:
                    if getattr(rf, "encrypted", False):
                        features["rar_header_encrypted"] = 1.0
                except Exception:
                    pass
                try:
                    if getattr(rf, "recovery_record", False):
                        features["rar_recovery_record_present"] = 1.0
                except Exception:
                    pass
    except ImportError:
        features["rar_archive_readable"] = 0.0
    except Exception:
        status = ArchiveExtractionStatus(
            readable=status.readable, truncated=True, reason="rar_read_error"
        )

    for key in (
        "entry_count",
        "directory_count",
        "file_count",
        "encrypted_count",
        "max_compressed",
        "max_declared",
        "duplicate_filename_count",
        "absolute_path_count",
        "path_traversal_count",
        "suspicious_score",
    ):
        features["rar_" + key] = float(state[key])
    features["rar_total_declared_size_log1p"] = _log1p(state["total_declared"])
    features["rar_total_compressed_size_log1p"] = _log1p(state["total_compressed"])
    if raw_size > 0:
        features["rar_compression_ratio"] = round(
            state["total_compressed"] / max(raw_size, 1), 4
        )
    features["rar_has_executable"] = 1.0 if state["executable_count"] > 0 else 0.0
    features["rar_has_script"] = 1.0 if state["script_count"] > 0 else 0.0

    features["rar_limits_truncated"] = 1.0 if budget.truncated else 0.0
    if budget.truncated and not status.truncated:
        status = ArchiveExtractionStatus(
            readable=True, truncated=True, reason=budget.reason
        )
    return _finalize(features), status


def _is_rar5(file_path: Path) -> bool:
    try:
        with open(file_path, "rb") as handle:
            return handle.read(8).startswith(b"Rar!\x1a\x07\x01")
    except OSError:
        return False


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
