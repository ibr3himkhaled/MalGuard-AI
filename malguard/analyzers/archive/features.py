from __future__ import annotations

import zipfile
from pathlib import Path

from malguard.common.types import FeatureAccumulator, FeatureVector
from malguard.common.utils.logger import get_logger
from malguard.security.limits import (
    ArchiveBudget,
    inspect_zip_metadata,
    is_within_archive_depth,
)

logger = get_logger("archive_features")

SUSPICIOUS_ARCHIVE_EXTS: set[str] = {
    ".exe", ".dll", ".scr", ".ps1", ".bat", ".vbs",
    ".js", ".jar", ".apk", ".docm", ".xlsm", ".pptm",
    ".hta", ".msi", ".ocx", ".cpl", ".com",
}

SUSPICIOUS_FILENAMES: list[str] = [
    "passwords", "confidential", "invoice", "receipt",
    "document", "scan", "photo", "image", "report",
    "statement", "secret", "key", "dump", "db",
    "backup", "2024", "2025", "2026",
]

ARCHIVE_MEMBER_EXTS: set[str] = {".zip", ".rar", ".7z", ".tar", ".gz"}

#: Archives are inspected, never unpacked, so the tree is walked exactly one
#: level deep. ``settings.max_archive_depth`` is the hard cap on that depth and
#: is checked explicitly rather than assumed.
INSPECTION_DEPTH = 1


class _Scan:
    """Per-archive accumulators for one format's scan loop.

    Carries the M14 WS-C origin bookkeeping: ``started`` records whether the
    format handler actually began enumerating (an opened archive, before any
    member is read). A scan that never started leaves every member-derived
    name at its fallback initialization, and those names are classified as
    policy artifacts rather than as observations.
    """

    def __init__(self, features: FeatureAccumulator) -> None:
        self.features = features
        self.started = False
        self.suspicious_files: list[str] = []
        self.exts: set[str] = set()
        self.largest = 0
        self.file_count = 0

    def mark_started(self) -> None:
        """Record that the format handler actually began enumerating."""
        self.started = True

    def account(self, name: str, size: int, budget: ArchiveBudget) -> bool:
        """Charge one member against the budget. False means stop scanning."""
        if not budget.within_time_budget():
            return False
        if not budget.count_entry(name, size):
            return False
        self.observe(name, size)
        self.file_count += 1
        return True

    def account_directory(self, name: str, budget: ArchiveBudget) -> bool:
        """Account for a directory entry: it costs budget but holds no bytes."""
        if not budget.within_time_budget():
            return False
        if not budget.count_entry(name, 0):
            return False
        self.features["num_dirs"] += 1
        return True

    def observe(self, name: str, size: int) -> None:
        features = self.features
        p = Path(name)
        ext = p.suffix.lower()
        self.exts.add(ext)

        if ext in SUSPICIOUS_ARCHIVE_EXTS:
            self.suspicious_files.append(name)
            # Archive indicators are independent observations. Accumulate them
            # so member order cannot erase a previously observed type.
            features["has_executable"] = bool(features["has_executable"]) or ext in (
                ".exe", ".dll", ".scr", ".msi"
            )
            features["has_script"] = bool(features["has_script"]) or ext in (
                ".ps1", ".bat", ".vbs", ".js"
            )

        if _is_suspicious_filename(p.stem.lower()):
            features["suspicious_filename_score"] += 1
            features["has_suspicious_filename"] = True

        if ext in ARCHIVE_MEMBER_EXTS:
            features["nested_archive_depth"] += 1

        if size > self.largest:
            self.largest = size

    def finish(self) -> None:
        self.features["suspicious_file_count"] = len(self.suspicious_files)
        self.features["num_extensions_unique"] = len(self.exts)
        self.features["largest_file_size"] = self.largest


#: Names the scan evaluates for every enumerated member. Once enumeration has
#: begun, the values these names carry reflect the enumeration genuinely: an
#: all-zero outcome among the observed members is an observation of
#: emptiness, never a policy fill. Their origin tracks enumeration, not the
#: individual conditional writes.
_ENUMERATION_EVALUABLES: frozenset[str] = frozenset(
    {
        "has_executable",
        "has_script",
        "suspicious_filename_score",
        "has_suspicious_filename",
        "nested_archive_depth",
        "num_dirs",
        "largest_file_size",
    }
)

#: Names the post-scan stage writes from the scan/budget state itself.
_POST_SCAN_AGGREGATES: frozenset[str] = frozenset(
    {
        "num_files",
        "total_uncompressed_size",
        "limits_truncated",
        "truncated_reason",
        "unsafe_path_count",
        "compression_ratio",
        "suspicious_file_count",
        "num_extensions_unique",
    }
)


def extract_archive_features(
    file_path: Path, *, defaults_out: set[str] | None = None
) -> FeatureVector:
    """Archive features with optional origin collection (M14 WS-C).

    ``defaults_out`` (optional): receives the feature names whose values came
    from the documented fallback initialization rather than from the
    enumeration that feeds this vector -- a scan that did not run in full
    leaves every untouched name honestly classified. Zero-valued and
    empty-enumeration observations are measurements, never classified. The
    returned dict is identical with or without the collector.
    """
    measured: set[str] = set()
    try:
        raw_size = file_path.stat().st_size
    except OSError:
        raw_size = 0
        if defaults_out is not None:
            defaults_out.add("file_size")
    else:
        measured.add("file_size")

    features: FeatureAccumulator = {
        "file_size": raw_size,
        "num_files": 0,
        "num_dirs": 0,
        "suspicious_file_count": 0,
        "has_executable": False,
        "has_script": False,
        "nested_archive_depth": 0,
        "max_nested_depth": 0,
        "compression_ratio": 0.0,
        "has_suspicious_filename": False,
        "suspicious_filename_score": 0,
        "num_extensions_unique": 0,
        "largest_file_size": 0,
        "total_uncompressed_size": 0,
        "limits_truncated": False,
        "truncated_reason": None,
        "unsafe_path_count": 0,
    }
    budget = ArchiveBudget(raw_size)

    if not is_within_archive_depth(INSPECTION_DEPTH):
        features["limits_truncated"] = True
        features["truncated_reason"] = "max_archive_depth"
        if defaults_out is not None:
            # The depth cap refused the scan before it began: nothing but the
            # file size (if the stat succeeded) is a measurement.
            defaults_out.update(set(features) - measured)
        return features

    ext = file_path.suffix.lower()
    scan = _Scan(features)

    try:
        if ext == ".zip":
            _analyze_zip(file_path, scan, budget)
        elif ext == ".rar":
            _analyze_rar(file_path, scan, budget)
        elif ext == ".7z":
            _analyze_7z(file_path, scan, budget)
        elif ext in (".tar", ".gz"):
            _analyze_tar(file_path, scan, budget)
    except Exception as e:
        logger.warning(f"Archive analysis error for {file_path}: {e}")

    scan.finish()
    features["num_files"] = scan.file_count
    features["total_uncompressed_size"] = budget.total_uncompressed
    features["limits_truncated"] = budget.truncated
    features["truncated_reason"] = budget.reason
    features["unsafe_path_count"] = budget.unsafe_paths
    if budget.total_uncompressed > 0:
        features["compression_ratio"] = round(budget.total_uncompressed / max(raw_size, 1), 2)

    if defaults_out is not None:
        if scan.started:
            # Enumeration genuinely classified these names: their origin is
            # the observed listing (whatever it contained).
            measured.update(_ENUMERATION_EVALUABLES)
            measured.update(_POST_SCAN_AGGREGATES)
        # Anything left at its fallback initialization (a scan that never
        # ran, or code paths it never reached) is a policy artifact.
        defaults_out.update(set(features) - measured)

    return features


def _analyze_zip(path: Path, scan: _Scan, budget: ArchiveBudget) -> None:
    # ``zipfile`` materialises every declared central-directory record on
    # construction. Refuse an over-budget declaration before that happens.
    metadata = inspect_zip_metadata(path)
    if metadata.truncated:
        budget.truncated = True
        budget.reason = metadata.reason
        return
    with zipfile.ZipFile(path, "r") as zf:
        scan.mark_started()
        for info in zf.infolist():
            if info.is_dir():
                if not scan.account_directory(info.filename, budget):
                    break
                continue
            if not scan.account(info.filename, info.file_size, budget):
                break


class _BudgetStop(Exception):
    """Raised from the RAR info callback when the budget is spent."""


def _analyze_rar(path: Path, scan: _Scan, budget: ArchiveBudget) -> None:
    try:
        import rarfile

        # ``rarfile`` parses every header inside ``RarFile.__init__`` and has no
        # incremental iterator. Charging from ``info_callback`` bounds that
        # parse: the callback raises as soon as the entry/byte/ratio/time budget
        # is spent, so a padded header list is never fully materialised.
        def charge(info) -> None:
            if not budget.within_time_budget():
                raise _BudgetStop
            if info.is_dir():
                if not scan.account_directory(info.filename, budget):
                    raise _BudgetStop
                return
            if not scan.account(info.filename, info.file_size or 0, budget):
                raise _BudgetStop

        try:
            rf = rarfile.RarFile(path, info_callback=charge)
        except _BudgetStop:
            # The parser stopped mid-walk; the budget already records why.
            scan.mark_started()
            return
        with rf:
            scan.mark_started()
    except ImportError:
        logger.warning("rarfile not installed; skipping RAR analysis")
    except Exception as e:
        logger.warning(f"RAR analysis error: {e}")


def _analyze_7z(path: Path, scan: _Scan, budget: ArchiveBudget) -> None:
    try:
        import py7zr
        # Library limit: ``py7zr`` decodes and materialises the whole 7z header
        # in ``SevenZipFile.__init__`` and exposes no incremental member
        # iterator, so a strict pre-materialisation bound is not available.
        # The container itself is bounded by the worker's per-format size
        # preflight and this function runs inside the supervised analysis
        # worker; the member walk below is budget-charged.
        with py7zr.SevenZipFile(path, "r") as szf:
            scan.mark_started()
            # ``list()`` carries each member's declared uncompressed size, so
            # 7z is charged against the same entry/size/ratio budget as every
            # other format instead of counting names with a zero size.
            for info in szf.list():
                if not budget.within_time_budget():
                    break
                if info.is_directory:
                    if not scan.account_directory(info.filename, budget):
                        break
                    continue
                # Every non-directory member costs entry/byte budget. 7z has
                # link and special entries too; skipping them made a padded
                # listing look complete.
                if not scan.account(
                    info.filename, int(getattr(info, "uncompressed", 0) or 0), budget
                ):
                    break
    except ImportError:
        logger.warning("py7zr not installed; skipping 7z analysis")
    except Exception as e:
        logger.warning(f"7z analysis error: {e}")


def _analyze_tar(path: Path, scan: _Scan, budget: ArchiveBudget) -> None:
    import tarfile
    try:
        with tarfile.open(path, "r") as tf:
            scan.mark_started()
            for member in tf:
                if member.isdir():
                    if not scan.account_directory(member.name, budget):
                        break
                    continue
                # TAR carries symlinks, hard links, devices and FIFOs as well
                # as regular files. Every one is a member the listing can pad
                # with, so every one is charged to the same budget.
                if not scan.account(member.name, member.size, budget):
                    break
    except Exception as e:
        logger.warning(f"TAR analysis error: {e}")


def _is_suspicious_filename(stem: str) -> bool:
    return any(keyword in stem for keyword in SUSPICIOUS_FILENAMES)
