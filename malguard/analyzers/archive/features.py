from __future__ import annotations

import os
import zipfile
from pathlib import Path
from typing import Any

from config.settings import settings
from malguard.analyzers.archive.members import (
    INSPECTABLE_EXTENSIONS,
    SKIP_CANNOT_STREAM,
    SKIP_SIZE,
    SKIP_UNSUPPORTED_TYPE,
    MemberInspection,
)
from malguard.common.types import FeatureAccumulator, FeatureVector
from malguard.common.utils.logger import get_logger
from malguard.security.limits import (
    ArchiveBudget,
    inspect_7z_metadata,
    inspect_zip_metadata,
    is_safe_archive_member_name,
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
        self.inspection = MemberInspection()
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

    def inspect_member(self, name: str, size: int, budget: ArchiveBudget, reader) -> None:
        """Read one member's head within budget, or record why it was skipped.

        ``reader(limit)`` returns at most ``limit`` bytes from the member. Every
        read is charged, and every skip is counted under its own reason so the
        record distinguishes a declared limit from a budget that ran out.
        """
        self.inspection.members_listed += 1
        ext = Path(name).suffix.lower() if name else ""
        if ext not in INSPECTABLE_EXTENSIONS:
            self.inspection.skip(SKIP_UNSUPPORTED_TYPE)
            return
        if size > int(settings.max_archive_member_declared_bytes):
            self.inspection.skip(SKIP_SIZE)
            return
        blocked = budget.member_inspection_blocked()
        if blocked is not None:
            self.inspection.skip(blocked)
            return
        limit = int(settings.max_archive_member_head_bytes)
        try:
            head = reader(limit) or b""
        except Exception:  # noqa: BLE001 - a reader that fails is a fact, not a crash
            self.inspection.skip(SKIP_CANNOT_STREAM)
            return
        budget.charge_member_inspection(len(head))
        self.inspection.record(name, size, head, truncated_head=size > len(head))

    def cannot_stream_member(self) -> None:
        """Record a member the container's reader cannot hand back bytes for."""
        self.inspection.members_listed += 1
        self.inspection.skip(SKIP_CANNOT_STREAM)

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
        # Container records (RAR5 main/end-of-archive headers) carry no member
        # name. They are not members and must never reach ``Path()``.
        if not name:
            return
        p = Path(name)
        ext = p.suffix.lower()
        self.exts.add(ext)

        if ext in SUSPICIOUS_ARCHIVE_EXTS:
            self.suspicious_files.append(name)
            # Archive members are independent observations. Accumulate flags so
            # discovering a script never erases an executable (or vice versa).
            features["has_executable"] = features["has_executable"] or ext in (
                ".exe", ".dll", ".scr", ".msi"
            )
            features["has_script"] = features["has_script"] or ext in (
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

#: Non-numeric labels carried beside the archive measurements. They describe
#: how the container was inspected and are never model inputs, so diagnostics
#: must not judge their string values as feature types.
ARCHIVE_METADATA_KEYS: tuple[str, ...] = ("truncated_reason",)

#: Names this extractor initializes but no archive scan ever produces. They are
#: not measurements waiting to happen: no code path sets them for any archive
#: format, so their zero is not applicable rather than unmeasured, and counting
#: them as policy fills made a fully walked .zip report a partial extraction.
NEVER_MEASURED_NAMES: tuple[str, ...] = ("max_nested_depth",)


def extract_archive_features(
    file_path: Path,
    *,
    defaults_out: set[str] | None = None,
    inspection_out: dict[str, Any] | None = None,
    not_applicable_out: set[str] | None = None,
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
    if not_applicable_out is not None:
        not_applicable_out.update(NEVER_MEASURED_NAMES)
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
        elif ext == ".tar":
            _analyze_tar(file_path, scan, budget)
        elif ext == ".gz":
            # A ``.tar.gz`` is a tar that happens to be compressed: it has a real
            # member list and the tar walk is the honest reading of it. Only a
            # single-stream gzip -- one payload, no listing -- takes the gzip
            # branch.
            if _is_tar_container(file_path):
                _analyze_tar(file_path, scan, budget)
            else:
                _analyze_gzip(file_path, scan, budget)
    except Exception as e:
        logger.warning(f"Archive analysis error for {file_path}: {e}")
        if not budget.truncated:
            budget.truncated = True
            budget.reason = f"{ext.lstrip('.')}_read_error"

    scan.finish()
    if inspection_out is not None:
        # The member-inspection record is evidence, never a model input: the
        # archive feature contract is frozen, so it travels beside the vector.
        inspection_out.update(scan.inspection.to_dict())
        inspection_out["listing_truncated"] = budget.truncated
        inspection_out["listing_truncated_reason"] = budget.reason
        inspection_out["scan_started"] = scan.started
        # Complete means the walk finished and nothing was skipped for a budget
        # reason. A listing that stopped early never offered its later members
        # for inspection at all, so it cannot be called complete either.
        inspection_out["complete"] = bool(
            scan.inspection.complete and not budget.truncated and scan.started
        )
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
        # ran, or code paths it never reached) is a policy artifact -- except
        # the names no archive scan ever produces, which are not applicable
        # rather than unmeasured.
        defaults_out.update(set(features) - measured - set(NEVER_MEASURED_NAMES))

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
            scan.inspect_member(
                info.filename,
                info.file_size,
                budget,
                lambda limit, _info=info: zf.open(_info).read(limit),
            )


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
            # ``rarfile`` invokes the callback for the RAR5 main and
            # end-of-archive headers too; they carry ``filename=None`` and are
            # container records, not members. Skipping them keeps the walk
            # alive instead of aborting it into a policy-filled vector.
            if not getattr(info, "filename", None):
                return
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
        if not budget.truncated:
            budget.truncated = True
            budget.reason = "rar_read_error"


def _analyze_7z(path: Path, scan: _Scan, budget: ArchiveBudget) -> None:
    try:
        # Reject oversized or structurally invalid declared headers before
        # py7zr constructs its in-memory header objects.
        metadata = inspect_7z_metadata(path)
        if metadata.truncated:
            budget.truncated = True
            budget.reason = metadata.reason
            return
        import py7zr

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
                # py7zr decodes through a whole-archive stream, so a single
                # member's head cannot be read without unpacking. Recorded as a
                # reader limitation, never as a budget decision.
                scan.cannot_stream_member()
    except ImportError:
        logger.warning("py7zr not installed; skipping 7z analysis")
    except Exception as e:
        logger.warning(f"7z analysis error: {e}")
        if not budget.truncated:
            budget.truncated = True
            budget.reason = "7z_read_error"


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
                if member.isfile():
                    scan.inspect_member(
                        member.name,
                        member.size,
                        budget,
                        lambda limit, _member=member: _read_tar_head(tf, _member, limit),
                    )
                else:
                    # A link, device or FIFO carries no bytes of its own.
                    scan.cannot_stream_member()
                # Link targets are never followed, but a target that escapes
                # the archive root is still an unsafe member path.
                if (
                    (member.issym() or member.islnk())
                    and member.linkname
                    and not is_safe_archive_member_name(member.linkname)
                ):
                    budget.unsafe_paths += 1
    except Exception as e:
        logger.warning(f"TAR analysis error: {e}")
        if not budget.truncated:
            budget.truncated = True
            budget.reason = "tar_read_error"


def _is_tar_container(path: Path) -> bool:
    """Whether the decompressed payload is a tar, not a single opaque stream."""
    import tarfile

    try:
        return bool(tarfile.is_tarfile(path))
    except OSError:
        return False


def _analyze_gzip(path: Path, scan: _Scan, budget: ArchiveBudget) -> None:
    """A single-stream gzip carries exactly one member: the payload it holds.

    A ``.gz`` is not a tar. Opening one through ``tarfile`` fails, so before
    this branch existed the walk never started, the record said "member
    contents not inspected", and a plain gzip read as an archive whose members
    were left unexamined -- while the payload it does carry was never offered to
    the inspector at all. The member that exists is the decompressed payload, so
    that is what is enumerated and inspected here, under the same budget.
    """
    import gzip
    import struct

    try:
        name = _gzip_payload_name(path)
        with gzip.open(path, "rb") as payload:
            scan.mark_started()
            declared = _gzip_payload_size(path)
            head = payload.read(int(settings.max_archive_member_head_bytes))
    except Exception as exc:  # noqa: BLE001 - a header we cannot read is a fact
        logger.warning(f"gzip analysis error for {path}: {exc}")
        if not budget.truncated:
            budget.truncated = True
            budget.reason = "gzip_read_error"
        return

    if not scan.account(name, declared, budget):
        return
    # The payload is what this container holds, so it is inspected whatever its
    # extension: skipping it as an "unsupported member type" would report an
    # unexamined member for the one member there is.
    budget.charge_member_inspection(len(head))
    scan.inspection.members_listed += 1
    scan.inspection.record(
        name, declared, head, truncated_head=declared > len(head)
    )


def _gzip_payload_name(path: Path) -> str:
    """The payload name from the gzip header, or a name that says it is absent.

    The FNAME field is optional and is a name the *compressor* chose, so it is
    never treated as a path: only its suffix is used, by the same suspicious-name
    accounting every other member goes through.
    """
    import gzip

    # ``GzipFile.name`` is the filename handed to it, not the header's FNAME
    # field, so the original name is read from the header itself: byte 3 holds
    # the flags, and FNAME is the first optional field when its bit is set.
    try:
        with path.open("rb") as handle:
            header = handle.read(1024)
    except OSError:
        header = b""
    if len(header) > 10 and header[3] & 0x08:
        end = header.find(b"\x00", 10)
        if end != -1:
            candidate = header[10:end].decode("latin-1", errors="replace").strip()
            if candidate:
                return Path(candidate).name
    return f"{path.stem}.payload"


def _gzip_payload_size(path: Path) -> int:
    """The uncompressed size from the gzip trailer (ISIZE, modulo 2**32).

    Read from the last four bytes rather than by decompressing: the trailer is
    the container's own statement about its payload, and reading it costs one
    seek instead of a full expansion.
    """
    import struct

    try:
        with path.open("rb") as handle:
            handle.seek(-4, os.SEEK_END)
            (size,) = struct.unpack("<I", handle.read(4))
        return int(size)
    except (OSError, struct.error):
        return 0


def _read_tar_head(tf, member, limit: int) -> bytes:
    handle = tf.extractfile(member)
    if handle is None:
        return b""
    with handle:
        return handle.read(limit)


def _is_suspicious_filename(stem: str) -> bool:
    return any(keyword in stem for keyword in SUSPICIOUS_FILENAMES)
