from __future__ import annotations

import os
import shutil
import tarfile
import tempfile
import time
import zipfile
from pathlib import Path
from stat import S_IFLNK
from typing import IO


MAX_ARCHIVE_MEMBERS = 100_000
MAX_ARCHIVE_TOTAL_BYTES = 20 * 1024**3
MAX_ARCHIVE_MEMBER_BYTES = 4 * 1024**3


def _validate_archive_limits(
    *, max_members: int, max_total_bytes: int, max_member_bytes: int
) -> None:
    if max_members <= 0 or max_total_bytes < 0 or max_member_bytes < 0:
        raise ValueError("archive extraction limits must be positive/non-negative")


def _check_archive_member_size(
    name: str, size: int, *, max_member_bytes: int
) -> None:
    if size < 0:
        raise ValueError(f"archive member has a negative uncompressed size: {name!r}")
    if size > max_member_bytes:
        raise ValueError(
            f"archive member exceeds uncompressed size limit "
            f"({size} > {max_member_bytes}): {name!r}"
        )


def _refuse_unsafe_member(name: str, dest_root: Path) -> Path:
    target = (dest_root / name).resolve()
    if not target.is_relative_to(dest_root):
        raise ValueError(f"archive member escapes destination: {name!r}")
    return target


def safe_ensure_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    return path


def safe_temp_file(suffix: str | None = None) -> str:
    fd, path = tempfile.mkstemp(suffix=suffix)
    os.close(fd)
    return path


def safe_temp_dir() -> str:
    return tempfile.mkdtemp()


def copy_file_to_dir(src: Path, dst_dir: Path, new_name: str | None = None) -> Path:
    safe_ensure_dir(dst_dir)
    dst = dst_dir / (new_name or src.name)
    shutil.copy2(str(src), str(dst))
    return dst


def move_file_to_dir(src: Path, dst_dir: Path, new_name: str | None = None) -> Path:
    safe_ensure_dir(dst_dir)
    dst = dst_dir / (new_name or src.name)
    shutil.move(str(src), str(dst))
    return dst


def read_file_chunk(file: IO[bytes], chunk_size: int = 4096) -> bytes:
    return file.read(chunk_size)


def get_file_size(path: Path) -> int:
    return path.stat().st_size


def delete_file(path: Path) -> None:
    if path.exists():
        path.unlink()


def clean_temp_dir(path: Path) -> None:
    if path.exists():
        shutil.rmtree(str(path), ignore_errors=True)


def safe_extract_zip(
    archive: Path,
    dest_dir: Path,
    *,
    max_members: int = MAX_ARCHIVE_MEMBERS,
    max_total_bytes: int = MAX_ARCHIVE_TOTAL_BYTES,
    max_member_bytes: int = MAX_ARCHIVE_MEMBER_BYTES,
) -> None:
    """Extract a ZIP archive with path, member-count and size limits."""
    _validate_archive_limits(
        max_members=max_members,
        max_total_bytes=max_total_bytes,
        max_member_bytes=max_member_bytes,
    )
    dest_root = dest_dir.resolve()
    total_bytes = 0
    with zipfile.ZipFile(archive) as zf:
        members = zf.infolist()
        if len(members) > max_members:
            raise ValueError(
                f"archive exceeds member-count limit ({len(members)} > {max_members})"
            )
        for member in members:
            _refuse_unsafe_member(member.filename, dest_root)
            _check_archive_member_size(
                member.filename, member.file_size, max_member_bytes=max_member_bytes
            )
            mode = (member.external_attr >> 16) & 0o170000
            if mode == S_IFLNK:
                raise ValueError(
                    f"ZIP symlink members are not supported: {member.filename!r}"
                )
            total_bytes += member.file_size
            if total_bytes > max_total_bytes:
                raise ValueError(
                    "archive exceeds total uncompressed size limit "
                    f"({total_bytes} > {max_total_bytes})"
                )
        zf.extractall(dest_root)


def safe_extract_tar(
    archive: Path,
    dest_dir: Path,
    *,
    max_members: int = MAX_ARCHIVE_MEMBERS,
    max_total_bytes: int = MAX_ARCHIVE_TOTAL_BYTES,
    max_member_bytes: int = MAX_ARCHIVE_MEMBER_BYTES,
) -> None:
    """Extract a TAR archive with path, link, member-count and size limits."""
    _validate_archive_limits(
        max_members=max_members,
        max_total_bytes=max_total_bytes,
        max_member_bytes=max_member_bytes,
    )
    dest_root = dest_dir.resolve()
    with tarfile.open(archive, "r:*") as tar:
        members: list[tarfile.TarInfo] = []
        total_bytes = 0
        # Stream headers and enforce the entry cap before retaining an
        # unbounded getmembers() list in memory.
        for member in tar:
            if len(members) >= max_members:
                raise ValueError(
                    f"archive exceeds member-count limit ({len(members) + 1} > {max_members})"
                )
            target = _refuse_unsafe_member(member.name, dest_root)
            if member.issym():
                _refuse_unsafe_member(member.linkname, target.parent)
            elif member.islnk():
                _refuse_unsafe_member(member.linkname, dest_root)
            elif member.isdev() or member.isfifo():
                raise ValueError(
                    f"unsupported special file in archive: {member.name!r}"
                )
            if member.isfile():
                _check_archive_member_size(
                    member.name, member.size, max_member_bytes=max_member_bytes
                )
                total_bytes += member.size
                if total_bytes > max_total_bytes:
                    raise ValueError(
                        "archive exceeds total uncompressed size limit "
                        f"({total_bytes} > {max_total_bytes})"
                    )
            members.append(member)
        if hasattr(tarfile, "data_filter"):
            tar.extractall(dest_root, members=members, filter="data")
        else:
            tar.extractall(dest_root, members=members)


def cleanup_orphaned_uploads(
    upload_dir: Path, *, max_age_seconds: float = 0
) -> list[str]:
    """Remove files left behind by interrupted analyses.

    A positive ``max_age_seconds`` protects uploads another worker may still be
    using: a started job is bounded by the analysis timeout, so only older files
    can safely be treated as orphans at startup.
    """
    removed: list[str] = []
    if not upload_dir.exists():
        return removed
    cutoff = time.time() - max(0.0, max_age_seconds)
    for entry in sorted(upload_dir.iterdir()):
        if not entry.is_file():
            continue
        try:
            if max_age_seconds > 0 and entry.stat().st_mtime > cutoff:
                continue
            entry.unlink()
            removed.append(entry.name)
        except OSError:
            continue
    return removed
