from __future__ import annotations

import os
import shutil
import tarfile
import tempfile
import time
import zipfile
from pathlib import Path
from typing import IO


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


def safe_extract_zip(archive: Path, dest_dir: Path) -> None:
    """Extract ``archive`` into ``dest_dir``, refusing escaping members."""
    dest_root = dest_dir.resolve()
    with zipfile.ZipFile(archive) as zf:
        for member in zf.infolist():
            _refuse_unsafe_member(member.filename, dest_root)
        zf.extractall(dest_root)


def safe_extract_tar(archive: Path, dest_dir: Path) -> None:
    """Extract ``archive`` into ``dest_dir``, refusing escaping members/links."""
    dest_root = dest_dir.resolve()
    with tarfile.open(archive, "r:*") as tar:
        for member in tar.getmembers():
            target = _refuse_unsafe_member(member.name, dest_root)
            if member.issym():
                _refuse_unsafe_member(member.linkname, target.parent)
            elif member.islnk():
                _refuse_unsafe_member(member.linkname, dest_root)
            elif member.isdev() or member.isfifo():
                raise ValueError(
                    f"unsupported special file in archive: {member.name!r}"
                )
        # Python 3.11.4+ also strips setuid/setgid bits and unsafe links.
        if hasattr(tarfile, "data_filter"):
            tar.extractall(dest_root, filter="data")
        else:
            tar.extractall(dest_root)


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
