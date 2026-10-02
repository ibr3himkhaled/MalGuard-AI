from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path
from typing import IO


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


def cleanup_orphaned_uploads(upload_dir: Path) -> list[str]:
    """Remove files left behind by analyses that never ran or were interrupted.

    Uploaded samples are deleted inside the analysis ``finally`` block, so any
    file still present when the process starts is an orphan.
    """
    removed: list[str] = []
    if not upload_dir.exists():
        return removed
    for entry in sorted(upload_dir.iterdir()):
        if not entry.is_file():
            continue
        try:
            entry.unlink()
            removed.append(entry.name)
        except OSError:
            continue
    return removed
