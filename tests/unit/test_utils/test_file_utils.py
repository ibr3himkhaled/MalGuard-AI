from __future__ import annotations

import io
import os
import tarfile
import zipfile
from pathlib import Path

import pytest

from malguard.common.utils.file_utils import (
    cleanup_orphaned_uploads,
    safe_extract_tar,
    safe_extract_zip,
)


def test_removes_orphaned_files_but_keeps_directories(tmp_path: Path) -> None:
    (tmp_path / "dead_sample.bin").write_bytes(b"MZ")
    (tmp_path / "another_leftover.exe").write_bytes(b"MZ")
    nested = tmp_path / "nested"
    nested.mkdir()
    (nested / "inside.txt").write_text("keep", encoding="utf-8")

    removed = cleanup_orphaned_uploads(tmp_path)

    assert sorted(removed) == ["another_leftover.exe", "dead_sample.bin"]
    assert not (tmp_path / "dead_sample.bin").exists()
    assert not (tmp_path / "another_leftover.exe").exists()
    assert nested.is_dir()
    assert (nested / "inside.txt").exists()


def test_missing_directory_is_a_no_op(tmp_path: Path) -> None:
    assert cleanup_orphaned_uploads(tmp_path / "does-not-exist") == []


def test_empty_directory_is_a_no_op(tmp_path: Path) -> None:
    assert cleanup_orphaned_uploads(tmp_path) == []


@pytest.mark.skipif(
    os.name != "nt",
    reason="open file handles do not prevent unlink on POSIX",
)
def test_locked_file_is_skipped(tmp_path: Path) -> None:
    locked = tmp_path / "in_use.bin"
    locked.write_bytes(b"open handle")
    handle = locked.open("rb")
    try:
        removed = cleanup_orphaned_uploads(tmp_path)
        assert locked.name not in removed
        assert locked.exists()
    finally:
        handle.close()


def _zip_with(tmp_path: Path, name: str) -> Path:
    archive = tmp_path / "archive.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr(name, b"payload")
    return archive


def _tar_with(tmp_path: Path, member: tarfile.TarInfo) -> Path:
    archive = tmp_path / "archive.tar"
    with tarfile.open(archive, "w") as tar:
        if member.isreg():
            member.size = len(b"payload")
            tar.addfile(member, io.BytesIO(b"payload"))
        else:
            tar.addfile(member)
    return archive


def test_safe_extract_zip_extracts_regular_member(tmp_path: Path) -> None:
    dest = tmp_path / "out"
    dest.mkdir()
    safe_extract_zip(_zip_with(tmp_path, "nested/file.txt"), dest)
    assert (dest / "nested" / "file.txt").read_bytes() == b"payload"


def test_safe_extract_zip_refuses_traversal(tmp_path: Path) -> None:
    dest = tmp_path / "out"
    dest.mkdir()
    with pytest.raises(ValueError, match="escapes destination"):
        safe_extract_zip(_zip_with(tmp_path, "../escape.txt"), dest)
    assert not (tmp_path / "escape.txt").exists()


def test_safe_extract_tar_extracts_regular_member(tmp_path: Path) -> None:
    dest = tmp_path / "out"
    dest.mkdir()
    safe_extract_tar(_tar_with(tmp_path, tarfile.TarInfo("nested/file.txt")), dest)
    assert (dest / "nested" / "file.txt").read_bytes() == b"payload"


def test_safe_extract_tar_refuses_traversal(tmp_path: Path) -> None:
    dest = tmp_path / "out"
    dest.mkdir()
    with pytest.raises(ValueError, match="escapes destination"):
        safe_extract_tar(_tar_with(tmp_path, tarfile.TarInfo("../escape.txt")), dest)
    assert not (tmp_path / "escape.txt").exists()


def test_safe_extract_tar_refuses_escaping_symlink(tmp_path: Path) -> None:
    dest = tmp_path / "out"
    dest.mkdir()
    link = tarfile.TarInfo("link")
    link.type = tarfile.SYMTYPE
    link.linkname = "../outside"
    with pytest.raises(ValueError, match="escapes destination"):
        safe_extract_tar(_tar_with(tmp_path, link), dest)
    assert not (tmp_path / "outside").exists()


def test_safe_extract_tar_refuses_escaping_hardlink(tmp_path: Path) -> None:
    dest = tmp_path / "out"
    dest.mkdir()
    link = tarfile.TarInfo("link")
    link.type = tarfile.LNKTYPE
    link.linkname = "../outside"
    with pytest.raises(ValueError, match="escapes destination"):
        safe_extract_tar(_tar_with(tmp_path, link), dest)
    assert not (tmp_path / "outside").exists()



def test_safe_extract_zip_rejects_uncompressed_size_over_limit(tmp_path: Path) -> None:
    dest = tmp_path / "out"
    dest.mkdir()
    with pytest.raises(ValueError, match="total uncompressed size limit"):
        safe_extract_zip(_zip_with(tmp_path, "large.txt"), dest, max_total_bytes=4)
    assert list(dest.iterdir()) == []


def test_safe_extract_zip_rejects_too_many_members(tmp_path: Path) -> None:
    archive = tmp_path / "many.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("one.txt", b"1")
        zf.writestr("two.txt", b"2")
    dest = tmp_path / "out"
    dest.mkdir()
    with pytest.raises(ValueError, match="member-count limit"):
        safe_extract_zip(archive, dest, max_members=1)
    assert list(dest.iterdir()) == []


def test_safe_extract_tar_rejects_uncompressed_size_over_limit(tmp_path: Path) -> None:
    dest = tmp_path / "out"
    dest.mkdir()
    archive = _tar_with(tmp_path, tarfile.TarInfo("large.txt"))
    with pytest.raises(ValueError, match="total uncompressed size limit"):
        safe_extract_tar(archive, dest, max_total_bytes=4)
    assert list(dest.iterdir()) == []


def test_safe_extract_tar_rejects_too_many_members(tmp_path: Path) -> None:
    archive = tmp_path / "many.tar"
    with tarfile.open(archive, "w") as tar:
        for name in ("one.txt", "two.txt"):
            info = tarfile.TarInfo(name)
            info.size = 1
            tar.addfile(info, io.BytesIO(b"x"))
    dest = tmp_path / "out"
    dest.mkdir()
    with pytest.raises(ValueError, match="member-count limit"):
        safe_extract_tar(archive, dest, max_members=1)
    assert list(dest.iterdir()) == []
