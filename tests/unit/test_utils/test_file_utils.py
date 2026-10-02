from __future__ import annotations

from pathlib import Path

from malguard.common.utils.file_utils import cleanup_orphaned_uploads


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
