"""Honesty tests for the archive (container) structural validator.

``VALIDATED`` means the bounded header walk completed and every enumerated
member path is safe. It is never a malware verdict, never a claim about member
payloads, and never granted to a container whose headers could not be read or
whose enumeration the resource budget cut short.
"""

from __future__ import annotations

import io
import tarfile
import zipfile
from pathlib import Path

from malguard.validation import archive as validator_module
from malguard.validation.archive import validate_archive_structure
from malguard.validation.result import StructuralStatus


def _zip(tmp_path: Path, members: dict[str, bytes]) -> Path:
    path = tmp_path / "sample.zip"
    with zipfile.ZipFile(path, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return path


def test_valid_zip_is_validated(tmp_path: Path) -> None:
    result = validate_archive_structure(
        _zip(tmp_path, {"docs/readme.txt": b"hello", "docs/": b""})
    )

    assert result.status is StructuralStatus.VALIDATED
    assert result.complete is True
    names = {check.name for check in result.checks}
    assert {"archive_identified", "headers_enumerated", "member_paths"} <= names


def test_valid_tar_is_validated(tmp_path: Path) -> None:
    path = tmp_path / "sample.tar"
    payload = b"hello"
    with tarfile.open(path, "w") as archive:
        info = tarfile.TarInfo("folder/readme.txt")
        info.size = len(payload)
        archive.addfile(info, io.BytesIO(payload))

    assert validate_archive_structure(path).status is StructuralStatus.VALIDATED


def test_non_archive_is_invalid(tmp_path: Path) -> None:
    path = tmp_path / "not-an-archive.zip"
    path.write_bytes(b"this is not a zip container at all")

    result = validate_archive_structure(path)

    assert result.status is StructuralStatus.INVALID
    assert [c.name for c in result.checks if not c.passed] == ["archive_identified"]


def test_path_traversal_member_is_invalid(tmp_path: Path) -> None:
    result = validate_archive_structure(_zip(tmp_path, {"../escape.txt": b"x"}))

    assert result.status is StructuralStatus.INVALID
    failed = {check.name for check in result.checks if not check.passed}
    assert "member_paths" in failed


def test_unreadable_container_is_indeterminate(tmp_path: Path) -> None:
    # A RAR magic header followed by garbage: identified, but not enumerable.
    path = tmp_path / "broken.rar"
    path.write_bytes(b"Rar!\x1a\x07\x01" + b"\x00" * 32)

    result = validate_archive_structure(path)

    assert result.status is StructuralStatus.INDETERMINATE
    assert result.complete is False
    assert result.reason and "no archive members" in result.reason


def test_truncated_enumeration_is_never_validated(tmp_path: Path, monkeypatch) -> None:
    def truncated(_path, *, defaults_out=None):
        if defaults_out is not None:
            defaults_out.update({"file_size"})
        return {
            "file_size": 10,
            "num_files": 3,
            "num_dirs": 0,
            "unsafe_path_count": 0,
            "limits_truncated": True,
            "truncated_reason": "max_archive_entries",
        }

    monkeypatch.setattr(validator_module, "extract_archive_features", truncated)
    path = _zip(tmp_path, {"a.txt": b"a"})

    result = validate_archive_structure(path)

    assert result.status is StructuralStatus.INDETERMINATE
    assert result.complete is False
    assert "max_archive_entries" in (result.reason or "")


def test_truncated_flag_is_not_a_pass_through_of_the_header_name(
    tmp_path: Path, monkeypatch
) -> None:
    # The validator must key truncation off the recorded budget state, not off
    # the archive being large; a complete walk of a large archive still passes.
    def complete(_path, *, defaults_out=None):
        if defaults_out is not None:
            defaults_out.update({"file_size"})
        return {
            "file_size": 99_811_213,
            "num_files": 448,
            "num_dirs": 44,
            "unsafe_path_count": 0,
            "limits_truncated": False,
            "truncated_reason": None,
        }

    monkeypatch.setattr(validator_module, "extract_archive_features", complete)
    path = _zip(tmp_path, {"a.txt": b"a"})

    assert validate_archive_structure(path).status is StructuralStatus.VALIDATED