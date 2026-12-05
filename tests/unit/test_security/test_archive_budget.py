"""Archive inspection budgets: bounded, accounted, and honestly truncated.

Every test drives the real extractors with a small crafted archive. The policy
under test is the shared :class:`~malguard.security.limits.ArchiveBudget`, so a
directory-padded container, a declared-size bomb, a high-ratio member and an
attacker-sized OOXML listing must all stop at the same bound and report the
same ``limits_truncated``/``truncated_reason`` pair.
"""

from __future__ import annotations

import io
import struct
import sys
import tarfile
import types
import zipfile
import zlib
from pathlib import Path

import pytest

from config.settings import settings
from malguard.analyzers.archive.features import extract_archive_features
from malguard.analyzers.ooxml.package import inspect_package
from malguard.security.limits import inspect_7z_metadata


def _zip_with_directories(path: Path, directories: int, files: int = 1) -> None:
    with zipfile.ZipFile(path, "w") as archive:
        for index in range(directories):
            archive.writestr(f"dir{index}/", b"")
        for index in range(files):
            archive.writestr(f"file{index}.txt", b"x")


def _tar_with_directories(path: Path, directories: int) -> None:
    with tarfile.open(path, "w") as archive:
        for index in range(directories):
            info = tarfile.TarInfo(f"dir{index}")
            info.type = tarfile.DIRTYPE
            archive.addfile(info)
        payload = b"x"
        info = tarfile.TarInfo("file.txt")
        info.size = len(payload)
        archive.addfile(info, io.BytesIO(payload))


def test_zip_directory_entries_are_included_in_the_declaration_bound(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "max_archive_entries", 3)
    path = tmp_path / "padded.zip"
    _zip_with_directories(path, directories=5)

    features = extract_archive_features(path)

    # The EOCD declaration itself is over budget, so the central directory is
    # never materialised: no member-derived count is presented as complete.
    assert features["limits_truncated"] is True
    assert features["truncated_reason"] == "max_archive_entries"
    assert features["num_dirs"] == 0
    assert features["num_files"] == 0


def test_tar_directories_are_charged_to_the_entry_budget(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "max_archive_entries", 3)
    path = tmp_path / "padded.tar"
    _tar_with_directories(path, directories=5)

    features = extract_archive_features(path)

    assert features["limits_truncated"] is True
    assert features["truncated_reason"] == "max_archive_entries"
    assert features["num_dirs"] <= 3


def test_tar_links_and_special_members_are_charged_to_the_entry_budget(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "max_archive_entries", 3)
    path = tmp_path / "links.tar"
    with tarfile.open(path, "w") as archive:
        for index in range(5):
            info = tarfile.TarInfo(f"link{index}")
            info.type = tarfile.SYMTYPE
            info.linkname = "target"
            archive.addfile(info)

    features = extract_archive_features(path)

    assert features["limits_truncated"] is True
    assert features["truncated_reason"] == "max_archive_entries"
    # Links are members the listing can pad with; none is skipped as if the
    # archive were smaller than it is.
    assert features["num_files"] <= 3


def test_archive_time_budget_stops_directory_enumeration(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "archive_time_budget_seconds", -1.0)
    path = tmp_path / "slow.zip"
    _zip_with_directories(path, directories=5)

    features = extract_archive_features(path)

    assert features["limits_truncated"] is True
    assert features["truncated_reason"] == "archive_time_budget_seconds"
    assert features["num_dirs"] == 0


def test_declared_total_size_is_bounded_without_decompressing(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "max_total_extracted_mb", 1)
    path = tmp_path / "declared-bomb.zip"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("large.bin", b"\0" * (2 * 1024 * 1024))

    features = extract_archive_features(path)

    assert features["limits_truncated"] is True
    assert features["truncated_reason"] == "max_total_extracted_mb"
    assert features["total_uncompressed_size"] <= 2 * 1024 * 1024


def test_decompression_ratio_is_bounded(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(settings, "max_decompression_ratio", 1)
    path = tmp_path / "ratio.zip"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("zeros.bin", b"\0" * 100_000)

    features = extract_archive_features(path)

    assert features["limits_truncated"] is True
    assert features["truncated_reason"] == "max_decompression_ratio"


def test_seven_zip_declared_sizes_are_accounted(tmp_path: Path) -> None:
    py7zr = pytest.importorskip("py7zr")
    path = tmp_path / "sample.7z"
    payload = b"x" * 200
    with py7zr.SevenZipFile(path, "w") as archive:
        archive.writestr(payload, "member.txt")

    features = extract_archive_features(path)

    assert features["limits_truncated"] is False
    assert features["num_files"] == 1
    assert features["total_uncompressed_size"] == len(payload)


def test_seven_zip_time_budget_stops_enumeration(
    tmp_path: Path, monkeypatch
) -> None:
    py7zr = pytest.importorskip("py7zr")
    monkeypatch.setattr(settings, "archive_time_budget_seconds", -1.0)
    path = tmp_path / "slow.7z"
    with py7zr.SevenZipFile(path, "w") as archive:
        archive.writestr(b"x" * 16, "member.txt")

    features = extract_archive_features(path)

    assert features["limits_truncated"] is True
    assert features["truncated_reason"] == "archive_time_budget_seconds"
    assert features["num_files"] == 0


def test_ooxml_info_map_is_bounded_before_derivation(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "max_archive_entries", 2)
    path = tmp_path / "bounded.docx"
    with zipfile.ZipFile(path, "w") as archive:
        for index in range(5):
            archive.writestr(f"word/part{index}.xml", "<x/>")

    summary = inspect_package(path)

    assert summary.limits_truncated is True
    assert summary.truncated_reason == "max_archive_entries"
    # The EOCD declaration is over budget, so the central directory was never
    # materialised and no partial count is presented as a complete walk.
    assert summary.entry_count == 0
    assert summary.file_count == 0
    assert summary.structure_digest == ""


def test_ooxml_directory_entries_are_included_in_the_declaration_bound(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "max_archive_entries", 2)
    path = tmp_path / "padded.docx"
    with zipfile.ZipFile(path, "w") as archive:
        for index in range(5):
            archive.writestr(f"word/empty{index}/", b"")
        archive.writestr("word/document.xml", "<doc/>")

    summary = inspect_package(path)

    assert summary.limits_truncated is True
    assert summary.truncated_reason == "max_archive_entries"
    assert summary.directory_count == 0
    assert summary.entry_count == 0


def test_ooxml_time_budget_stops_enumeration(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "archive_time_budget_seconds", -1.0)
    path = tmp_path / "slow.docx"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("word/document.xml", "<doc/>")

    summary = inspect_package(path)

    assert summary.limits_truncated is True
    assert summary.truncated_reason == "archive_time_budget_seconds"
    assert summary.entry_count == 0


def test_ooxml_declared_size_is_bounded(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(settings, "max_total_extracted_mb", 1)
    path = tmp_path / "declared-bomb.docx"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("word/document.xml", b"\0" * (2 * 1024 * 1024))

    summary = inspect_package(path)

    assert summary.limits_truncated is True
    assert summary.truncated_reason == "max_total_extracted_mb"
    assert summary.total_uncompressed <= 2 * 1024 * 1024


def test_ooxml_unsafe_path_is_counted_once(tmp_path: Path) -> None:
    path = tmp_path / "traversal.docx"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("../escape.txt", "x")
        archive.writestr("word/document.xml", "<doc/>")

    summary = inspect_package(path)

    assert summary.unsafe_paths == 1

@pytest.mark.parametrize(
    "members",
    [
        [("program.exe", b"exe"), ("launch.ps1", b"script")],
        [("launch.ps1", b"script"), ("program.exe", b"exe")],
    ],
)
def test_archive_suspicious_member_flags_accumulate_without_order_dependence(
    tmp_path: Path, members
) -> None:
    path = tmp_path / "mixed.zip"
    with zipfile.ZipFile(path, "w") as archive:
        for name, payload in members:
            archive.writestr(name, payload)

    features = extract_archive_features(path)

    assert features["has_executable"] is True
    assert features["has_script"] is True


def _seven_zip_header(next_header_size: int) -> bytes:
    start_header = struct.pack("<QQI", 0, next_header_size, 0)
    crc = zlib.crc32(start_header) & 0xFFFFFFFF
    return (
        b"7z\xbc\xaf\x27\x1c"
        + b"\x00\x04"
        + struct.pack("<I", crc)
        + start_header
    )


def test_7z_header_declaration_is_bounded_before_py7zr_initialization(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "max_zip_central_directory_bytes", 64)
    path = tmp_path / "oversized-header.7z"
    path.write_bytes(_seven_zip_header(65))
    calls = []

    class UnexpectedParser:
        def __init__(self, *args, **kwargs):
            calls.append((args, kwargs))
            raise AssertionError("py7zr must not be constructed for an oversized header")

    monkeypatch.setitem(
        sys.modules,
        "py7zr",
        types.SimpleNamespace(SevenZipFile=UnexpectedParser),
    )

    features = extract_archive_features(path)

    assert features["limits_truncated"] is True
    assert features["truncated_reason"] == "max_7z_header_bytes"
    assert calls == []


def test_7z_metadata_rejects_bad_start_header_crc(tmp_path: Path) -> None:
    path = tmp_path / "bad-crc.7z"
    header = bytearray(_seven_zip_header(0))
    header[8] ^= 0xFF
    path.write_bytes(header)

    metadata = inspect_7z_metadata(path)

    assert metadata.truncated is True
    assert metadata.reason == "7z_start_header_crc_invalid"

