"""Central size policy and ZIP metadata preflight without repeated parsing.

The per-format ceiling is enforced from the already-detected type, so neither
the API process, the executor, nor the worker classifies the same file twice.
A ZIP/ZIP64 central directory is bounded from its own EOCD declaration before
``zipfile.ZipFile`` materialises it.
"""

from __future__ import annotations

import struct
import zipfile
from pathlib import Path

import pytest

from config.settings import settings
from malguard.analyzers.archive.features import extract_archive_features
from malguard.analyzers.ooxml.package import inspect_package
from malguard.core.exceptions import FileTooLarge
from malguard.ml.archive_zip_features import extract_zip_features
from malguard.security import limits


def _zip_with_entries(path: Path, entries: int) -> None:
    with zipfile.ZipFile(path, "w") as archive:
        for index in range(entries):
            archive.writestr(f"part{index}.txt", "x")


def _zip64_declaration(
    *, entries: int = 5, directory_size: int = 56, directory_offset: int = 0
) -> bytes:
    record = bytearray(56)
    record[0:4] = b"PK\x06\x06"
    struct.pack_into("<Q", record, 32, entries)
    struct.pack_into("<Q", record, 40, directory_size)
    struct.pack_into("<Q", record, 48, directory_offset)

    locator = (
        b"PK\x06\x07"
        + struct.pack("<I", 0)
        + struct.pack("<Q", 0)
        + struct.pack("<I", 1)
    )

    eocd = bytearray(22)
    eocd[0:4] = b"PK\x05\x06"
    struct.pack_into("<H", eocd, 10, 0xFFFF)
    struct.pack_into("<I", eocd, 12, 0xFFFFFFFF)
    struct.pack_into("<I", eocd, 16, 0xFFFFFFFF)
    return bytes(record) + locator + bytes(eocd)


def test_already_detected_type_is_not_classified_again(
    tmp_path: Path, monkeypatch
) -> None:
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"%PDF-1.4\n%%EOF\n")

    def explode(*args, **kwargs):
        raise AssertionError("content must not be classified a second time")

    monkeypatch.setattr(limits, "analyze_path_type", explode)

    assert (
        limits.enforce_path_size_limit(sample, detected_type="pdf")
        == sample.stat().st_size
    )


def test_global_ceiling_is_enforced_before_any_classification(
    tmp_path: Path, monkeypatch
) -> None:
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x" * 10)
    monkeypatch.setattr(settings, "max_upload_size_mb", 0)

    def explode(*args, **kwargs):
        raise AssertionError("content must not be classified before the size gate")

    monkeypatch.setattr(limits, "analyze_path_type", explode)

    with pytest.raises(FileTooLarge) as excinfo:
        limits.enforce_path_size_limit(sample, detected_type="pdf")

    assert excinfo.value.max_size == 0


def test_provided_detected_type_still_uses_its_format_ceiling(
    tmp_path: Path, monkeypatch
) -> None:
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"%PDF-1.4\n" + b"A" * 64)
    monkeypatch.setitem(limits.PER_ANALYZER_MAX_SIZE, "pdf", 32)

    with pytest.raises(FileTooLarge) as excinfo:
        limits.enforce_path_size_limit(sample, detected_type="pdf")

    assert excinfo.value.max_size == 32


def test_zip_declaration_is_bounded_by_entry_count(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(settings, "max_archive_entries", 3)
    path = tmp_path / "many.zip"
    _zip_with_entries(path, 5)

    metadata = limits.inspect_zip_metadata(path)

    assert metadata.entries == 5
    assert metadata.truncated is True
    assert metadata.reason == "max_archive_entries"


def test_zip_central_directory_bytes_are_bounded(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(settings, "max_zip_central_directory_bytes", 16)
    path = tmp_path / "many.zip"
    _zip_with_entries(path, 20)

    metadata = limits.inspect_zip_metadata(path)

    assert metadata.truncated is True
    assert metadata.reason == "max_zip_central_directory_bytes"


def test_zip64_declaration_is_read_without_a_zipfile_object() -> None:
    data = _zip64_declaration(entries=5)

    metadata = limits.inspect_zip_metadata(data, max_entries=10)

    assert metadata.truncated is False
    assert metadata.entries == 5
    assert metadata.central_directory_size == 56


def test_zip64_entry_declaration_is_bounded() -> None:
    data = _zip64_declaration(entries=50)

    metadata = limits.inspect_zip_metadata(data, max_entries=10)

    assert metadata.truncated is True
    assert metadata.reason == "max_archive_entries"


def test_zip64_declaration_past_the_file_end_fails_closed() -> None:
    data = _zip64_declaration(entries=1, directory_offset=90, directory_size=56)

    metadata = limits.inspect_zip_metadata(data)

    assert metadata.truncated is True
    assert metadata.reason == "central_directory_out_of_bounds"


def test_zip64_sentinel_without_a_locator_fails_closed() -> None:
    eocd = bytearray(22)
    eocd[0:4] = b"PK\x05\x06"
    struct.pack_into("<H", eocd, 10, 0xFFFF)
    struct.pack_into("<I", eocd, 12, 0xFFFFFFFF)
    struct.pack_into("<I", eocd, 16, 0xFFFFFFFF)

    metadata = limits.inspect_zip_metadata(b"\x00" * 100 + bytes(eocd))

    assert metadata.truncated is True
    assert metadata.reason == "zip64_locator_missing"


def test_archive_features_refuse_materialisation_when_declaration_is_over_budget(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "max_archive_entries", 2)
    path = tmp_path / "many.zip"
    _zip_with_entries(path, 5)

    def explode(*args, **kwargs):
        raise AssertionError("zipfile.ZipFile must not materialise the directory")

    monkeypatch.setattr(zipfile, "ZipFile", explode)

    features = extract_archive_features(path)

    assert features["limits_truncated"] is True
    assert features["truncated_reason"] == "max_archive_entries"
    assert features["num_files"] == 0


def test_ooxml_inspection_refuses_materialisation_when_over_budget(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "max_archive_entries", 2)
    path = tmp_path / "many.docx"
    _zip_with_entries(path, 5)

    def explode(*args, **kwargs):
        raise AssertionError("zipfile.ZipFile must not materialise the directory")

    monkeypatch.setattr(zipfile, "ZipFile", explode)

    summary = inspect_package(path)

    assert summary.limits_truncated is True
    assert summary.truncated_reason == "max_archive_entries"


def test_zip_ml_features_stay_unreadable_when_declaration_is_refused(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "max_archive_entries", 2)
    path = tmp_path / "many.zip"
    _zip_with_entries(path, 5)

    def explode(*args, **kwargs):
        raise AssertionError("zipfile.ZipFile must not materialise the directory")

    monkeypatch.setattr(zipfile, "ZipFile", explode)

    features = extract_zip_features(path)

    assert features["zip_archive_readable"] == 0.0
