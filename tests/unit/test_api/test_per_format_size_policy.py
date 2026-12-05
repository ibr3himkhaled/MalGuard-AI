"""The central per-format size policy is applied before expensive work.

The policy lives in ``malguard.security.limits`` and is keyed by the
content-detected format, not the upload's extension. These tests pin the
upload finalisation boundary and the executor's secondary-extraction entry
point so a sample above its family's ceiling is rejected instead of parsed.
"""

from __future__ import annotations

import zipfile
from pathlib import Path

import pytest

from malguard.api.routes.analyze import _finalize_upload
from malguard.core.exceptions import FileTooLarge
from malguard.execution.executor import AnalysisExecutor
from malguard.security.limits import PER_ANALYZER_MAX_SIZE


def _pdf(size: int) -> bytes:
    header = b"%PDF-1.4\n"
    assert size >= len(header)
    return header + b"A" * (size - len(header))


def _zip_archive(size: int) -> bytes:
    header = b"PK\x03\x04"
    return header + b"\x00" * (size - len(header))


def _staged(tmp_path: Path, name: str, data: bytes) -> Path:
    path = tmp_path / name
    path.write_bytes(data)
    return path


def test_upload_below_detected_format_limit_is_persisted(tmp_path, monkeypatch) -> None:
    monkeypatch.setitem(PER_ANALYZER_MAX_SIZE, "pdf", 64)
    staged = _staged(tmp_path, "sample.pdf", _pdf(32))

    storage_path, validation = _finalize_upload(staged, "sample.pdf", 32, "a" * 64)

    assert validation.file_type == "pdf"
    assert storage_path.is_file()
    assert storage_path.stat().st_size == 32


def test_upload_at_detected_format_limit_is_persisted(tmp_path, monkeypatch) -> None:
    monkeypatch.setitem(PER_ANALYZER_MAX_SIZE, "pdf", 64)
    staged = _staged(tmp_path, "sample.pdf", _pdf(64))

    storage_path, validation = _finalize_upload(staged, "sample.pdf", 64, "a" * 64)

    assert validation.file_type == "pdf"
    assert storage_path.is_file()


def test_upload_above_detected_format_limit_is_rejected_before_writing(
    tmp_path, monkeypatch
) -> None:
    monkeypatch.setitem(PER_ANALYZER_MAX_SIZE, "pdf", 64)
    staged = _staged(tmp_path, "sample.pdf", _pdf(65))

    with pytest.raises(FileTooLarge) as excinfo:
        _finalize_upload(staged, "sample.pdf", 65, "a" * 64)

    assert excinfo.value.max_size == 64
    assert not staged.exists()


def test_limit_follows_detected_content_not_the_extension(tmp_path, monkeypatch) -> None:
    # A PDF named .exe must use the PDF ceiling, not the much larger PE one.
    monkeypatch.setitem(PER_ANALYZER_MAX_SIZE, "pdf", 64)
    monkeypatch.setitem(PER_ANALYZER_MAX_SIZE, "pe", 1024 * 1024)
    staged = _staged(tmp_path, "misleading.exe", _pdf(65))

    with pytest.raises(FileTooLarge) as excinfo:
        _finalize_upload(staged, "misleading.exe", 65, "a" * 64)

    assert excinfo.value.max_size == 64
    assert not staged.exists()


def test_direct_executor_prediction_is_rejected_before_secondary_extraction(
    tmp_path, monkeypatch
) -> None:
    monkeypatch.setitem(PER_ANALYZER_MAX_SIZE, "archive", 32)
    path = tmp_path / "sample.zip"
    path.write_bytes(_zip_archive(33))

    executor = object.__new__(AnalysisExecutor)
    with pytest.raises(FileTooLarge):
        executor._predict_impl({}, "archive", "sample.zip", str(path))


def test_secondary_ml_extraction_does_not_run_for_oversized_archive(
    tmp_path, monkeypatch
) -> None:
    """The archive ML extractor is never reached for an oversized sample."""
    monkeypatch.setitem(PER_ANALYZER_MAX_SIZE, "archive", 32)
    path = tmp_path / "sample.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("a.txt", "x" * 200)
    assert path.stat().st_size > 32

    executor = object.__new__(AnalysisExecutor)
    with pytest.raises(FileTooLarge):
        executor._predict_impl({}, "archive", "sample.zip", str(path))
