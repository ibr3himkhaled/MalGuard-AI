"""Regression coverage for the four security-review findings.

Finding 1: archive ML must not score a partial extraction.
Finding 1/3: TAR/RAR/7z extraction status is authoritative and bounded.
Finding 4: size is enforced from ``stat`` before classification, the validated
classification is reused, and no API-process retry follows a worker refusal.
"""

from __future__ import annotations

import io
import queue
import sys
import tarfile
import types
from datetime import datetime, timezone
from pathlib import Path

import pytest

from config.settings import settings
from malguard.analyzers.archive.features import extract_archive_features
from malguard.api.routes import analyze as analyze_routes
from malguard.common.types import ValidationResult
from malguard.core.exceptions import FileTooLarge
from malguard.execution.contracts import AnalysisJob
from malguard.execution.executor import AnalysisExecutor, JobContext
from malguard.ml.archive_rar_features import extract_rar_features_with_status
from malguard.ml.archive_tar_features import extract_tar_features_with_status
from malguard.security.limits import enforce_path_size_limit

# --- Finding 1: ML extraction status --------------------------------------


def _padded_tar(path: Path, members: int = 6) -> None:
    with tarfile.open(path, "w") as archive:
        for index in range(members):
            info = tarfile.TarInfo(f"dir{index}")
            info.type = tarfile.DIRTYPE
            archive.addfile(info)
        payload = b"x"
        info = tarfile.TarInfo("file.txt")
        info.size = len(payload)
        archive.addfile(info, io.BytesIO(payload))


def test_tar_ml_extractor_reports_truncation_instead_of_a_partial_vector(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "max_archive_entries", 3)
    path = tmp_path / "padded.tar"
    _padded_tar(path)

    features, status = extract_tar_features_with_status(path)

    assert status.truncated is True
    assert status.reason == "max_archive_entries"
    assert status.complete is False
    assert features["tar_limits_truncated"] == 1.0
    # Directories are members: the walk stopped inside the declaration rather
    # than presenting a complete-looking count.
    assert features["tar_entry_count"] <= 3


def test_worker_archive_section_carries_the_extraction_status(
    tmp_path: Path, monkeypatch
) -> None:
    from malguard.execution import secondary_features

    monkeypatch.setattr(settings, "max_archive_entries", 3)
    path = tmp_path / "padded.tar"
    _padded_tar(path)

    section = secondary_features._archive(path)

    assert section["format"] == "tar"
    assert section["extraction"]["readable"] is True
    assert section["extraction"]["truncated"] is True
    assert section["extraction"]["reason"] == "max_archive_entries"


def _fake_rarfile(entries: list[types.SimpleNamespace], processed: list[str]):
    class FakeRarFile:
        def __init__(self, path, info_callback=None):
            for info in entries:
                processed.append(info.filename)
                if info_callback is not None:
                    info_callback(info)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        solid = False
        encrypted = False
        recovery_record = False

    return types.SimpleNamespace(RarFile=FakeRarFile)


def _rar_entry(name: str):
    return types.SimpleNamespace(
        filename=name,
        file_size=1,
        compress_size=1,
        is_dir=lambda: False,
        is_file=lambda: True,
        encrypted=False,
    )


def test_rar_ml_extractor_stops_the_header_callback_on_budget(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "max_archive_entries", 3)
    path = tmp_path / "padded.rar"
    path.write_bytes(b"Rar!\x1a\x07\x01\x00" + b"\x00" * 16)
    processed: list[str] = []
    monkeypatch.setitem(
        sys.modules,
        "rarfile",
        _fake_rarfile([_rar_entry(f"file{i}.bin") for i in range(8)], processed),
    )

    features, status = extract_rar_features_with_status(path)

    assert status.truncated is True
    assert status.reason == "max_archive_entries"
    assert features["rar_limits_truncated"] == 1.0
    # Parsing stopped inside the callback, not after all eight headers. At
    # most one header beyond the budget is read before the callback refuses.
    assert len(processed) <= 4


def test_seven_zip_ml_extractor_reports_a_budget_stop(
    tmp_path: Path, monkeypatch
) -> None:
    py7zr = pytest.importorskip("py7zr")
    from malguard.ml.archive_7z_features import extract_sevenzip_features_with_status

    path = tmp_path / "padded.7z"
    with py7zr.SevenZipFile(path, "w") as archive:
        for index in range(6):
            archive.writestr(b"x", f"file{index}.bin")
    monkeypatch.setattr(settings, "max_archive_entries", 3)

    features, status = extract_sevenzip_features_with_status(path)

    assert status.truncated is True
    assert status.reason == "max_archive_entries"
    assert features["sevenzip_limits_truncated"] == 1.0


def _bare_executor(monkeypatch, fmt: str = "tar") -> AnalysisExecutor:
    executor = AnalysisExecutor.__new__(AnalysisExecutor)
    executor._identify_archive_format = lambda path: fmt
    # Any attempt to reach the model would touch this and fail the test.
    executor.inference_service = None
    return executor


def test_predict_archive_withholds_a_truncated_worker_bundle(
    tmp_path: Path, monkeypatch
) -> None:
    path = tmp_path / "sample.tar"
    path.write_bytes(b"x")
    executor = _bare_executor(monkeypatch)
    secondary = {
        "archive": {
            "format": "tar",
            "features": {
                "tar_archive_readable": 1.0,
                "tar_limits_truncated": 0.0,
            },
            "extraction": {
                "readable": True,
                "truncated": True,
                "reason": "max_archive_entries",
                "complete": False,
            },
        }
    }

    result, error, outcome = executor._predict_archive(
        str(path), "sample.tar", secondary
    )

    assert result is None
    assert outcome == "withheld"
    assert "incomplete" in error
    assert "max_archive_entries" in error


def test_predict_archive_withholds_unreadable_direct_extraction(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "max_archive_entries", 3)
    path = tmp_path / "padded.tar"
    _padded_tar(path)
    executor = _bare_executor(monkeypatch)

    result, error, outcome = executor._predict_archive(str(path), "padded.tar", None)

    assert result is None
    assert outcome == "withheld"
    assert "incomplete" in error


def test_predict_archive_withholds_missing_contract_features(
    tmp_path: Path, monkeypatch
) -> None:
    path = tmp_path / "sample.tar"
    path.write_bytes(b"x")
    executor = _bare_executor(monkeypatch)
    secondary = {
        "archive": {
            "format": "tar",
            "features": {"tar_archive_readable": 1.0},
            "extraction": {
                "readable": True,
                "truncated": False,
                "reason": None,
                "complete": True,
            },
        }
    }

    result, error, outcome = executor._predict_archive(
        str(path), "sample.tar", secondary
    )

    assert result is None
    assert outcome == "withheld"
    assert "contract is incomplete" in error


def test_predict_archive_does_not_reparse_after_a_worker_section_failure(
    tmp_path: Path, monkeypatch
) -> None:
    path = tmp_path / "sample.rar"
    path.write_bytes(b"Rar!\x1a\x07\x01\x00")
    executor = _bare_executor(monkeypatch, fmt="rar")

    def _explode(*args, **kwargs):
        raise AssertionError("the API process re-read the failed archive")

    monkeypatch.setattr(
        "malguard.ml.archive_rar_features.extract_rar_features_with_status", _explode
    )

    result, error, outcome = executor._predict_archive(
        str(path),
        "sample.rar",
        {"archive": {"_error": "RuntimeError: parser crashed"}},
    )

    assert result is None
    assert outcome == "unavailable"
    assert "parser crashed" in error


# --- Finding 3: static archive walk is bounded ----------------------------


def test_static_rar_callback_stops_before_the_full_header_list(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "max_archive_entries", 3)
    path = tmp_path / "static-padded.rar"
    path.write_bytes(b"Rar!\x1a\x07\x01\x00" + b"\x00" * 16)
    processed: list[str] = []
    monkeypatch.setitem(
        sys.modules,
        "rarfile",
        _fake_rarfile([_rar_entry(f"file{i}.bin") for i in range(8)], processed),
    )

    features = extract_archive_features(path)

    assert features["limits_truncated"] is True
    assert features["truncated_reason"] == "max_archive_entries"
    assert len(processed) <= 4


def test_static_seven_zip_member_walk_is_budget_charged(
    tmp_path: Path, monkeypatch
) -> None:
    py7zr = pytest.importorskip("py7zr")
    path = tmp_path / "static-padded.7z"
    with py7zr.SevenZipFile(path, "w") as archive:
        for index in range(6):
            archive.writestr(b"x", f"file{index}.bin")
    monkeypatch.setattr(settings, "max_archive_entries", 3)

    features = extract_archive_features(path)

    # The library materialises the header; the member walk is still bounded
    # and the partial count is never presented as complete.
    assert features["limits_truncated"] is True
    assert features["truncated_reason"] == "max_archive_entries"
    assert features["num_files"] <= 3


# --- Finding 4: size before classification --------------------------------


def test_finalize_upload_checks_global_size_before_classification(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "max_upload_size_mb", 0)
    temp = tmp_path / ".upload-abc.zip"
    temp.write_bytes(b"x" * 64)
    classified = False

    def _detect(path):
        nonlocal classified
        classified = True
        raise AssertionError("classification ran before the global size check")

    monkeypatch.setattr(analyze_routes.file_type_detector, "detect", _detect)

    with pytest.raises(FileTooLarge):
        analyze_routes._finalize_upload(temp, "sample.zip", 64, "0" * 64)

    assert classified is False
    assert not temp.exists()


def test_finalize_upload_classifies_once_then_applies_the_format_limit(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "max_upload_size_mb", 200)
    temp = tmp_path / ".upload-abc.zip"
    temp.write_bytes(b"PK\x03\x04" + b"x" * 16)
    order: list[str] = []

    def _detect(path):
        order.append("detect")
        return ValidationResult(
            valid=True,
            file_type="archive",
            mime_type="application/zip",
            extensions=[".zip"],
            error=None,
        )

    def _enforce(size, analyzer_type):
        order.append(f"limit:{analyzer_type}")
        return size

    monkeypatch.setattr(analyze_routes.file_type_detector, "detect", _detect)
    monkeypatch.setattr(analyze_routes, "enforce_size_limit", _enforce)

    storage, validation = analyze_routes._finalize_upload(
        temp, "sample.zip", temp.stat().st_size, "a" * 64
    )

    assert order == ["detect", "limit:archive"]
    assert validation.file_type == "archive"
    assert storage.exists()
    storage.unlink()


def test_path_size_check_uses_stat_before_running_the_detector(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "max_upload_size_mb", 0)
    path = tmp_path / "oversized.bin"
    path.write_bytes(b"x" * 64)

    def _detect(*args, **kwargs):
        raise AssertionError("detector ran before the global stat check")

    monkeypatch.setattr(
        "malguard.security.limits.analyze_path_type", _detect
    )

    with pytest.raises(FileTooLarge):
        enforce_path_size_limit(path, detected_type=None)


def test_path_size_check_reuses_a_validated_classification(
    tmp_path: Path, monkeypatch
) -> None:
    path = tmp_path / "small.zip"
    path.write_bytes(b"PK\x03\x04")

    def _detect(*args, **kwargs):
        raise AssertionError("classification was repeated")

    monkeypatch.setattr(
        "malguard.security.limits.analyze_path_type", _detect
    )

    assert enforce_path_size_limit(path, detected_type="archive") == 4


def test_executor_applies_the_limit_before_dispatching_a_worker(
    tmp_path: Path, monkeypatch
) -> None:
    path = tmp_path / "sample.zip"
    path.write_bytes(b"PK\x03\x04")
    calls: list[tuple[str, str | None]] = []

    def _enforce(storage_path, declared_type=None, *, detected_type=None):
        calls.append((str(storage_path), detected_type))
        raise FileTooLarge(1, 0)

    monkeypatch.setattr(
        "malguard.execution.executor.enforce_path_size_limit", _enforce
    )
    executor = AnalysisExecutor.__new__(AnalysisExecutor)
    executor._pool = types.SimpleNamespace(
        run_job=lambda *a, **k: pytest.fail("worker dispatched before size check")
    )
    job = AnalysisJob(
        analysis_id="0f7f8f22-1111-4222-8333-444444444444",
        storage_path=str(path),
        file_name="sample.zip",
        file_type="archive",
        sha256="0" * 64,
        file_size=path.stat().st_size,
    )
    context = JobContext(
        safe_name="sample.zip",
        file_hash="0" * 64,
        size=path.stat().st_size,
        started_at=datetime.now(timezone.utc),
    )

    with pytest.raises(FileTooLarge):
        executor._analyze(job, context, queue.SimpleQueue())

    # The already-classified type is passed through; the detector is not rerun.
    assert calls == [(str(path), "archive")]


def test_direct_predict_path_also_applies_the_limit(
    tmp_path: Path, monkeypatch
) -> None:
    path = tmp_path / "sample.zip"
    path.write_bytes(b"PK\x03\x04")
    calls: list[str | None] = []

    def _enforce(storage_path, declared_type=None, *, detected_type=None):
        calls.append(detected_type)
        raise FileTooLarge(1, 0)

    monkeypatch.setattr(
        "malguard.execution.executor.enforce_path_size_limit", _enforce
    )
    executor = AnalysisExecutor.__new__(AnalysisExecutor)

    with pytest.raises(FileTooLarge):
        executor._predict_impl({}, "archive", "sample.zip", str(path))

    assert calls == ["archive"]
