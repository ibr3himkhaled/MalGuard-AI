"""Upload ingress: bounded streaming, admission control and cleanup.

The API must not buffer an entire body, must not start heavy processing before
admission succeeds, and must release its reservation and remove every temp file
on reject, failure or disconnect.
"""

from __future__ import annotations

import asyncio
import hashlib
import io
from pathlib import Path

import pytest
from fastapi import HTTPException

from config.settings import settings
from malguard.api.routes import analyze as analyze_routes
from malguard.core.exceptions import FileTooLarge, QueueAtCapacity
from malguard.security.limits import PER_ANALYZER_MAX_SIZE


class _Upload:
    def __init__(
        self,
        data: bytes,
        filename: str,
        *,
        disconnect_after: int | None = None,
        fail_on_read: bool = False,
    ) -> None:
        self.filename = filename
        self._stream = io.BytesIO(data)
        self._disconnect_after = disconnect_after
        self._fail_on_read = fail_on_read
        self.read_sizes: list[int] = []

    async def read(self, size: int = -1) -> bytes:
        if self._fail_on_read:
            raise AssertionError("body must not be read before admission")
        self.read_sizes.append(size)
        if (
            self._disconnect_after is not None
            and self._stream.tell() >= self._disconnect_after
        ):
            raise ConnectionError("client disconnected")
        return self._stream.read(size)


def _pdf(size: int) -> bytes:
    header = b"%PDF-1.4\n"
    assert size >= len(header)
    return header + b"A" * (size - len(header))


def _files() -> list[Path]:
    root = settings.upload_path
    return [path for path in root.rglob("*") if path.is_file()] if root.exists() else []


@pytest.fixture
def fake_dispatch(monkeypatch):
    state = {"reserved": 0, "released": 0, "launched": []}

    def reserve() -> None:
        state["reserved"] += 1

    def release() -> None:
        state["released"] += 1

    def launch(job, context) -> None:
        state["launched"].append((job, context))

    def create(analysis_id, **kwargs) -> None:
        return None

    async def create_task(analysis_id) -> None:
        return None

    async def publish(topic, payload) -> None:
        return None

    monkeypatch.setattr(analyze_routes.analysis_executor, "reserve", reserve)
    monkeypatch.setattr(analyze_routes.analysis_executor, "release", release)
    monkeypatch.setattr(analyze_routes.analysis_executor, "launch", launch)
    monkeypatch.setattr(analyze_routes.analysis_store, "create", create)
    monkeypatch.setattr(analyze_routes.task_queue, "create_task", create_task)
    monkeypatch.setattr(analyze_routes.event_bus, "publish", publish)
    return state


def test_upload_is_streamed_in_bounded_chunks_with_an_incremental_digest(
    fake_dispatch,
) -> None:
    data = _pdf(3 * 1024 * 1024 + 17)
    upload = _Upload(data, "sample.pdf")

    result = asyncio.run(analyze_routes._accept_upload(upload, None))

    _analysis_id, _name, size, file_hash, validation, storage_path, _created = result
    assert size == len(data)
    assert file_hash == hashlib.sha256(data).hexdigest()
    assert validation.file_type == "pdf"
    assert storage_path.read_bytes() == data
    # One read per bounded chunk; never a single unbounded read.
    assert upload.read_sizes
    assert all(chunk == analyze_routes._READ_CHUNK for chunk in upload.read_sizes)
    assert fake_dispatch["reserved"] == 1
    assert fake_dispatch["released"] == 0
    assert len(fake_dispatch["launched"]) == 1
    assert [path for path in _files() if path.suffix == ".part"] == []


def test_global_size_limit_rejects_while_streaming(fake_dispatch, monkeypatch) -> None:
    monkeypatch.setattr(settings, "max_upload_size_mb", 0)
    upload = _Upload(_pdf(64), "sample.pdf")

    with pytest.raises(FileTooLarge):
        asyncio.run(analyze_routes._accept_upload(upload, None))

    # The body never became an analysis, so no analysis reservation was taken.
    assert fake_dispatch["reserved"] == 0
    assert fake_dispatch["released"] == 0
    assert fake_dispatch["launched"] == []
    assert _files() == []


def test_per_format_limit_rejects_after_content_classification(
    fake_dispatch, monkeypatch
) -> None:
    monkeypatch.setitem(PER_ANALYZER_MAX_SIZE, "pdf", 64)
    upload = _Upload(_pdf(65), "misleading.exe")

    with pytest.raises(FileTooLarge) as excinfo:
        asyncio.run(analyze_routes._accept_upload(upload, None))

    assert excinfo.value.max_size == 64
    assert fake_dispatch["reserved"] == 0
    assert fake_dispatch["released"] == 0
    assert fake_dispatch["launched"] == []
    assert _files() == []


def test_disconnect_removes_the_temp_file_without_an_analysis_reservation(
    fake_dispatch,
) -> None:
    upload = _Upload(_pdf(2 * 1024 * 1024), "sample.pdf", disconnect_after=1024 * 1024)

    with pytest.raises(ConnectionError):
        asyncio.run(analyze_routes._accept_upload(upload, None))

    assert fake_dispatch["reserved"] == 0
    assert fake_dispatch["released"] == 0
    assert fake_dispatch["launched"] == []
    assert _files() == []


def test_invalid_content_cleans_up_the_spilled_file(fake_dispatch) -> None:
    upload = _Upload(b"this is not a pdf", "sample.pdf")

    with pytest.raises(Exception):
        asyncio.run(analyze_routes._accept_upload(upload, None))

    assert fake_dispatch["reserved"] == 0
    assert fake_dispatch["released"] == 0
    assert fake_dispatch["launched"] == []
    assert _files() == []


def test_analysis_admission_is_taken_only_after_ingestion(
    fake_dispatch, monkeypatch
) -> None:
    def refuse() -> None:
        raise QueueAtCapacity(in_flight=10, limit=10)

    monkeypatch.setattr(analyze_routes.analysis_executor, "reserve", refuse)
    upload = _Upload(_pdf(1024), "sample.pdf")

    with pytest.raises(HTTPException) as excinfo:
        asyncio.run(analyze_routes._accept_upload(upload, None))

    assert excinfo.value.status_code == 429
    # The body was fully received and classified; only then was analysis
    # admission attempted, and the staged file was removed on refusal.
    assert upload.read_sizes
    assert fake_dispatch["released"] == 0
    assert _files() == []


def test_store_failure_releases_the_analysis_reservation_and_file(
    fake_dispatch, monkeypatch
) -> None:
    def explode(*args, **kwargs) -> None:
        raise RuntimeError("database unavailable")

    monkeypatch.setattr(analyze_routes.analysis_store, "create", explode)
    upload = _Upload(_pdf(1024), "sample.pdf")

    with pytest.raises(RuntimeError):
        asyncio.run(analyze_routes._accept_upload(upload, None))

    assert fake_dispatch["reserved"] == 1
    assert fake_dispatch["released"] == 1
    assert fake_dispatch["launched"] == []
    assert _files() == []


def test_concurrent_uploads_use_distinct_temp_and_storage_files(fake_dispatch) -> None:
    first = _Upload(_pdf(1024), "first.pdf")
    second = _Upload(_pdf(2048), "second.pdf")

    async def run_both():
        return await asyncio.gather(
            analyze_routes._accept_upload(first, None),
            analyze_routes._accept_upload(second, None),
        )

    one, two = asyncio.run(run_both())

    assert one[5] != two[5]
    assert one[3] != two[3]
    assert one[5].read_bytes() == _pdf(1024)
    assert two[5].read_bytes() == _pdf(2048)
    assert fake_dispatch["reserved"] == 2
    assert fake_dispatch["released"] == 0
    assert len(fake_dispatch["launched"]) == 2
