"""Pre-multipart upload admission and request-body bounds.

The middleware owns two decisions that must happen before FastAPI parses a
multipart body: whether an upload slot is available, and whether the request
body itself is within the upload envelope. Analysis admission is a separate
lifecycle taken by the route only after ingestion succeeds.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from config.settings import settings
from malguard.core.exceptions import QueueAtCapacity
from malguard.execution.executor import analysis_executor
from malguard.security.upload_admission import (
    BOUNDED_UPLOAD_PATHS,
    MULTIPART_OVERHEAD_BYTES,
    UploadAdmission,
    _is_upload_request,
    upload_admission,
)
from starlette.requests import Request


@pytest.fixture(autouse=True)
def _clean_admission() -> None:
    upload_admission.reset()
    yield
    upload_admission.reset()


def _multipart(data: bytes, *, filename: str = "sample.pdf") -> bytes:
    boundary = "----malguard-test-boundary"
    return (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
        "Content-Type: application/pdf\r\n\r\n"
    ).encode() + data + f"\r\n--{boundary}--\r\n".encode()


def test_admission_counter_is_a_fail_fast_bound() -> None:
    admission = UploadAdmission()

    assert admission.try_acquire(2) is True
    assert admission.try_acquire(2) is True
    assert admission.try_acquire(2) is False
    admission.release()
    assert admission.try_acquire(2) is True
    assert admission.in_flight == 2


def test_declared_oversized_body_is_rejected_before_parsing(
    client: TestClient, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "max_upload_size_mb", 0)
    body = b"x" * (MULTIPART_OVERHEAD_BYTES + 1024)

    response = client.post(
        "/api/v1/analyze/upload",
        content=body,
        headers={"content-type": "multipart/form-data; boundary=x"},
    )

    assert response.status_code == 413
    assert response.json()["error"] == "file_too_large"
    assert upload_admission.in_flight == 0


def test_chunked_body_without_content_length_is_counted_and_rejected(
    client: TestClient, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "max_upload_size_mb", 0)
    payload = b"A" * (MULTIPART_OVERHEAD_BYTES + 1024)
    body = _multipart(payload)

    def chunks():
        for start in range(0, len(body), 512 * 1024):
            yield body[start : start + 512 * 1024]

    response = client.post(
        "/api/v1/analyze/upload",
        content=chunks(),
        headers={"content-type": "multipart/form-data; boundary=x"},
    )

    assert response.status_code == 413
    assert response.json()["error"] == "file_too_large"
    assert upload_admission.in_flight == 0


def test_upload_capacity_refusal_is_429_and_does_not_parse(
    client: TestClient, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "max_concurrent_uploads", 0)

    response = client.post(
        "/api/v1/analyze/upload",
        content=_multipart(b"%PDF-1.4\nsmall"),
        headers={"content-type": "multipart/form-data; boundary=x"},
    )

    assert response.status_code == 429
    assert response.json()["error"] == "upload_capacity"
    assert upload_admission.in_flight == 0


def test_analysis_refusal_after_ingestion_releases_the_upload_slot(
    client: TestClient, monkeypatch
) -> None:
    def refuse() -> None:
        raise QueueAtCapacity(in_flight=10, limit=10)

    monkeypatch.setattr(analysis_executor, "reserve", refuse)

    response = client.post(
        "/api/v1/analyze/upload",
        files={"file": ("sample.pdf", b"%PDF-1.4\nsmall", "application/pdf")},
    )

    assert response.status_code == 429
    # The upload slot is released on the response path even though the body
    # was fully ingested and the analysis reservation was refused.
    assert upload_admission.in_flight == 0


@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/security-intelligence/yara/scan",
        "/api/v1/security-intelligence/ioc/extract",
        "/api/v1/security-intelligence/capa/scan",
    ],
)
def test_security_intelligence_upload_paths_are_bounded_when_content_type_is_wrong(
    path: str,
) -> None:
    request = Request(
        {
            "type": "http",
            "method": "POST",
            "path": path,
            "headers": [(b"content-type", b"application/octet-stream")],
            "query_string": b"",
            "scheme": "http",
            "server": ("testserver", 80),
            "client": ("127.0.0.1", 12345),
            "http_version": "1.1",
        }
    )

    assert path in BOUNDED_UPLOAD_PATHS
    assert _is_upload_request(request)
