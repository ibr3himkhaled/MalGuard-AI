"""Upload ingress admission, enforced before multipart parsing.

Two independent lifecycles guard the server:

* **Upload admission** bounds how many request bodies may be in flight at once.
  It is acquired before the framework parses the multipart body and released
  when the request finishes. A slow upload therefore never occupies an analysis
  worker slot.
* **Analysis admission** (in :mod:`malguard.execution.executor`) is taken only
  after a body has been fully received, hashed and classified, and is
  transferred to the launched job.

The body itself is bounded on arrival. ``Content-Length`` is checked up front,
and the actual byte stream is counted as it is read, so a chunked or lying
client cannot make the multipart parser materialise an unbounded body.
"""

from __future__ import annotations

from typing import Any, Awaitable, Callable

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from config.settings import settings
from malguard.common.utils.logger import get_logger

logger = get_logger("upload_admission")

#: Multipart framing (boundaries, part headers, a small text field) beyond the
#: file bytes themselves. The exact per-file ceiling is still enforced by the
#: streaming reader; this only bounds the request envelope.
MULTIPART_OVERHEAD_BYTES = 1024 * 1024

#: Upload routes whose body must be bounded even when the client mislabels the
#: content type, so the classic parser cannot buffer it.
BOUNDED_UPLOAD_PATHS = frozenset(
    {
        "/api/v1/analyze/upload",
        "/api/v1/analyze/analyze",
        "/api/v1/security-intelligence/yara/scan",
        "/api/v1/security-intelligence/ioc/extract",
        "/api/v1/security-intelligence/capa/scan",
    }
)


class UploadAdmission:
    """A fail-fast counter of concurrent upload requests.

    Rejection is immediate (429) rather than queued: the point is a hard bound
    on bodies that reach a parser, not another backlog to grow.
    """

    def __init__(self) -> None:
        self._in_flight = 0

    @property
    def in_flight(self) -> int:
        return self._in_flight

    def try_acquire(self, capacity: int) -> bool:
        if capacity < 1:
            return False
        if self._in_flight >= capacity:
            return False
        self._in_flight += 1
        return True

    def release(self) -> None:
        if self._in_flight > 0:
            self._in_flight -= 1

    def reset(self) -> None:
        self._in_flight = 0


upload_admission = UploadAdmission()


class _BodyLimit:
    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.received = 0
        self.exceeded = False


def _bounded_receive(
    receive: Callable[[], Awaitable[dict[str, Any]]], state: _BodyLimit
):
    async def bounded() -> dict[str, Any]:
        message = await receive()
        if message.get("type") == "http.request":
            state.received += len(message.get("body", b""))
            if state.received > state.limit:
                state.exceeded = True
                # End the stream without handing the parser another byte. The
                # middleware replaces whatever partial parse result follows
                # with the honest 413.
                return {"type": "http.disconnect"}
        return message

    return bounded


def _too_large(limit: int) -> JSONResponse:
    return JSONResponse(
        status_code=413,
        content={
            "detail": f"Request body exceeds the {limit} byte upload envelope",
            "error": "file_too_large",
        },
    )


def _is_multipart(request: Request) -> bool:
    return request.headers.get("content-type", "").lower().startswith(
        "multipart/form-data"
    )


def _is_upload_request(request: Request) -> bool:
    if request.method != "POST":
        return False
    return _is_multipart(request) or request.url.path in BOUNDED_UPLOAD_PATHS


class UploadAdmissionMiddleware(BaseHTTPMiddleware):
    """Bound upload concurrency and request-body size before body parsing."""

    async def dispatch(self, request: Request, call_next) -> Response:
        if not _is_upload_request(request):
            return await call_next(request)

        body_limit = settings.max_upload_bytes + MULTIPART_OVERHEAD_BYTES
        declared = request.headers.get("content-length")
        if declared is not None:
            try:
                declared_size = int(declared)
            except ValueError:
                declared_size = -1
            if declared_size > body_limit:
                return _too_large(body_limit)

        if not upload_admission.try_acquire(settings.max_concurrent_uploads):
            return JSONResponse(
                status_code=429,
                content={
                    "detail": (
                        "Too many concurrent uploads; retry after an in-flight "
                        "upload completes"
                    ),
                    "error": "upload_capacity",
                },
                headers={"Retry-After": "1"},
            )

        state = _BodyLimit(body_limit)
        try:
            request._receive = _bounded_receive(request._receive, state)  # type: ignore[attr-defined]
            try:
                response = await call_next(request)
            except Exception:
                if state.exceeded:
                    logger.warning(
                        "upload body exceeded %d bytes; parser aborted", body_limit
                    )
                    return _too_large(body_limit)
                raise
            if state.exceeded:
                return _too_large(body_limit)
            return response
        finally:
            upload_admission.release()


__all__ = [
    "BOUNDED_UPLOAD_PATHS",
    "MULTIPART_OVERHEAD_BYTES",
    "UploadAdmission",
    "UploadAdmissionMiddleware",
    "upload_admission",
]
