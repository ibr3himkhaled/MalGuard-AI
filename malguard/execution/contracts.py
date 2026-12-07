"""Versioned input/output contract between the API process and analysis workers.

Everything that crosses a process boundary is defined here so neither side has
to guess: the parent sends an :class:`AnalysisJob` and the worker replies with
stage frames followed by a single result frame.
"""

from __future__ import annotations

import json
import struct
from dataclasses import dataclass, field
from typing import IO, Any

PROTOCOL_VERSION = 1

#: M15 WS-B: job-bound frames the worker emits (``stage``, ``result``) echo
#: the dispatched job's ``analysis_id``. The parent validates the echo and
#: rejects the worker when a frame claims a different execution. Refusing to
#: bump :data:`PROTOCOL_VERSION` is deliberate: the pool spawns the worker
#: from this same tree, so the two sides always move together, and an absent
#: echo is accepted as a pre-M15 frame rather than treated as a contract
#: break.

#: Any frame larger than this is a protocol violation, not a real payload.
MAX_FRAME_BYTES = 32 * 1024 * 1024

#: Settings the worker must mirror so that limits tuned in the API process are
#: the limits the worker actually applies.
LIMIT_KEYS: tuple[str, ...] = (
    "max_archive_depth",
    "max_decompression_ratio",
    "max_archive_entries",
    "max_total_extracted_mb",
    "max_zip_central_directory_bytes",
    "archive_time_budget_seconds",
)

#: Explicit terminal states for one worker run. ``error`` is a result the
#: worker itself reported; the rest are pool outcomes. The executor keys its
#: no-fallback decision on these instead of guessing from an empty feature map.
WORKER_STATE_OK = "ok"
WORKER_STATE_ERROR = "error"
WORKER_STATE_TIMEOUT = "timeout"
WORKER_STATE_MEMORY = "memory"
WORKER_STATE_MEMORY_SUPERVISION_UNAVAILABLE = "memory_supervision_unavailable"
WORKER_STATE_CRASH = "crash"
WORKER_STATE_UNAVAILABLE = "unavailable"
WORKER_STATE_IDENTITY_MISMATCH = "identity_mismatch"
WORKER_STATE_PROTOCOL_ERROR = "protocol_error"
WORKER_STATES = frozenset(
    {
        WORKER_STATE_OK,
        WORKER_STATE_ERROR,
        WORKER_STATE_TIMEOUT,
        WORKER_STATE_MEMORY,
        WORKER_STATE_MEMORY_SUPERVISION_UNAVAILABLE,
        WORKER_STATE_CRASH,
        WORKER_STATE_UNAVAILABLE,
        WORKER_STATE_IDENTITY_MISMATCH,
        WORKER_STATE_PROTOCOL_ERROR,
    }
)


def interpret_result_frame(frame: dict[str, Any]) -> tuple[str, str | None]:
    """Return ``(state, error_kind)`` for one result frame.

    The explicit ``state`` is authoritative; a frame without one is a legacy
    frame and is interpreted from ``ok``. A state outside :data:`WORKER_STATES`
    or a state that contradicts ``ok`` is a protocol violation, not a result
    that can be guessed at.
    """
    ok = bool(frame.get("ok"))
    declared = frame.get("state")
    if declared is None:
        state = WORKER_STATE_OK if ok else WORKER_STATE_ERROR
    elif not isinstance(declared, str) or declared not in WORKER_STATES:
        raise ValueError(f"unknown worker result state: {declared!r}")
    else:
        state = declared
    if (state == WORKER_STATE_OK) != ok:
        raise ValueError(
            f"worker result state {state!r} disagrees with ok={ok}"
        )
    kind = frame.get("error_kind")
    error_kind = (
        kind if isinstance(kind, str) and kind else (None if ok else WORKER_STATE_ERROR)
    )
    return state, error_kind


def limits_from_settings(settings: Any) -> dict[str, Any]:
    return {key: getattr(settings, key) for key in LIMIT_KEYS}


def apply_limits(settings: Any, limits: dict[str, Any] | None) -> None:
    for key, value in (limits or {}).items():
        if key in LIMIT_KEYS and value is not None:
            setattr(settings, key, value)


@dataclass(frozen=True)
class AnalysisJob:
    analysis_id: str
    storage_path: str
    file_name: str
    file_type: str
    sha256: str
    file_size: int
    limits: dict[str, Any] = field(default_factory=dict)

    def to_payload(self) -> dict[str, Any]:
        return {
            "analysis_id": self.analysis_id,
            "storage_path": self.storage_path,
            "file_name": self.file_name,
            "file_type": self.file_type,
            "sha256": self.sha256,
            "file_size": self.file_size,
            "limits": self.limits,
        }

    @classmethod
    def from_payload(cls, payload: dict[str, Any]) -> AnalysisJob:
        # M15 WS-G: the dispatch frame's identity must deserialize exactly.
        # str() would silently rename the execution on a corrupted payload
        # (an int or a mapping becoming a plausible-looking id string); the
        # process-level failure that follows a raise carries the *dispatched*
        # identity from the pool, which is the attribution that can be
        # trusted.
        from malguard.evidence.identity import VALID, execution_identity_state

        identity = payload["analysis_id"]
        if execution_identity_state(identity).state != VALID:
            raise ValueError(
                "job payload carries a malformed analysis_id "
                f"(state: {execution_identity_state(identity).state})"
            )
        return cls(
            analysis_id=str(payload["analysis_id"]),
            storage_path=str(payload["storage_path"]),
            file_name=str(payload["file_name"]),
            file_type=str(payload["file_type"]),
            sha256=str(payload.get("sha256", "")),
            file_size=int(payload.get("file_size", 0)),
            limits=dict(payload.get("limits") or {}),
        )


@dataclass
class WorkerOutcome:
    """Terminal result of one supervised worker run."""

    ok: bool
    #: One of :data:`WORKER_STATES`. ``ok`` is the only state whose features
    #: may be used; every other state is terminal and forbids a re-parse.
    state: str = WORKER_STATE_OK
    features: dict[str, Any] = field(default_factory=dict)
    stages: list[str] = field(default_factory=list)
    error: str | None = None
    #: ``analysis`` (the worker finished and reported a problem), ``timeout``,
    #: ``memory``, ``crash`` or ``unavailable`` (never started).
    error_kind: str | None = None
    elapsed_seconds: float = 0.0
    worker_pid: int | None = None
    #: Serialized M10 structural-validation evidence the worker attached to a
    #: successful result frame, or ``None`` (failure frames carry none).
    structural: dict[str, Any] | None = None
    #: Serialized feature-extraction provenance envelope, or ``None``.
    extraction: dict[str, Any] | None = None
    #: PE-only Authenticode verification evidence (presence, integrity,
    #: reason, signer), or ``None``. Display/evidence only; never a model input.
    authenticode: dict[str, Any] | None = None
    #: PE-only real import/section facts behind the aggregate risk indicators
    #: (matched suspicious API names and per-section entropy), or ``None``.
    #: Display/evidence only; never a model input or a scoring input.
    pe_indicators: dict[str, Any] | None = None
    #: Serialized secondary-engine results returned by the worker process.
    enrichment: dict[str, Any] | None = None


def read_exact(stream: IO[bytes], size: int) -> bytes | None:
    """Read exactly ``size`` bytes, or ``None`` at end of stream."""
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            if not chunks:
                return None
            return b"".join(chunks)
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_frame(stream: IO[bytes]) -> dict[str, Any] | None:
    header = read_exact(stream, 4)
    if header is None:
        return None
    (length,) = struct.unpack(">I", header)
    if length > MAX_FRAME_BYTES:
        raise ValueError(f"frame too large: {length} bytes")
    body = read_exact(stream, length)
    if body is None:
        return None
    payload = json.loads(body.decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("frame payload must be a JSON object")
    return payload


def write_frame(stream: IO[bytes], payload: dict[str, Any]) -> None:
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(body) > MAX_FRAME_BYTES:
        raise ValueError(f"frame too large: {len(body)} bytes")
    stream.write(struct.pack(">I", len(body)))
    stream.write(body)
    stream.flush()
