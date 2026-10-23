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
    "archive_time_budget_seconds",
)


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
