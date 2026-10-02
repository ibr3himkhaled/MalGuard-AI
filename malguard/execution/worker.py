"""Analysis worker entry point.

Runs in a dedicated OS process started by :mod:`malguard.execution.pool` with
``python -m malguard.execution.worker``. The contract is deliberately narrow:

* read one :class:`~malguard.execution.contracts.AnalysisJob` per frame,
* parse the file with the analyzer router (the CPU-heavy, untrusted-input part),
* reply with stage frames and exactly one terminal result frame.

It never imports the FastAPI application, never touches ``data/analyses.json``
and never performs model inference -- inference stays in the API process so
there is exactly one :class:`malguard.ml.inference.InferenceService`.
"""

from __future__ import annotations

import os
import sys
import traceback
from pathlib import Path

from malguard.execution.contracts import (
    AnalysisJob,
    apply_limits,
    read_frame,
    write_frame,
)

PROTOCOL_FD = 1


def _detach_stdout() -> int:
    """Move the parent-given stdout pipe to a private fd and repoint stdout.

    Anything the analysis stack prints would otherwise corrupt the frame
    stream, so the original stdout is re-pointed at stderr before any work
    starts. Returns the fd frames are written to.
    """
    proto = os.dup(PROTOCOL_FD)
    os.dup2(2, PROTOCOL_FD)
    return proto


def _open_protocol_streams(proto: int):
    reader = os.fdopen(0, "rb")
    writer = os.fdopen(proto, "wb")
    return reader, writer


def run_job(job: AnalysisJob, send) -> None:
    """Extract features for one job and emit the terminal result frame."""
    from config.settings import settings

    apply_limits(settings, job.limits)

    try:
        from malguard.core.analyzer_router import analyzer_router

        path = Path(job.storage_path)
        if not path.is_file():
            raise FileNotFoundError(f"upload no longer exists: {path.name}")
        analyzer = analyzer_router.get_analyzer(job.file_type)
        features = analyzer.extract_features(path)
        send({"type": "stage", "stage": "feature_extraction"})
        send({"type": "result", "ok": True, "features": features})
    except Exception as exc:  # noqa: BLE001 - reported, never propagated
        send(
            {
                "type": "result",
                "ok": False,
                "error": f"{type(exc).__name__}: {exc}",
                "traceback": traceback.format_exc(limit=6),
            }
        )


def serve(proto: int) -> int:
    """Read op frames from stdin until shutdown. ``proto`` is the frame fd."""
    from malguard.common.utils.logger import get_logger

    logger = get_logger("execution.worker")
    reader, writer = _open_protocol_streams(proto)

    def send(payload: dict) -> None:
        try:
            write_frame(writer, payload)
        except (OSError, ValueError) as exc:
            logger.error("could not write frame: %s", exc)

    send({"type": "ready", "pid": os.getpid(), "protocol": 1})

    while True:
        try:
            frame = read_frame(reader)
        except (OSError, ValueError) as exc:
            logger.error("protocol read failed: %s", exc)
            return 2
        if frame is None:
            return 0

        op = frame.get("op")
        if op == "shutdown":
            return 0
        if op == "ping":
            send({"type": "pong", "pid": os.getpid()})
            continue
        if op == "run":
            run_job(AnalysisJob.from_payload(frame.get("job") or {}), send)
            continue

        send({"type": "result", "ok": False, "error": f"unknown op: {op!r}"})


def main() -> int:
    return serve(_detach_stdout())


if __name__ == "__main__":
    sys.exit(main())
