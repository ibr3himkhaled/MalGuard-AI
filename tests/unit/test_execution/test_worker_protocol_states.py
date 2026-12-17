"""Explicit worker-result states and terminal protocol failures.

The API process may use a worker result only when the frame explicitly
declares ``ok``. Every other state -- the worker's own error, a pool timeout,
memory kill, crash, unavailable worker, identity mismatch, or a malformed
protocol stream -- is terminal and carries no features, so the executor cannot
fall back to re-parsing the untrusted upload in the API process.
"""

from __future__ import annotations

import json
import queue as stdlib_queue
from pathlib import Path

import pytest

from malguard.execution.contracts import (
    WORKER_STATE_ERROR,
    WORKER_STATE_OK,
    WORKER_STATE_PROTOCOL_ERROR,
    WORKER_STATE_TIMEOUT,
    AnalysisJob,
    WorkerOutcome,
    interpret_result_frame,
)
from malguard.execution.executor import AnalysisExecutor, _WorkerRejection
from malguard.execution.pool import (
    _PROTOCOL_VIOLATION_FRAME,
    WorkerPool,
    _Worker,
)


class _FakeStdin:
    def __init__(self) -> None:
        self.frames: list[dict] = []

    def write(self, data: bytes) -> int:
        if data.startswith(b"{"):
            self.frames.append(json.loads(data.decode("utf-8")))
        return len(data)

    def flush(self) -> None:
        pass


class _FakeProc:
    pid = -1

    def poll(self):
        return None

    def terminate(self) -> None:
        pass

    def kill(self) -> None:
        pass

    def wait(self, timeout: float | None = None) -> int:
        return 0


_A = "0f7f8f22-1111-4222-8333-444444444444"


def _job() -> AnalysisJob:
    return AnalysisJob(
        analysis_id=_A,
        storage_path="C:/nonexistent/sample.pdf",
        file_name="sample.pdf",
        file_type="pdf",
        sha256="a" * 64,
        file_size=1024,
    )


def _worker(frames: list[dict], temp_dir: Path) -> _Worker:
    worker = _Worker.__new__(_Worker)
    worker.proc = _FakeProc()
    worker.temp_dir = temp_dir
    worker.stdin = _FakeStdin()
    worker.pid = 12345
    worker.spawned_at = worker.last_used = 0.0
    worker.busy = False
    worker.analysis_id = None
    worker.deadline = None
    worker.dead_since = None
    worker.inbox = stdlib_queue.Queue()
    for frame in frames:
        worker.inbox.put(frame)
    return worker


def _run(
    monkeypatch: pytest.MonkeyPatch, frames: list[dict], temp_dir: Path
):
    pool = WorkerPool()
    worker_temp_dir = temp_dir / "worker-scratch"
    worker_temp_dir.mkdir()
    worker = _worker(frames, worker_temp_dir)
    monkeypatch.setattr(pool, "_acquire", lambda timeout: worker)
    return pool, pool.run_job(_job())


def test_explicit_ok_state_is_the_only_success_state() -> None:
    assert interpret_result_frame(
        {"type": "result", "ok": True, "state": WORKER_STATE_OK}
    ) == (WORKER_STATE_OK, None)


def test_explicit_error_state_preserves_worker_classification() -> None:
    assert interpret_result_frame(
        {
            "type": "result",
            "ok": False,
            "state": WORKER_STATE_ERROR,
            "error_kind": "analyzer_error",
        }
    ) == (WORKER_STATE_ERROR, "analyzer_error")


def test_legacy_frame_without_state_is_interpreted_from_ok() -> None:
    assert interpret_result_frame({"type": "result", "ok": True}) == (
        WORKER_STATE_OK,
        None,
    )
    assert interpret_result_frame({"type": "result", "ok": False}) == (
        WORKER_STATE_ERROR,
        WORKER_STATE_ERROR,
    )


def test_unknown_state_is_a_protocol_violation() -> None:
    with pytest.raises(ValueError, match="unknown worker result state"):
        interpret_result_frame(
            {"type": "result", "ok": True, "state": "something_new"}
        )


def test_state_contradicting_ok_is_a_protocol_violation() -> None:
    with pytest.raises(ValueError, match="disagrees with ok"):
        interpret_result_frame(
            {"type": "result", "ok": False, "state": WORKER_STATE_OK}
        )


def test_contradictory_result_frame_is_terminal_and_drops_features(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    pool, outcome = _run(
        monkeypatch,
        [
            {
                "type": "result",
                "ok": False,
                "state": WORKER_STATE_OK,
                "features": {"should": "not survive"},
            }
        ],
        tmp_path,
    )

    assert outcome.ok is False
    assert outcome.state == WORKER_STATE_PROTOCOL_ERROR
    assert outcome.error_kind == WORKER_STATE_PROTOCOL_ERROR
    assert outcome.features == {}
    assert pool.stats()["terminations"] == 1


def test_explicit_timeout_state_is_terminal_even_with_features(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _pool, outcome = _run(
        monkeypatch,
        [
            {
                "type": "result",
                "ok": False,
                "state": WORKER_STATE_TIMEOUT,
                "error": "deadline exceeded",
                "features": {"should": "not survive"},
            }
        ],
        tmp_path,
    )

    assert outcome.ok is False
    assert outcome.state == WORKER_STATE_TIMEOUT
    assert outcome.features == {}


def test_unreadable_result_stream_is_a_protocol_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _pool, outcome = _run(
        monkeypatch,
        [{ "type": _PROTOCOL_VIOLATION_FRAME, "error": "ValueError: bad json" }],
        tmp_path,
    )

    assert outcome.ok is False
    assert outcome.state == WORKER_STATE_PROTOCOL_ERROR
    assert "unreadable result stream" in (outcome.error or "")


def test_unknown_frame_type_is_a_protocol_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _pool, outcome = _run(monkeypatch, [{"type": "not-a-frame"}], tmp_path)

    assert outcome.ok is False
    assert outcome.state == WORKER_STATE_PROTOCOL_ERROR
    assert "unknown frame type" in (outcome.error or "")


@pytest.mark.parametrize(
    "state",
    [
        WORKER_STATE_ERROR,
        WORKER_STATE_TIMEOUT,
        "memory",
        "crash",
        "unavailable",
        "identity_mismatch",
        WORKER_STATE_PROTOCOL_ERROR,
    ],
)
def test_executor_rejects_every_non_ok_state_despite_features(state: str) -> None:
    outcome = WorkerOutcome(ok=False, state=state, features={"ignored": 1})

    with pytest.raises(_WorkerRejection) as excinfo:
        AnalysisExecutor._require_features(outcome, _job())

    assert excinfo.value.worker_error_kind == state
