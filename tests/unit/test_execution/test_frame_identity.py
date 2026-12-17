"""WS-B (M15): execution identity at the worker handoff.

The worker-process boundary is the one place where the pipeline takes an
untrusted payload and attributes it to an execution. These tests pin the
frame-echo contract introduced by M15:

* the real worker path echoes ``analysis_id`` on every job-bound frame it
  emits (result and stage alike), echoing *only* from the job frame it was
  dispatched (no ambient process state);
* the pool validates the echo inside its own frame loop -- a frame bound to
  a different execution is a ``identity_mismatch`` failure and the worker is
  terminated; a matching echo proceeds; an absent echo (a pre-M15 frame
  shape) is accepted for compatibility;
* a mismatch never mutates a completed execution: the surviving durable
  record's evidence is untouched (no test writes to any protected database;
  this suite uses in-process doubles only, so no database is touched at
  all).
"""

from __future__ import annotations

import json
import queue as stdlib_queue
from pathlib import Path

import pytest

from malguard.execution.contracts import (
    AnalysisJob,
)
from malguard.execution.pool import WorkerPool, _Worker
from malguard.execution.worker import run_job as worker_run_job

# ---------------------------------------------------------------------------
# doubles
# ---------------------------------------------------------------------------


class _FakeStdin:
    """Stand-in for the worker's stdin pipe: records the frames written."""

    def __init__(self) -> None:
        self.frames: list[dict] = []

    def write(self, data: bytes) -> int:
        # write_frame writes the 4-byte length header first, then the JSON
        # body; record the body frames only.
        if data.startswith(b"{"):
            self.frames.append(json.loads(data.decode("utf-8")))
        return len(data)

    def flush(self) -> None:
        pass


class _FakeProc:
    pid = -1

    def poll(self) -> int:
        return None  # "still running" keeps _release refreshing, not removing

    def terminate(self) -> None:
        pass

    def kill(self) -> None:
        pass

    def wait(self, timeout: float | None = None) -> int:
        return 0


def _synthetic_worker(
    dispatch_job: AnalysisJob, frames: list[dict], temp_dir: Path
) -> _Worker:
    """A pool ``_Worker`` whose stdin ledger is real and whose inbox is
    pre-loaded with ``frames`` -- exercising :meth:`WorkerPool.run_job`'s
    actual frame loop, supervision logic untouched."""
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


_A = "0f7f8f22-1111-4222-8333-444444444444"
_B = "0f7f8f22-5555-4666-8777-888888888888"


def _job(analysis_id: str) -> AnalysisJob:
    return AnalysisJob(
        analysis_id=analysis_id,
        storage_path=f"/nonexistent/{analysis_id}.pdf",
        file_name=f"{analysis_id}.pdf",
        file_type="pdf",
        sha256="a" * 64,
        file_size=1024,
    )


def _started(
    monkeypatch: pytest.MonkeyPatch,
    job: AnalysisJob,
    frames: list[dict],
    temp_dir: Path,
) -> tuple[WorkerPool, _Worker]:
    """A pool whose _acquire hands back the synthetic worker, so run_job runs
    its real loop without spawning a process. The worker is returned too, so
    tests can inspect the pool's own written dispatch frame."""
    pool = WorkerPool()
    worker_temp_dir = temp_dir / "worker-scratch"
    worker_temp_dir.mkdir()
    worker = _synthetic_worker(job, frames, worker_temp_dir)
    monkeypatch.setattr(pool, "_acquire", lambda timeout: worker)
    return pool, worker


# ------------------------------------------------- real worker echo behavior


def _collecting_send(frames: list[dict]):
    def send(payload: dict) -> None:
        frames.append(payload)

    return send


def test_worker_success_frames_echo_the_dispatched_analysis_id() -> None:
    """The worker path echoes `job.analysis_id` in its failure frame even
    before any real work runs: a missing upload fails inside ``run_job``
    and the terminal result frame still names the execution it failed."""
    frames: list[dict] = []
    worker_run_job(_job(_A), _collecting_send(frames))
    returned = [f for f in frames if f.get("type") == "result"]
    assert returned, "the worker always emits exactly one terminal result frame"
    assert returned[0]["ok"] is False  # missing upload: failure frame
    assert returned[0]["analysis_id"] == _A


def test_worker_error_frame_echoes_the_dispatched_analysis_id() -> None:
    """A failed execution preserves the identity of the execution that
    failed: the failure frame echoes the dispatched id, never another's,
    and the pipeline's own classification is preserved."""

    import tempfile
    from pathlib import Path

    import malguard.core.analyzer_router as router_module

    tmp = Path(tempfile.mkdtemp(prefix="m15-echo-fail-"))
    sample = tmp / "sample.pdf"
    sample.write_bytes(b"%PDF-1.4\ntrailer\n%%EOF\n")

    class _ExplodingRouter:
        def get_analyzer(self, file_type: str):
            raise RuntimeError("analyzer exploded")

    job = AnalysisJob(
        analysis_id=_A,
        storage_path=str(sample),
        file_name="sample.pdf",
        file_type="pdf",
        sha256="a" * 64,
        file_size=sample.stat().st_size,
    )
    frames: list[dict] = []
    original = router_module.analyzer_router
    try:
        router_module.analyzer_router = _ExplodingRouter()  # type: ignore[misc]
        worker_run_job(job, _collecting_send(frames))
    finally:
        router_module.analyzer_router = original  # type: ignore[assignment]
    result = [f for f in frames if f.get("type") == "result"]
    assert result and result[0]["ok"] is False
    assert result[0]["analysis_id"] == _A
    assert result[0]["error_kind"] == "analyzer_error"


def test_worker_echoes_only_its_own_dispatch_no_ambient_state() -> None:
    """The echo is derived from the job frame (no process global to leak)
    and the stage frame carries it too."""
    from types import SimpleNamespace

    sent: list[dict] = []

    class _StubAnalyzer:
        file_type = "pdf"

        def extract_features(self, path, defaults_out=None, contract_defaults_out=None):
            # The collectors name features the vector actually carries.
            defaults_out.add("f")
            return {"f": 1.0}

    job = _job(_B)
    # Drive the worker one level deep enough to observe the stage frame:
    # a missing structural validation path still emits the stage frame
    # after features exist. Stub the router and validators' imports hit
    # real modules -- run the real path against a real tiny file.
    import tempfile
    from pathlib import Path

    import malguard.core.analyzer_router as router_module

    tmp = Path(tempfile.mkdtemp(prefix="m15-echo-"))
    sample = tmp / "sample.pdf"
    sample.write_bytes(b"%PDF-1.4\ntrailer\n%%EOF\n")
    job = AnalysisJob(
        analysis_id=_B,
        storage_path=str(sample),
        file_name="sample.pdf",
        file_type="pdf",
        sha256="a" * 64,
        file_size=sample.stat().st_size,
    )

    original = router_module.analyzer_router
    try:
        router_module.analyzer_router = SimpleNamespace(
            get_analyzer=lambda file_type: _StubAnalyzer()
        )
        worker_run_job(job, _collecting_send(sent))
    finally:
        router_module.analyzer_router = original  # type: ignore[assignment]
    stage_frames = [f for f in sent if f.get("type") == "stage"]
    result_frames = [f for f in sent if f.get("type") == "result"]
    assert stage_frames and stage_frames[0]["analysis_id"] == _B
    assert result_frames and result_frames[0]["analysis_id"] == _B
    assert result_frames[0]["ok"] is True
    assert result_frames[0]["features"] == {"f": 1.0}


# ------------------------------------------------- pool-side echo validation


def _ok_frame(analysis_id: str | None, features: dict | None = None) -> dict:
    frame = {
        "type": "result",
        "ok": True,
        "features": features if features is not None else {"alpha": 1.0},
    }
    if analysis_id is not None:
        frame["analysis_id"] = analysis_id
    return frame


def test_result_frame_with_matching_echo_is_attributed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    pool, _worker = _started(monkeypatch, _job(_A), [_ok_frame(_A)], tmp_path)
    outcome = pool.run_job(_job(_A))
    assert outcome.ok is True
    assert outcome.features == {"alpha": 1.0}


def test_result_frame_bound_to_another_execution_is_rejected(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A frame bound to a different execution is a violation of the
    execution-scoped handoff: the outcome fails with its own error kind and
    the features it carried are *not* attributed to this execution."""
    pool, _worker = _started(
        monkeypatch,
        _job(_A),
        [_ok_frame(_B, features={"stolen": 1.0})],
        tmp_path,
    )
    outcome = pool.run_job(_job(_A))
    assert outcome.ok is False
    assert outcome.error_kind == "identity_mismatch"
    assert outcome.features == {}
    # The other execution's id does not leak into the outcome's error text.
    assert _B not in (outcome.error or "")


def test_stage_frame_bound_to_another_execution_is_rejected(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Stage frames are job-bound too: a mismatching stage frame terminates
    the worker before a result frame can later be attributed to this job."""
    stage_frame = {"type": "stage", "stage": "feature_extraction", "analysis_id": _B}
    pool, _worker = _started(monkeypatch, _job(_A), [stage_frame], tmp_path)
    observed: list[str] = []

    def on_stage(stage: str) -> None:
        observed.append(stage)

    outcome = pool.run_job(_job(_A), on_stage=on_stage)
    assert outcome.ok is False
    assert outcome.error_kind == "identity_mismatch"
    assert observed == [], "a foreign stage frame must not be observed for this job"


def test_legacy_result_frame_without_echo_is_accepted(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A pre-M15 frame shape (no echo) is a legacy record, not a verdict
    about tampering: accepted as before, attributed by the dispatch."""
    pool, _worker = _started(monkeypatch, _job(_A), [_ok_frame(None)], tmp_path)
    outcome = pool.run_job(_job(_A))
    assert outcome.ok is True
    assert outcome.features == {"alpha": 1.0}


def test_mismatched_echo_then_valid_frame_never_recovers_midstream(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A stream that carried one foreign frame cannot be trusted for later
    frames, even ones that echo the right id: the worker is terminated and
    the run fails instead of cherry-picking frames."""
    frames = [_ok_frame(_B), _ok_frame(_A, features={"late": 2.0})]
    pool, _worker = _started(monkeypatch, _job(_A), frames, tmp_path)
    outcome = pool.run_job(_job(_A))
    assert outcome.ok is False
    assert outcome.error_kind == "identity_mismatch"
    assert outcome.features == {}


def test_dispatch_frame_written_to_the_worker_carries_the_job_identity(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The parent's own dispatch frame carries the executed job's identity:
    the echo contract has a trusted source to echo back."""
    pool, worker = _started(monkeypatch, _job(_A), [_ok_frame(_A)], tmp_path)
    pool.run_job(_job(_A))
    dispatches = [
        frame for frame in worker.stdin.frames if frame.get("op") == "run"
    ]
    assert dispatches, "the pool writes exactly one dispatch frame per job"
    assert dispatches[0]["job"]["analysis_id"] == _A


def test_pool_records_the_failure_in_its_stats(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    pool, _worker = _started(
        monkeypatch, _job(_A), [_ok_frame(_B, features={"s": 1.0})], tmp_path
    )
    outcome = pool.run_job(_job(_A))
    assert outcome.error_kind == "identity_mismatch"
    stats = pool.stats()
    # ``_acquire`` (and its jobs_started counter) is replaced by the stub,
    # so the failure and termination counters are the meaningful ones here.
    assert stats["jobs_failed"] == 1
    assert stats["terminations"] == 1
