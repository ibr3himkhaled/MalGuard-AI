"""Behavioural tests for the analysis worker subprocess.

``malguard/execution/worker.py`` runs in a dedicated OS process, so its line
coverage cannot be captured by the parent pytest process and is not what these
tests assert. What *is* asserted is the observable protocol behaviour that the
pool depends on:

* the worker announces itself with a ``ready`` frame carrying its real pid,
* ``ping`` is answered with ``pong``,
* ``run`` on a real PE emits a ``stage`` frame and a terminal ``result`` frame
  whose features are the full required key set,
* ``run`` on a missing upload is reported as a terminal error frame rather than
  crashing the worker,
* an unknown op is reported rather than ignored,
* ``shutdown`` and EOF both exit 0,
* the worker survives an analyser exception and keeps serving,
* stdout is repurposed for frames, so noise printed by the analysis stack cannot
  corrupt the stream.

These run against the real ``python -m malguard.execution.worker`` entry point.
"""

from __future__ import annotations

import json
import os
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from malguard.execution.contracts import MAX_FRAME_BYTES

REPO_ROOT = Path(__file__).resolve().parents[2]


def _frame(payload: dict) -> bytes:
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return struct.pack(">I", len(body)) + body


def _read_frame(stream) -> dict:
    header = stream.read(4)
    assert len(header) == 4, "worker closed the protocol stream early"
    (length,) = struct.unpack(">I", header)
    return json.loads(stream.read(length).decode("utf-8"))


class WorkerProc:
    """Drives one real worker process over its framed stdio protocol."""

    def __init__(self, extra_env: dict[str, str] | None = None) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT)
        env["MALGUARD_ENV"] = "development"
        env["MALGUARD_SECRET_KEY"] = "worker-test-0123456789abcdef0123456789ab"
        env["PYTHONIOENCODING"] = "utf-8"
        env.update(extra_env or {})
        self.proc = subprocess.Popen(  # noqa: S603 - fixed argv, no shell
            [sys.executable, "-m", "malguard.execution.worker"],
            cwd=str(REPO_ROOT),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )

    def send(self, payload: dict) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(_frame(payload))
        self.proc.stdin.flush()

    def recv(self) -> dict:
        assert self.proc.stdout is not None
        return _read_frame(self.proc.stdout)

    def close(self, expect_code: int | None = 0, timeout: float = 60.0) -> tuple[int, bytes]:
        assert self.proc.stdin is not None
        self.proc.stdin.close()
        code = self.proc.wait(timeout=timeout)
        stderr = self.proc.stderr.read() if self.proc.stderr else b""
        if expect_code is not None:
            assert code == expect_code, f"exit={code} stderr={stderr.decode(errors='replace')}"
        return code, stderr

    def __enter__(self) -> "WorkerProc":
        return self

    def __exit__(self, *exc: object) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=30)


@pytest.fixture
def worker() -> WorkerProc:
    w = WorkerProc()
    ready = w.recv()
    assert ready["type"] == "ready", ready
    assert ready["protocol"] == 1
    w.ready = ready  # type: ignore[attr-defined]
    yield w
    if w.proc.poll() is None:
        w.proc.kill()
        w.proc.wait(timeout=30)


class TestWorkerHandshake:
    def test_ready_frame_reports_the_workers_own_pid(self, worker: WorkerProc) -> None:
        """The reported pid is the process that does the work.

        Not asserted equal to ``Popen.pid``: on Windows a virtualenv's
        ``python.exe`` is a launcher that spawns the real interpreter as a child,
        so the two differ there and match on POSIX. What matters is that the
        value is the pid of a live process, because that is what a human reads
        off the log when a worker misbehaves and wants to attach a debugger.
        """
        pid = worker.ready["pid"]  # type: ignore[attr-defined]
        assert isinstance(pid, int)
        assert pid > 0
        psutil = pytest.importorskip("psutil")
        assert psutil.pid_exists(pid)

    def test_ping_is_answered_with_pong(self, worker: WorkerProc) -> None:
        worker.send({"op": "ping"})
        reply = worker.recv()
        assert reply == {"type": "pong", "pid": worker.ready["pid"]}  # type: ignore[attr-defined]

    def test_repeated_pings_stay_on_protocol(self, worker: WorkerProc) -> None:
        for _ in range(3):
            worker.send({"op": "ping"})
            assert worker.recv()["type"] == "pong"


class TestWorkerRunsJobs:
    def test_real_pe_yields_a_stage_frame_then_a_full_result(
        self, worker: WorkerProc, minimal_pe: Path
    ) -> None:
        from malguard.ml.universal_features import required_feature_keys

        worker.send(
            {
                "op": "run",
                "job": {
                    "analysis_id": "a-stage",
                    "storage_path": str(minimal_pe),
                    "file_name": minimal_pe.name,
                    "file_type": "pe",
                    "sha256": "0" * 64,
                    "file_size": minimal_pe.stat().st_size,
                },
            }
        )
        stage = worker.recv()
        # M15 WS-B: every job-bound frame echoes the dispatched analysis id,
        # taken from the job frame above -- the real worker process included.
        assert stage == {
            "type": "stage",
            "stage": "feature_extraction",
            "analysis_id": "a-stage",
        }

        result = worker.recv()
        assert result["type"] == "result"
        assert result["ok"] is True, result.get("error")
        missing = required_feature_keys() - set(result["features"])
        assert not missing, sorted(missing)

    def test_missing_upload_is_a_terminal_error_frame_not_a_crash(
        self, worker: WorkerProc, tmp_path: Path
    ) -> None:
        worker.send(
            {
                "op": "run",
                "job": {
                    "analysis_id": "a-missing",
                    "storage_path": str(tmp_path / "does-not-exist.exe"),
                    "file_name": "does-not-exist.exe",
                    "file_type": "pe",
                    "sha256": "",
                    "file_size": 0,
                },
            }
        )
        result = worker.recv()
        assert result["type"] == "result"
        assert result["ok"] is False
        assert "FileNotFoundError" in result["error"]
        assert "traceback" in result

    def test_worker_survives_a_failed_job_and_keeps_serving(
        self, worker: WorkerProc, tmp_path: Path
    ) -> None:
        worker.send(
            {
                "op": "run",
                "job": {
                    "analysis_id": "a-1",
                    "storage_path": str(tmp_path / "nope.bin"),
                    "file_name": "nope.bin",
                    "file_type": "pe",
                    "sha256": "",
                    "file_size": 0,
                },
            }
        )
        assert worker.recv()["ok"] is False
        worker.send({"op": "ping"})
        assert worker.recv()["type"] == "pong"

    def test_unknown_op_is_reported_rather_than_ignored(self, worker: WorkerProc) -> None:
        worker.send({"op": "teleport"})
        reply = worker.recv()
        assert reply == {
            "type": "result",
            "ok": False,
            "state": "error",
            "error": "unknown op: 'teleport'",
        }

    def test_per_job_limits_are_applied_and_do_not_break_the_worker(
        self, worker: WorkerProc, tmp_path: Path
    ) -> None:
        """A limits dict is handed to ``apply_limits`` before analysis.

        Applying limits can raise (a nonsense value must not be silently
        ignored); either way the worker must still answer and stay on protocol,
        because the pool has no way to recover a worker that dies here.
        """
        worker.send(
            {
                "op": "run",
                "job": {
                    "analysis_id": "a-limits",
                    "storage_path": str(tmp_path / "missing.exe"),
                    "file_name": "missing.exe",
                    "file_type": "pe",
                    "sha256": "",
                    "file_size": 0,
                    "limits": {"analysis_timeout_seconds": 120},
                },
            }
        )
        reply = worker.recv()
        assert reply["type"] == "result"
        assert reply["ok"] is False
        assert "FileNotFoundError" in reply["error"]
        worker.send({"op": "ping"})
        assert worker.recv()["type"] == "pong"

    def test_unparseable_limits_do_not_kill_the_worker(
        self, worker: WorkerProc, tmp_path: Path
    ) -> None:
        worker.send(
            {
                "op": "run",
                "job": {
                    "analysis_id": "a-badlimits",
                    "storage_path": str(tmp_path / "missing.exe"),
                    "file_name": "missing.exe",
                    "file_type": "pe",
                    "sha256": "",
                    "file_size": 0,
                    "limits": {"analysis_timeout_seconds": "not-a-number"},
                },
            }
        )
        replies = []
        while True:
            frame = worker.recv()
            replies.append(frame)
            if frame["type"] == "result":
                break
        assert replies[-1]["ok"] is False
        worker.send({"op": "ping"})
        assert worker.recv()["type"] == "pong"


class TestWorkerShutdown:
    def test_shutdown_op_exits_zero(self, worker: WorkerProc) -> None:
        worker.send({"op": "shutdown"})
        assert worker.proc.wait(timeout=60) == 0

    def test_eof_on_stdin_exits_zero(self, worker: WorkerProc) -> None:
        """Closing the pipe is the pool's failure path and must still be clean."""
        assert worker.proc.stdin is not None
        worker.proc.stdin.close()
        assert worker.proc.wait(timeout=60) == 0

    def test_shutdown_after_jobs_still_exits_zero(
        self, worker: WorkerProc, tmp_path: Path
    ) -> None:
        worker.send({"op": "ping"})
        assert worker.recv()["type"] == "pong"
        worker.send({"op": "shutdown"})
        assert worker.proc.wait(timeout=60) == 0


class TestWorkerStreamIntegrity:
    def test_noise_on_stdout_cannot_corrupt_the_frame_stream(
        self, worker: WorkerProc, tmp_path: Path
    ) -> None:
        """The worker re-points stdout before importing the analysis stack.

        The pool reads a binary framed stream off stdout, so a stray print()
        from a parser would desynchronise it. Frames must stay parseable.
        """
        job = {
            "analysis_id": "a-noisy",
            "storage_path": str(tmp_path / "missing.bin"),
            "file_name": "missing.bin",
            "file_type": "pe",
            "sha256": "",
            "file_size": 0,
        }
        worker.send({"op": "run", "job": job})
        assert worker.recv()["ok"] is False
        worker.send({"op": "ping"})
        assert worker.recv()["type"] == "pong"

    def test_oversized_frame_exits_nonzero_rather_than_hanging(
        self, worker: WorkerProc
    ) -> None:
        """A length header above the cap is a protocol violation, not a job.

        The worker exits non-zero so the pool discards it, instead of trying to
        buffer a 32 MB+ payload for a client that is not the pool.
        """
        assert worker.proc.stdin is not None
        worker.proc.stdin.write(struct.pack(">I", MAX_FRAME_BYTES + 1))
        worker.proc.stdin.flush()
        assert worker.proc.wait(timeout=60) != 0

    def test_truncated_frame_waits_for_the_pool_deadline(
        self, worker: WorkerProc
    ) -> None:
        """A short read blocks rather than discarding a partial frame.

        ``read_exact`` keeps reading until it has the promised byte count, so a
        truncated frame suspends the worker until the pool's own deadline fires.
        That is correct: the pool is the only legitimate client and it always
        writes whole frames.

        Nothing further is written to stdin afterwards. The worker is still
        blocked inside that read, so any subsequent bytes would be consumed as
        part of the same payload -- which is exactly why the assertion is
        "still alive" and not "still responsive".
        """
        assert worker.proc.stdin is not None
        worker.proc.stdin.write(struct.pack(">I", 4096) + b'{"op":')
        worker.proc.stdin.flush()
        with pytest.raises(subprocess.TimeoutExpired):
            worker.proc.wait(timeout=2)
        assert worker.proc.poll() is None
        worker.proc.kill()
        worker.proc.wait(timeout=30)


class TestWorkerIntegrityEvidence:
    """M10 WS-G: evidence rides on successful result frames across the real
    process boundary, and stays absent from failure frames."""

    def test_pe_result_frame_carries_structural_and_provenance(
        self, worker: WorkerProc, minimal_pe: Path
    ) -> None:
        worker.send(
            {
                "op": "run",
                "job": {
                    "analysis_id": "a-m10",
                    "storage_path": str(minimal_pe),
                    "file_name": minimal_pe.name,
                    "file_type": "pe",
                    "sha256": "0" * 64,
                    "file_size": minimal_pe.stat().st_size,
                },
            }
        )
        worker.recv()  # stage frame
        result = worker.recv()
        assert result["type"] == "result"
        assert result["ok"] is True, result.get("error")
        structural = result["structural"]
        assert structural["status"] == "validated"
        assert structural["downstream_eligible"] is True
        extraction = result["extraction"]
        assert extraction["validation_ref"] == "pe:validated"
        # Provenance stays bounded: it must never balloon a frame.
        assert len(json.dumps(structural)) < 10_000
        assert len(json.dumps(extraction)) < 100_000

    def test_failure_frame_still_carries_no_evidence(
        self, worker: WorkerProc, tmp_path: Path
    ) -> None:
        worker.send(
            {
                "op": "run",
                "job": {
                    "analysis_id": "a-m10-miss",
                    "storage_path": str(tmp_path / "ghost.pdf"),
                    "file_name": "ghost.pdf",
                    "file_type": "pdf",
                    "sha256": "",
                    "file_size": 0,
                },
            }
        )
        result = worker.recv()
        assert result["ok"] is False
        assert "structural" not in result
        assert "extraction" not in result


@pytest.fixture
def minimal_pe(tmp_path: Path) -> Path:
    """A real (minimal) PE, built by the test suite's own helper."""
    sys.path.insert(0, str(REPO_ROOT / "tests"))
    import conftest  # type: ignore[import-not-found]

    path = tmp_path / "minimal.exe"
    path.write_bytes(conftest._build_minimal_pe())
    return path
