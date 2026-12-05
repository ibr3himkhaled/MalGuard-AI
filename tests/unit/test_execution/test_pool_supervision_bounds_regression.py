"""Supervision stays active under frame traffic; spawning cannot stall the pool."""

from __future__ import annotations

import io
import queue
import threading
import unittest
from unittest import mock

from malguard.execution import pool as pool_module
from malguard.execution.contracts import AnalysisJob, WorkerOutcome


def _job() -> AnalysisJob:
    return AnalysisJob(
        analysis_id="pool-bounds-regression-01",
        storage_path="unused",
        file_name="sample.ps1",
        file_type="script",
        sha256="a" * 64,
        file_size=1,
    )


class _FakeProc:
    pid = 4242

    def poll(self):
        return None

    def wait(self, timeout=None):
        return 0

    def terminate(self):
        pass

    def kill(self):
        pass


def _fake_worker() -> pool_module._Worker:
    proc = _FakeProc()  # type: ignore[arg-type]
    worker = pool_module._Worker.__new__(pool_module._Worker)
    worker.proc = proc  # type: ignore[assignment]
    worker.stdin = io.BytesIO()  # type: ignore[assignment]
    worker.pid = proc.pid
    worker.spawned_at = 0.0
    worker.last_used = 0.0
    worker.busy = False
    worker.analysis_id = None
    worker.deadline = None
    worker.dead_since = None
    worker.inbox = queue.Queue()
    return worker


class PoolBoundsTests(unittest.TestCase):
    def test_supervision_runs_on_frame_arrival(self) -> None:
        p = pool_module.WorkerPool(max_workers=1)
        worker = _fake_worker()
        analysis_id = _job().analysis_id
        frames = (
            [{"type": "stage", "stage": "feature_extraction", "analysis_id": analysis_id}] * 64
            + [{"type": "result", "ok": True, "analysis_id": analysis_id}]
        )
        worker.inbox = mock.Mock(get=mock.Mock(side_effect=frames))
        failure = WorkerOutcome(ok=False, error="memory", error_kind="memory")
        with mock.patch.object(p, "_acquire", return_value=worker), mock.patch.object(
            p, "_supervise", return_value=failure
        ) as supervise:
            result = p.run_job(_job())
        self.assertTrue(supervise.called)
        self.assertEqual(result.error_kind, "memory")

    def test_spawn_does_not_hold_the_pool_lock(self) -> None:
        p = pool_module.WorkerPool(max_workers=1)
        p._running = True
        observed: list[bool] = []

        def spawn():
            # A different thread must be able to use the pool while a slow
            # spawn is in progress; RLock reentrancy on this thread would not
            # prove that.
            def probe():
                got = p._cond.acquire(timeout=0.05)
                observed.append(got)
                if got:
                    p._cond.release()

            t = threading.Thread(target=probe)
            t.start()
            t.join()
            return _fake_worker()

        with mock.patch.object(p, "_spawn", side_effect=spawn):
            p._acquire(timeout=1.0)
        self.assertEqual(observed, [True])

    def test_enrichment_frame_is_attached_to_outcome(self) -> None:
        p = pool_module.WorkerPool(max_workers=1)
        worker = _fake_worker()
        frame = {
            "type": "result",
            "ok": True,
            "analysis_id": _job().analysis_id,
            "enrichment": {"ioc": {"status": "completed_no_findings"}},
        }
        worker.inbox = mock.Mock(get=mock.Mock(return_value=frame))
        with mock.patch.object(p, "_acquire", return_value=worker), mock.patch.object(
            p, "_supervise", return_value=None
        ), mock.patch.object(p, "_release"):
            outcome = p.run_job(_job())
        self.assertEqual(
            getattr(outcome, "enrichment", None),
            {"ioc": {"status": "completed_no_findings"}},
        )

    def test_process_boundary_is_not_claimeD_as_sandbox(self) -> None:
        doc = (pool_module.__doc__ or "").lower()
        self.assertIn("not an os sandbox", doc)


if __name__ == "__main__":
    unittest.main()
