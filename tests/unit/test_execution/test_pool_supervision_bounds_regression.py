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

    def test_failed_sandbox_preflight_does_not_start_pool_threads(self) -> None:
        p = pool_module.WorkerPool(max_workers=1)
        with mock.patch.object(
            pool_module, "_verify_sandbox_available",
            side_effect=RuntimeError("sandbox unavailable"),
        ):
            with self.assertRaisesRegex(RuntimeError, "sandbox unavailable"):
                p.start()
        self.assertFalse(p._running)
        self.assertIsNone(p._reaper)

    def test_linux_worker_sandbox_is_explicit_and_network_isolated(self) -> None:
        from unittest.mock import patch

        from config.settings import settings

        with patch.object(settings, "worker_os_sandbox_enabled", True), patch.object(
            settings, "worker_sandbox_binary", "bwrap"
        ), patch.object(pool_module.shutil, "which", return_value="/usr/bin/bwrap"):
            command, env, cwd = pool_module._sandbox_command(
                ["python", "-m", "malguard.execution.worker"],
                {"MALGUARD_ENV": "production", "MALGUARD_SECRET_KEY": "real-secret"},
                pool_module.REPO_ROOT,
            )
        self.assertIn("--unshare-net", command)
        self.assertIn("--ro-bind", command)
        self.assertIn("--tmpfs", command)
        self.assertNotIn("real-secret", env.values())
        self.assertNotIn("MALGUARD_SECRET_KEY", env)
        self.assertIn("MALGUARD_WORKER_UPLOAD_SOURCE", env)
        self.assertIn("/tmp/malguard-uploads", command)
        self.assertEqual(cwd, pool_module.REPO_ROOT)



if __name__ == "__main__":
    unittest.main()
