"""Evidence that operational metrics are process-scoped, not shared.

The collector in :mod:`malguard.monitoring.metrics` is an in-memory singleton.
That is the correct design for this deployment: no broker, no external metrics
backend, and no file that two processes could race on. The consequence an
operator must understand is that ``GET``-equivalent snapshots are *per process*;
a multi-worker deployment has one counter set per worker.

This module proves the property with independent native Windows processes rather
than by asserting it in prose:

* two workers are started, each with its own collector;
* each records different events;
* each snapshot contains only its own events;
* resetting one worker does not disturb the other;
* a third, freshly started worker begins at zero, proving nothing was persisted
  to disk or shared through an inherited object.

Only temporary paths and the worker's own stdout/stderr are used. No production
file, model, or database is touched.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKER = REPO_ROOT / "tests" / "metrics_process_worker.py"


class _MetricsWorker:
    def __init__(self, tmp_path: Path, name: str) -> None:
        env = os.environ.copy()
        env["PYTHONPATH"] = str(REPO_ROOT)
        self._stderr_path = tmp_path / f"{name}.err"
        self._stderr = self._stderr_path.open("w", encoding="utf-8")
        self._proc = subprocess.Popen(
            [sys.executable, str(WORKER)],
            cwd=str(REPO_ROOT),
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self._stderr,
            text=True,
            bufsize=1,
        )

    def ask(self, action: str, **payload: str) -> dict:
        assert self._proc.stdin is not None
        assert self._proc.stdout is not None
        self._proc.stdin.write(json.dumps({"action": action, **payload}) + "\n")
        self._proc.stdin.flush()
        line = self._proc.stdout.readline()
        assert line, f"worker exited; stderr={self._stderr_path}"
        return json.loads(line)

    def close(self) -> None:
        if self._proc.stdin is not None:
            self._proc.stdin.close()
        try:
            self._proc.wait(timeout=15)
        except subprocess.TimeoutExpired:  # pragma: no cover - defensive
            self._proc.terminate()
            self._proc.wait(timeout=10)
        self._stderr.close()


def test_metrics_are_process_scoped_and_not_shared(tmp_path: Path) -> None:
    worker_a = _MetricsWorker(tmp_path, "a")
    worker_b = _MetricsWorker(tmp_path, "b")
    fresh = None
    try:
        # Two real processes with distinct identities.
        assert worker_a.ask("snapshot")["pid"] != worker_b.ask("snapshot")["pid"]

        # Different traffic in each process.
        worker_a.ask("record_request", file_type="pe")
        worker_a.ask("record_request", file_type="pe")
        worker_a.ask("record_routing", model_family="win64_candidate")
        worker_a.ask("record_error", error_type="inference_unavailable")

        worker_b.ask("record_request", file_type="pdf")
        worker_b.ask("record_request", file_type="pdf")
        worker_b.ask("record_request", file_type="pdf")
        worker_b.ask("record_routing", model_family="ember_elf_candidate")

        snapshot_a = worker_a.ask("snapshot")["snapshot"]
        snapshot_b = worker_b.ask("snapshot")["snapshot"]

        # Each snapshot accounts only for the traffic its own process recorded.
        assert snapshot_a["analysis_requests"]["total"] == 2
        assert snapshot_a["analysis_requests"]["by_type"] == {"pe": 2}
        assert snapshot_a["routing"]["win64"] == 1
        assert snapshot_a["routing"]["elf"] == 0
        assert snapshot_a["prediction_errors"]["total"] == 1
        assert snapshot_a["prediction_errors"]["by_type"] == {"inference_unavailable": 1}

        assert snapshot_b["analysis_requests"]["total"] == 3
        assert snapshot_b["analysis_requests"]["by_type"] == {"pdf": 3}
        assert snapshot_b["routing"]["elf"] == 1
        assert snapshot_b["routing"]["win64"] == 0
        assert snapshot_b["prediction_errors"]["total"] == 0
        assert snapshot_b["prediction_errors"]["by_type"] == {}

        # Resetting one process leaves the other untouched.
        worker_a.ask("reset")
        assert worker_a.ask("snapshot")["snapshot"]["analysis_requests"]["total"] == 0
        assert worker_b.ask("snapshot")["snapshot"]["analysis_requests"]["total"] == 3

        # A process that starts later sees nothing from either earlier process:
        # the collector is not backed by a shared file or database table.
        fresh = _MetricsWorker(tmp_path, "fresh")
        fresh_snapshot = fresh.ask("snapshot")["snapshot"]
        assert fresh_snapshot["analysis_requests"]["total"] == 0
        assert fresh_snapshot["analysis_requests"]["by_type"] == {}
        assert fresh_snapshot["routing"] == {
            "win64": 0,
            "win32": 0,
            "elf": 0,
            "universal": 0,
            "dotnet": 0,
            "unknown": 0,
        }
        assert fresh_snapshot["refresh"] == {
            "generation_changes": 0,
            "current_generation": 0,
        }
    finally:
        worker_a.close()
        worker_b.close()
        if fresh is not None:
            fresh.close()
