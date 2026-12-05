"""Worker process isolation: argument passing, wall-clock timeout, memory cap.

The worker is process-level resource isolation, not a sandbox. These tests
verify the parts that are actually enforced on Windows Job Objects.
"""

from __future__ import annotations

import sys

import pytest

from malguard.security_intelligence.workers import (
    SecureWorker,
    WorkerConfig,
    WorkerIsolationLevel,
    WorkerStatus,
)

pytestmark = pytest.mark.skipif(
    not sys.platform.startswith("win"), reason="Windows Job Object test"
)


def _helper_module(tmp_path, monkeypatch):
    module = tmp_path / "worker_helper.py"
    module.write_text(
        "import time\n"
        "def sleep_for(seconds):\n"
        "    time.sleep(seconds)\n"
        "    return 'done'\n"
        "def eat_mb(mb):\n"
        "    return len(bytearray(mb * 1024 * 1024))\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("PYTHONPATH", str(tmp_path))
    return "worker_helper"


def test_worker_passes_arguments_and_returns_output(tmp_path, monkeypatch):
    module = _helper_module(tmp_path, monkeypatch)
    worker = SecureWorker(WorkerConfig(max_wall_clock_seconds=15))
    result = worker.run("args", module, "sleep_for", {"seconds": 0})
    assert result.status == WorkerStatus.COMPLETED
    assert result.output == "done"
    assert result.isolation_level == WorkerIsolationLevel.JOB_OBJECT


def test_worker_wall_clock_timeout_terminates_job(tmp_path, monkeypatch):
    module = _helper_module(tmp_path, monkeypatch)
    worker = SecureWorker(WorkerConfig(max_wall_clock_seconds=2))
    result = worker.run("timeout", module, "sleep_for", {"seconds": 30})
    assert result.status == WorkerStatus.TIMEOUT
    assert result.runtime_ms is not None and result.runtime_ms < 10_000


def test_worker_memory_cap_is_enforced(tmp_path, monkeypatch):
    module = _helper_module(tmp_path, monkeypatch)
    worker = SecureWorker(
        WorkerConfig(max_wall_clock_seconds=15, max_memory_mb=128)
    )
    result = worker.run("memory", module, "eat_mb", {"mb": 400})
    assert result.status == WorkerStatus.ERROR
    assert result.memory_peak_mb is not None
    assert result.memory_peak_mb < 256
