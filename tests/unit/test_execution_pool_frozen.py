"""Frozen desktop builds must launch workers through the packaged executable."""

from __future__ import annotations

import queue
import sys

from malguard.execution.pool import WorkerPool, _Worker


def test_frozen_worker_command_uses_executable_flag(monkeypatch):
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    assert WorkerPool().worker_command == [sys.executable, "--malguard-worker"]


def test_source_worker_command_uses_module(monkeypatch):
    monkeypatch.setattr(sys, "frozen", False, raising=False)
    assert WorkerPool().worker_command == [
        sys.executable,
        "-u",
        "-m",
        "malguard.execution.worker",
    ]


def test_frozen_spawn_uses_data_cwd(monkeypatch, tmp_path):
    captured: dict[str, object] = {}

    class FakeProc:
        pid = 1
        stdin = object()
        stdout = None
        stderr = None

        def wait(self, timeout=None):
            return 0

    def fake_popen(*args, **kwargs):
        captured.update(kwargs)
        return FakeProc()

    def fake_worker_init(self, proc, *, sample_dir=None):
        self.proc = proc
        self.sample_dir = sample_dir
        self.stdin = None
        self.pid = proc.pid
        self.inbox = queue.Queue()
        self.inbox.put({"type": "ready"})

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setenv("MALGUARD_WORKER_CWD", str(tmp_path))
    monkeypatch.setattr("subprocess.Popen", fake_popen)
    monkeypatch.setattr(_Worker, "__init__", fake_worker_init)
    # The real startup handshake needs a live worker; this test only isolates
    # the cwd decision made before Popen.
    monkeypatch.setattr("malguard.execution.pool.write_frame", lambda *_: None)
    monkeypatch.setattr("malguard.execution.pool._pump", lambda *_: None)
    monkeypatch.setattr("malguard.execution.pool._drain_stderr", lambda *_: None)

    assert WorkerPool()._spawn().pid == 1
    assert captured.get("cwd") == str(tmp_path)
