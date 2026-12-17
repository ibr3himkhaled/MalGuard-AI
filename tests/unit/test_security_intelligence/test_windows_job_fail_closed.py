"""Windows Job Object fail-closed regressions with mocked native calls."""
from __future__ import annotations

import ctypes
from pathlib import Path
from types import SimpleNamespace

from malguard.security_intelligence.workers import manager as manager_module
from malguard.security_intelligence.workers.manager import (
    SecureWorker,
    WorkerConfig,
    WorkerIsolationLevel,
    WorkerStatus,
)


class FakeFunction:
    def __init__(self, result=1, callback=None):
        self.result = result
        self.callback = callback
        self.calls = []
        self.argtypes = None
        self.restype = None

    def __call__(self, *args):
        self.calls.append(args)
        if self.callback:
            return self.callback(*args)
        return self.result


def _worker():
    worker = SecureWorker.__new__(SecureWorker)
    worker.config = WorkerConfig(max_wall_clock_seconds=2)
    worker._isolation_level = WorkerIsolationLevel.JOB_OBJECT
    return worker


def test_worker_is_not_created_when_job_limits_cannot_be_applied(
    monkeypatch, tmp_path: Path
):
    create_process = FakeFunction(0)
    kernel32 = SimpleNamespace(
        CreateJobObjectW=FakeFunction(123),
        SetInformationJobObject=FakeFunction(0),
        AssignProcessToJobObject=FakeFunction(0),
        CreateProcessW=create_process,
        ResumeThread=FakeFunction(0),
        TerminateProcess=FakeFunction(1),
        WaitForSingleObject=FakeFunction(0),
        GetExitCodeProcess=FakeFunction(0),
        TerminateJobObject=FakeFunction(1),
        CloseHandle=FakeFunction(1),
    )
    monkeypatch.setattr(ctypes, "windll", SimpleNamespace(kernel32=kernel32), raising=False)

    result = _worker()._execute_windows_job(
        ["python", "worker.py", "job-1"], tmp_path, {}, 1.0
    )

    assert result.status == WorkerStatus.ERROR
    assert result.error_kind == "isolation_error"
    assert create_process.calls == []


def test_suspended_worker_is_terminated_when_job_assignment_fails(
    monkeypatch, tmp_path: Path
):
    def populate_process_info(*args):
        info = ctypes.cast(
            args[9], ctypes.POINTER(manager_module._PROCESS_INFORMATION)
        ).contents
        info.hProcess = 101
        info.hThread = 202
        info.dwProcessId = 303
        info.dwThreadId = 404
        return 1

    resume = FakeFunction(0)
    terminate = FakeFunction(1)
    kernel32 = SimpleNamespace(
        CreateJobObjectW=FakeFunction(123),
        SetInformationJobObject=FakeFunction(1),
        AssignProcessToJobObject=FakeFunction(0),
        CreateProcessW=FakeFunction(1, populate_process_info),
        ResumeThread=resume,
        TerminateProcess=terminate,
        WaitForSingleObject=FakeFunction(0),
        GetExitCodeProcess=FakeFunction(0),
        TerminateJobObject=FakeFunction(1),
        CloseHandle=FakeFunction(1),
    )
    monkeypatch.setattr(ctypes, "windll", SimpleNamespace(kernel32=kernel32), raising=False)

    result = _worker()._execute_windows_job(
        ["python", "worker.py", "job-2"], tmp_path, {}, 1.0
    )

    assert result.status == WorkerStatus.ERROR
    assert result.error_kind == "isolation_error"
    assert terminate.calls
    assert resume.calls == []
