from __future__ import annotations

import sys
from types import SimpleNamespace

from config.settings import settings
from malguard.execution import worker


class _FakeResource:
    RLIMIT_AS = 1
    RLIMIT_CPU = 2
    RLIMIT_CORE = 3
    RLIM_INFINITY = -1

    def __init__(self) -> None:
        self.values = {
            self.RLIMIT_AS: (-1, -1),
            self.RLIMIT_CPU: (-1, -1),
            self.RLIMIT_CORE: (-1, -1),
        }
        self.writes = {}

    def getrlimit(self, resource_id):
        return self.values[resource_id]

    def setrlimit(self, resource_id, value):
        self.writes[resource_id] = value
        self.values[resource_id] = value


def test_linux_worker_applies_address_cpu_and_core_limits(monkeypatch):
    fake_resource = _FakeResource()
    fake_psutil = SimpleNamespace(
        Process=lambda: SimpleNamespace(
            memory_info=lambda: SimpleNamespace(vms=1024)
        )
    )
    monkeypatch.setitem(sys.modules, "resource", fake_resource)
    monkeypatch.setitem(sys.modules, "psutil", fake_psutil)
    monkeypatch.setattr(settings, "env", "development")
    monkeypatch.setattr(settings, "max_worker_memory_bytes", 2048)
    monkeypatch.setattr(settings, "analysis_timeout_seconds", 45)
    monkeypatch.setattr(worker.sys, "platform", "linux")

    worker._apply_worker_memory_limit()

    assert fake_resource.writes[fake_resource.RLIMIT_AS] == (3072, 3072)
    assert fake_resource.writes[fake_resource.RLIMIT_CPU] == (45, 46)
    assert fake_resource.writes[fake_resource.RLIMIT_CORE] == (0, 0)
