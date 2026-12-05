"""Kernel-level regression tests for production worker isolation."""
from __future__ import annotations

import ctypes.util
import os
import subprocess
import sys
import textwrap

import pytest


@pytest.mark.skipif(sys.platform != "linux", reason="Linux seccomp is Linux-specific")
@pytest.mark.skipif(
    ctypes.util.find_library("seccomp") is None,
    reason="libseccomp is not installed on this runner",
)
def test_production_worker_seccomp_denies_socket_creation() -> None:
    script = textwrap.dedent(
        """
        import errno
        import socket

        from config.settings import settings
        from malguard.execution.worker import _install_worker_os_limits

        settings.require_worker_seccomp = True
        _install_worker_os_limits()

        try:
            socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        except OSError as exc:
            assert exc.errno == errno.EPERM, exc
        else:
            raise AssertionError("worker seccomp allowed socket creation")
        """
    )
    env = os.environ.copy()
    env.update(
        {
            "MALGUARD_ENV": "production",
            "MALGUARD_SECRET_KEY": "worker-seccomp-test-secret-key-0123456789",
            "MALGUARD_REQUIRE_WORKER_SECCOMP": "true",
        }
    )
    completed = subprocess.run(
        [sys.executable, "-c", script],
        check=False,
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    assert completed.returncode == 0, (
        f"worker seccomp subprocess failed: {completed.stdout}\n{completed.stderr}"
    )
