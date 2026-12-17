"""CAPA failures must stay visible with sanitized, bounded diagnostics.

The reference analysis recorded only ``capa exited with code 1``: the stderr
that says *why* (missing rules, unsupported runtime, permission error) was
discarded. Diagnostics belong beside the stable error string, with host paths
redacted and the excerpt bounded.
"""

from __future__ import annotations

from malguard.security_intelligence.capa import runner as runner_module
from malguard.security_intelligence.capa.runner import CapaRunner, CapaStatus


class _Proc:
    pid = 4242

    def __init__(self, *, returncode: int, stdout: str = "", stderr: str = "") -> None:
        self.returncode = returncode
        self._stdout = stdout
        self._stderr = stderr
        self.stdout = None

    def communicate(self, timeout=None):
        return self._stdout, self._stderr


def test_nonzero_exit_keeps_error_and_adds_sanitized_diagnostics(monkeypatch) -> None:
    stderr = (
        "failed to load rules from C:\\Users\\Ibrahim\\rules\n"
        + "x" * 5000
    )
    monkeypatch.setattr(
        runner_module.subprocess,
        "Popen",
        lambda *a, **k: _Proc(returncode=1, stderr=stderr),
    )

    result = CapaRunner(capa_binary=__file__, rules_dir=None)._execute_capa(
        "C:/samples/sample.exe"
    )

    assert result.status is CapaStatus.ERROR
    assert result.error == "capa exited with code 1"
    diagnostics = result.diagnostics
    assert diagnostics["exit_code"] == 1
    assert "C:\\Users\\Ibrahim" not in diagnostics["stderr_excerpt"]
    assert len(diagnostics["stderr_excerpt"]) <= 2000
    assert result.to_dict()["diagnostics"]["exit_code"] == 1


def test_missing_binary_diagnostics_name_the_invocation(monkeypatch) -> None:
    def missing(*args, **kwargs):
        raise FileNotFoundError("capa.exe")

    monkeypatch.setattr(runner_module.subprocess, "Popen", missing)

    result = CapaRunner(capa_binary="C:/tools/capa.exe", rules_dir=None)._execute_capa(
        "C:/samples/sample.exe"
    )

    assert result.error == "capa binary not found at execution time"
    assert result.diagnostics["binary_available"] is False
    assert result.diagnostics["capa_binary"] == "capa.exe"


def test_successful_run_records_the_exit_code_and_version(monkeypatch) -> None:
    monkeypatch.setattr(
        runner_module.subprocess,
        "Popen",
        lambda *a, **k: _Proc(
            returncode=0, stdout='{"meta": {"version": "10.0.0"}, "rules": {}}'
        ),
    )

    result = CapaRunner(capa_binary=__file__, rules_dir=None)._execute_capa(
        "C:/samples/sample.exe"
    )

    assert result.status is CapaStatus.COMPLETED_NO_FINDINGS
    assert result.diagnostics["exit_code"] == 0
    assert result.diagnostics["capa_version"] == "10.0.0"
