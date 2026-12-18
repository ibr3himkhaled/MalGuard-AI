"""CAPA is optional, configured, bounded and fail-closed on malformed output."""

from __future__ import annotations

from pathlib import Path
from unittest import mock

from config.settings import settings
from malguard.execution import worker
from malguard.execution.contracts import AnalysisJob
from malguard.execution.pool import build_worker_environment
from malguard.security_intelligence.capa import runner as runner_module
from malguard.security_intelligence.capa.runner import CapaRunner, CapaStatus


def _proc(stdout: str = "", stderr: str = "", returncode: int = 0):
    class Proc:
        pid = 4242
        stdout = None

        def __init__(self) -> None:
            self.returncode = returncode

        def communicate(self, timeout=None):
            return stdout, stderr

    return Proc()


def test_disabled_capa_runner_returns_disabled_without_running(tmp_path: Path) -> None:
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ")

    runner = CapaRunner(capa_binary=__file__, rules_dir=None, enabled=False)
    result = runner.run(str(sample), "pe")

    assert result.status is CapaStatus.DISABLED
    assert result.status is not CapaStatus.COMPLETED_NO_FINDINGS
    assert result.matches == []
    assert result.error


def test_unsupported_format_stays_unsupported_even_when_capa_disabled() -> None:
    runner = CapaRunner(capa_binary=__file__, rules_dir=None, enabled=False)
    result = runner.run("sample.pdf", "pdf")
    assert result.status is CapaStatus.UNSUPPORTED_INPUT


def test_capa_runner_reads_configured_path_rules_and_timeout(monkeypatch) -> None:
    monkeypatch.setattr(settings, "capa_enabled", True, raising=False)
    monkeypatch.setattr(settings, "capa_path", __file__, raising=False)
    monkeypatch.setattr(settings, "capa_rules_dir", "/tmp/capa-rules", raising=False)
    monkeypatch.setattr(settings, "capa_timeout_seconds", 12.5, raising=False)

    runner = CapaRunner()

    assert runner.enabled is True
    assert runner.capa_binary == __file__
    assert runner.rules_dir == "/tmp/capa-rules"
    assert runner.timeout_seconds == 12.5


def test_capa_non_object_json_is_an_output_parse_error(monkeypatch) -> None:
    monkeypatch.setattr(
        runner_module.subprocess,
        "Popen",
        lambda *a, **k: _proc(stdout="[]"),
    )

    result = CapaRunner(capa_binary=__file__, rules_dir=None)._execute_capa(
        "C:/samples/sample.exe"
    )

    assert result.status is CapaStatus.ERROR
    assert result.matches == []
    assert "json" in (result.error or "").lower()
    assert result.diagnostics["exit_code"] == 0


def test_capa_ruleset_fingerprint_is_scoped_to_each_rules_directory(
    tmp_path: Path,
) -> None:
    first = tmp_path / "rules-one"
    second = tmp_path / "rules-two"
    first.mkdir()
    second.mkdir()
    (first / "a.yml").write_text("rule: one\n", encoding="utf-8")
    (second / "b.yml").write_text("rule: two\n", encoding="utf-8")

    first_runner = CapaRunner(capa_binary=__file__, rules_dir=str(first))
    second_runner = CapaRunner(capa_binary=__file__, rules_dir=str(second))

    assert first_runner._ruleset_fingerprint() != second_runner._ruleset_fingerprint()


def test_worker_capa_is_disabled_by_configuration_without_running(
    tmp_path: Path, monkeypatch
) -> None:
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ")
    monkeypatch.setattr(settings, "capa_enabled", False, raising=False)
    job = AnalysisJob(
        analysis_id="worker-capa-disabled",
        storage_path=str(sample),
        file_name=sample.name,
        file_type="pe",
        sha256="a" * 64,
        file_size=sample.stat().st_size,
    )

    with mock.patch(
        "malguard.security_intelligence.capa.runner.CapaRunner"
    ) as runner_cls:
        runner = runner_cls.return_value
        runner.enabled = True
        runner.is_format_supported.return_value = True
        runner.is_available.return_value = True
        runner.run.side_effect = AssertionError("disabled CAPA must not execute")
        enrichment = worker._enrichment(job, sample, {})

    assert enrichment["capa"]["status"] == "disabled"
    assert enrichment["capa"]["matches"] == []
    runner.is_available.assert_not_called()
    runner.run.assert_not_called()


def test_worker_environment_carries_capa_settings_but_not_misp_credentials(
    monkeypatch,
) -> None:
    monkeypatch.setattr(settings, "capa_enabled", True, raising=False)
    monkeypatch.setattr(settings, "capa_path", r"C:\tools\capa.exe", raising=False)
    monkeypatch.setattr(settings, "capa_rules_dir", r"C:\tools\capa-rules", raising=False)
    monkeypatch.setattr(settings, "capa_timeout_seconds", 12.5, raising=False)
    monkeypatch.setattr(settings, "misp_enabled", True, raising=False)
    monkeypatch.setattr(settings, "misp_api_key", "misp-secret-value", raising=False)
    monkeypatch.setattr(settings, "misp_url", "https://misp.invalid", raising=False)

    child = build_worker_environment(
        {
            "PATH": "/safe/bin",
            "MALGUARD_MISP_API_KEY": "misp-secret-value",
            "MISP_API_KEY": "legacy-secret-value",
        }
    )

    assert child["MALGUARD_CAPA_ENABLED"] == "true"
    assert child["MALGUARD_CAPA_PATH"] == r"C:\tools\capa.exe"
    assert child["MALGUARD_CAPA_RULES_DIR"] == r"C:\tools\capa-rules"
    assert child["MALGUARD_CAPA_TIMEOUT_SECONDS"] == "12.5"
    assert "MALGUARD_MISP_API_KEY" not in child
    assert "MALGUARD_MISP_URL" not in child
    assert "MISP_API_KEY" not in child
    assert all("misp-secret-value" not in value for value in child.values())
    assert all("legacy-secret-value" not in value for value in child.values())
