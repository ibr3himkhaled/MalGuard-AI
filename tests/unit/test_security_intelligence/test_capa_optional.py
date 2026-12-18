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


def test_capa_configured_missing_rules_is_not_configured_without_running(
    tmp_path: Path, monkeypatch
) -> None:
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ")
    monkeypatch.setattr(
        runner_module.subprocess,
        "Popen",
        lambda *a, **k: (_ for _ in ()).throw(
            AssertionError("not-configured rules must not execute capa")
        ),
    )
    missing_rules = tmp_path / "missing-rules"
    runner = CapaRunner(capa_binary=__file__, rules_dir=str(missing_rules))
    monkeypatch.setattr(runner, "is_available", lambda: True)

    result = runner.run(str(sample), "pe")

    assert result.status is CapaStatus.NOT_CONFIGURED
    assert result.status is not CapaStatus.COMPLETED_NO_FINDINGS
    assert result.matches == []
    assert result.error
    assert runner.is_rules_ready() is False


def test_capa_configured_empty_rules_is_not_configured(
    tmp_path: Path, monkeypatch
) -> None:
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ")
    empty_rules = tmp_path / "empty-rules"
    empty_rules.mkdir()
    (empty_rules / "README.txt").write_text("no rules", encoding="utf-8")
    monkeypatch.setattr(
        runner_module.subprocess,
        "Popen",
        lambda *a, **k: (_ for _ in ()).throw(
            AssertionError("empty rules must not execute capa")
        ),
    )
    runner = CapaRunner(capa_binary=__file__, rules_dir=str(empty_rules))
    monkeypatch.setattr(runner, "is_available", lambda: True)

    result = runner.run(str(sample), "pe")

    assert result.status is CapaStatus.NOT_CONFIGURED
    assert result.error
    assert runner.is_rules_ready() is False


def test_capa_not_configured_rules_do_not_outrank_availability(
    tmp_path: Path,
) -> None:
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ")
    missing_binary = CapaRunner(
        capa_binary=str(tmp_path / "missing-capa.exe"),
        rules_dir=str(tmp_path / "missing-rules"),
    )
    result = missing_binary.run(str(sample), "pe")
    assert result.status is CapaStatus.EXTERNAL_SERVICE_UNAVAILABLE

    unsupported = CapaRunner(
        capa_binary=__file__,
        rules_dir=str(tmp_path / "missing-rules"),
    ).run(str(sample), "pdf")
    assert unsupported.status is CapaStatus.UNSUPPORTED_INPUT

    disabled = CapaRunner(
        capa_binary=__file__,
        rules_dir=str(tmp_path / "missing-rules"),
        enabled=False,
    ).run(str(sample), "pe")
    assert disabled.status is CapaStatus.DISABLED


def test_capa_yaml_rules_are_fingerprinted(tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    rule = rules / "rule.yaml"
    rule.write_text("rule: one\n", encoding="utf-8")
    runner = CapaRunner(capa_binary=__file__, rules_dir=str(rules))

    first = runner._ruleset_fingerprint()
    assert first is not None
    assert runner.is_rules_ready() is True
    rule.write_text("rule: two\n", encoding="utf-8")

    second = runner._ruleset_fingerprint()
    assert second is not None
    assert second != first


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


def test_capa_never_invokes_for_unsupported_formats(tmp_path: Path, monkeypatch) -> None:
    """PDF, archives, APKs, OOXML/legacy Office and scripts are never executed."""
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"not a PE or ELF")
    monkeypatch.setattr(
        runner_module.subprocess,
        "Popen",
        lambda *a, **k: (_ for _ in ()).throw(
            AssertionError("unsupported format must never execute capa")
        ),
    )
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "one.yml").write_text("rule: one\n", encoding="utf-8")
    runner = CapaRunner(capa_binary=__file__, rules_dir=str(rules))
    for file_format in (
        "pdf",
        "apk",
        "archive",
        "zip",
        "tar",
        "rar",
        "7z",
        "gzip",
        "ooxml",
        "legacy_office",
        "msi",
        "script",
        "unknown",
    ):
        result = runner.run(str(sample), file_format)
        assert result.status is CapaStatus.UNSUPPORTED_INPUT, file_format
        assert result.matches == []
        assert result.error is None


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


def test_capa_passes_explicit_format_and_os_for_pe_and_elf(tmp_path: Path, monkeypatch) -> None:
    import io

    class FakeProc:
        pid = 4242
        returncode = 0

        def __init__(self) -> None:
            self.stdout = io.BytesIO(b'{"meta":{"version":"10.0.0"},"rules":{}}')
            self.stderr = io.BytesIO(b"")

        def wait(self, timeout=None):
            return 0

    for file_format, expected in (
        ("pe", ("--format", "pe", "--os", "windows")),
        ("elf", ("--format", "elf", "--os", "linux")),
    ):
        captured: dict[str, object] = {}
        monkeypatch.setattr(
            runner_module.subprocess,
            "Popen",
            lambda cmd, **kwargs: captured.setdefault("cmd", cmd) and FakeProc(),
        )
        monkeypatch.setattr(CapaRunner, "is_available", lambda self: True)
        sample = tmp_path / f"sample.{file_format}"
        sample.write_bytes(b"sample")
        runner = CapaRunner(capa_binary=__file__, rules_dir=None)
        result = runner.run(str(sample), file_format)
        assert result.status is CapaStatus.COMPLETED_NO_FINDINGS
        cmd = captured["cmd"]
        assert isinstance(cmd, list)
        start = cmd.index("--format")
        assert tuple(cmd[start : start + 4]) == expected
        assert cmd[-1] == str(sample.resolve())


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


def test_worker_capa_missing_rules_is_not_configured_without_running(
    tmp_path: Path, monkeypatch
) -> None:
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ")
    monkeypatch.setattr(settings, "capa_enabled", True, raising=False)
    job = AnalysisJob(
        analysis_id="worker-capa-no-rules",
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
        runner.is_rules_ready.return_value = False
        runner.run.side_effect = AssertionError("capa rules missing must not execute")
        enrichment = worker._enrichment(job, sample, {})

    assert enrichment["capa"]["status"] == "not_configured"
    assert enrichment["capa"]["matches"] == []
    assert enrichment["capa"]["error"]
    runner.run.assert_not_called()


def test_pipeline_capa_missing_rules_is_not_configured(tmp_path: Path, monkeypatch) -> None:
    from malguard.risk.engine import RiskEngine
    from malguard.security_intelligence.pipeline import SecurityIntelligenceService

    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ")
    monkeypatch.setattr(settings, "yara_enabled", False, raising=False)
    monkeypatch.setattr(settings, "capa_enabled", True, raising=False)
    monkeypatch.setattr(settings, "misp_enabled", False, raising=False)
    service = SecurityIntelligenceService()
    service.capa_runner = CapaRunner(
        capa_binary=__file__,
        rules_dir=str(tmp_path / "missing-rules"),
    )
    monkeypatch.setattr(service.capa_runner, "is_available", lambda: True)

    result = service.analyze(
        analysis_id="pipeline-capa-no-rules",
        file_sha256="a" * 64,
        file_type="pe",
        storage_path=str(sample),
        features={},
        ml_result=None,
        baseline_risk_result=RiskEngine().compute({}, None),
    )

    assert result.engine_verdicts["capa"].status == "not_configured"
    assert result.engine_verdicts["capa"].evidence_count == 0


def test_worker_capa_unsupported_format_is_not_invoked(
    tmp_path: Path, monkeypatch
) -> None:
    sample = tmp_path / "sample.pdf"
    sample.write_bytes(b"%PDF-1.7")
    monkeypatch.setattr(settings, "capa_enabled", True, raising=False)
    job = AnalysisJob(
        analysis_id="worker-capa-unsupported",
        storage_path=str(sample),
        file_name=sample.name,
        file_type="pdf",
        sha256="b" * 64,
        file_size=sample.stat().st_size,
    )
    with mock.patch(
        "malguard.security_intelligence.capa.runner.CapaRunner"
    ) as runner_cls:
        runner = runner_cls.return_value
        runner.enabled = True
        runner.is_format_supported.return_value = False
        runner.run.side_effect = AssertionError("unsupported format must not run capa")
        enrichment = worker._enrichment(job, sample, {})

    assert enrichment["capa"]["status"] == "unsupported_input"
    assert enrichment["capa"]["matches"] == []
    runner.is_available.assert_not_called()
    runner.run.assert_not_called()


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

def test_capa_availability_probe_runs_version_without_a_sample_and_caches(
    tmp_path: Path, monkeypatch
) -> None:
    import os

    binary = tmp_path / ("capa.exe" if os.name == "nt" else "capa")
    binary.write_bytes(b"test executable placeholder")
    if os.name != "nt":
        binary.chmod(0o755)

    calls: list[tuple[list[str], dict[str, object]]] = []

    class ProbeProcess:
        def wait(self, timeout=None):
            assert timeout == 3.0
            return 0

    def fake_popen(command, **kwargs):
        calls.append((command, kwargs))
        return ProbeProcess()

    monkeypatch.setattr(runner_module.subprocess, "Popen", fake_popen)
    runner = CapaRunner(capa_binary=str(binary), rules_dir=None, work_dir=str(tmp_path))

    assert runner.is_available() is True
    assert runner.is_available() is True
    assert len(calls) == 1
    command, kwargs = calls[0]
    assert command == [str(binary.resolve()), "--version"]
    assert kwargs["stdin"] is runner_module.subprocess.DEVNULL
    assert kwargs["stdout"] is runner_module.subprocess.DEVNULL
    assert kwargs["stderr"] is runner_module.subprocess.DEVNULL
    assert kwargs["cwd"] == str(tmp_path)
    assert "sample.exe" not in command


def test_capa_availability_probe_rejects_nonzero_version_exit(
    tmp_path: Path, monkeypatch
) -> None:
    import os

    binary = tmp_path / ("capa.exe" if os.name == "nt" else "capa")
    binary.write_bytes(b"test executable placeholder")
    if os.name != "nt":
        binary.chmod(0o755)

    class BrokenProbe:
        def wait(self, timeout=None):
            return 7

    monkeypatch.setattr(
        runner_module.subprocess, "Popen", lambda *args, **kwargs: BrokenProbe()
    )
    runner = CapaRunner(capa_binary=str(binary), rules_dir=None, work_dir=str(tmp_path))
    assert runner.is_available() is False

