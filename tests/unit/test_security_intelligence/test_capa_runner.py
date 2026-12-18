"""capa's JSON must come from communicate(), not the closed stdout wrapper.

The reference analysis recorded
``AttributeError: '_io.TextIOWrapper' object has no attribute 'encode'``:
the adapter replaced the communicated text with ``proc.stdout`` and then
encoded it. A valid capa run must parse its JSON payload and produce a status.
"""

from __future__ import annotations

from malguard.security_intelligence.capa import runner as runner_module
from malguard.security_intelligence.capa.runner import CapaRunner, CapaStatus


def test_default_timeout_stays_at_sixty_seconds():
    # The reference capa run exceeded 60 s on a large PE. Raising the bound
    # would turn a measured timeout into a hidden one; partial coverage must
    # stay visible instead.
    runner = CapaRunner(capa_binary=__file__, rules_dir=None)
    assert runner.timeout_seconds == 60.0


def test_json_is_read_from_communicate_text(monkeypatch):
    payload = '{"meta": {"version": "10.0.0"}, "rules": {}}'

    class FakeProc:
        pid = 4242
        returncode = 0
        # The real attribute is a closed TextIOWrapper by the time
        # communicate() returns; None is the strongest stand-in for "falsy".
        stdout = None

        def communicate(self, timeout=None):
            return payload, ""

    monkeypatch.setattr(runner_module.subprocess, "Popen", lambda *a, **k: FakeProc())

    runner = CapaRunner(capa_binary=__file__, rules_dir=None)
    result = runner._execute_capa("C:/samples/benign.exe")

    assert result.status is CapaStatus.COMPLETED_NO_FINDINGS
    assert result.error is None
    assert result.capa_version == "10.0.0"


def test_rule_matches_keep_capa_provenance(monkeypatch):
    payload = (
        '{"meta": {"version": "10.0.0"}, "rules": {'
        '"rule-1": {"meta": {"name": "run shell", "namespace": "host-interaction/process",'
        ' "attack": [{"id": "T1059"}], "mbc": [{"id": "C0017"}],'
        ' "scopes": {"static": "function"}}, "matches": [1, 2]}}}'
    )

    class FakeProc:
        pid = 4242
        returncode = 0
        stdout = None

        def communicate(self, timeout=None):
            return payload, ""

    monkeypatch.setattr(runner_module.subprocess, "Popen", lambda *a, **k: FakeProc())

    result = CapaRunner(capa_binary=__file__, rules_dir=None)._execute_capa(
        "C:/samples/benign.exe", "a" * 64
    )

    assert result.status is CapaStatus.COMPLETED_WITH_FINDINGS
    assert result.file_sha256 == "a" * 64
    assert result.runtime_ms is not None
    match = result.matches[0]
    assert match.rule_name == "run shell"
    assert match.attck_references == ["T1059"]
    assert match.mbc_references == ["C0017"]
    assert match.match_details == {"match_count": 2}


def test_timeout_is_explicit_and_kills_the_process_tree(monkeypatch):
    killed: list[str] = []

    class FakeChild:
        def kill(self):
            killed.append("child")

    class FakeParent:
        def children(self, recursive=True):
            assert recursive is True
            return [FakeChild()]

        def kill(self):
            killed.append("parent")

    class FakeProc:
        pid = 4242
        returncode = None
        stdout = None
        calls = 0

        def communicate(self, timeout=None):
            self.calls += 1
            if self.calls == 1:
                raise runner_module.subprocess.TimeoutExpired("capa", timeout)
            return "", ""

    monkeypatch.setattr(runner_module.subprocess, "Popen", lambda *a, **k: FakeProc())
    monkeypatch.setattr(runner_module.psutil, "Process", lambda pid: FakeParent())

    result = CapaRunner(
        capa_binary=__file__, rules_dir=None, timeout_seconds=60.0
    )._execute_capa("C:/samples/benign.exe")

    assert result.status is CapaStatus.TIMEOUT
    assert result.error == "capa timed out after 60.0s"
    assert killed == ["child", "parent"]
    # A timeout is not a completed scan and must not look like one.
    assert result.matches == []


def test_sample_path_with_spaces_is_one_argument(tmp_path, monkeypatch):
    captured: dict[str, object] = {}
    payload = '{"meta": {"version": "10.0.0"}, "rules": {}}'

    class FakeProc:
        pid = 4242
        returncode = 0
        stdout = None

        def communicate(self, timeout=None):
            return payload, ""

    def fake_popen(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["cwd"] = kwargs.get("cwd")
        return FakeProc()

    monkeypatch.setattr(runner_module.subprocess, "Popen", fake_popen)

    sample = tmp_path / "My Samples" / "sample one.exe"
    sample.parent.mkdir()
    sample.write_bytes(b"MZ")
    monkeypatch.setattr(CapaRunner, "is_available", lambda self: True)
    result = CapaRunner(capa_binary=__file__, rules_dir=None).run(
        str(sample), "pe"
    )

    assert result.status is CapaStatus.COMPLETED_NO_FINDINGS
    assert captured["cmd"][-1] == str(sample.resolve())
    assert captured["cwd"] is not None


def test_capa_output_is_capped_while_pipes_are_drained(monkeypatch):
    import io

    class FakeProc:
        pid = 4242
        returncode = 0

        def __init__(self):
            self.stdout = io.BytesIO(b"x" * 100_000)
            self.stderr = io.BytesIO(b"y" * 100_000)

        def wait(self, timeout=None):
            return 0

        def kill(self):
            raise AssertionError("normal bounded-output test must not kill process")

    proc = FakeProc()
    monkeypatch.setattr(runner_module.subprocess, "Popen", lambda *a, **k: proc)

    runner = CapaRunner(
        capa_binary=__file__,
        rules_dir=None,
        max_output_bytes=4096,
    )
    result = runner._execute_capa("C:/samples/noisy.exe")

    assert result.status is CapaStatus.ERROR
    assert result.error == "capa output exceeded size limit"
    assert result.limitations == ["capa output truncated: too large"]


def test_capa_output_cap_applies_across_both_pipes():
    import io

    class FakeProc:
        pid = 4242
        returncode = 0
        stdout = io.BytesIO(b"{}")
        stderr = io.BytesIO(b"z" * 200)

        def wait(self, timeout=None):
            return 0

        def kill(self):
            raise AssertionError("normal bounded-output test must not kill process")

    runner = CapaRunner(
        capa_binary=__file__,
        rules_dir=None,
        max_output_bytes=100,
    )
    stdout, stderr, exceeded, timed_out = runner._capture_process_output(FakeProc())

    assert len(stdout.encode("utf-8")) + len(stderr.encode("utf-8")) == 100
    assert exceeded is True
    assert timed_out is False


def test_capa_result_serialization_redacts_host_paths():
    from malguard.security_intelligence.capa.runner import CapaResult

    result = CapaResult(file_path=r"C:\ProgramData\MalGuard\temp\upload.exe")

    assert result.to_dict()["file_path"] == "upload.exe"


def test_capa_missing_sample_error_does_not_disclose_path(tmp_path, monkeypatch):
    missing = tmp_path / "private" / "sample.exe"
    runner = CapaRunner(capa_binary=__file__, rules_dir=None)
    monkeypatch.setattr(
        runner,
        "is_available",
        lambda: (_ for _ in ()).throw(
            AssertionError("CAPA availability must not mask a missing sample")
        ),
    )

    result = runner.run(str(missing), "pe")

    assert result.error == "capa sample path does not exist"
    assert str(tmp_path) not in (result.error or "")
    assert result.to_dict()["file_path"] == "sample.exe"


def test_capa_nonzero_exit_does_not_return_child_stderr(monkeypatch):
    import io

    class FakeProc:
        pid = 4242
        returncode = 2

        def __init__(self):
            self.stdout = io.BytesIO(b"")
            self.stderr = io.BytesIO(b"/srv/private/malguard/tmp/sample.exe: parser failed")

        def wait(self, timeout=None):
            return 2

        def kill(self):
            raise AssertionError("normal non-zero exit must not kill process")

    proc = FakeProc()
    monkeypatch.setattr(runner_module.subprocess, "Popen", lambda *a, **k: proc)

    result = CapaRunner(capa_binary=__file__, rules_dir=None)._execute_capa(
        "/srv/private/malguard/tmp/sample.exe"
    )

    assert result.error == "capa exited with code 2"
    assert "/srv/private" not in result.error


def test_missing_capa_binary_is_external_service_unavailable(tmp_path):
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ")

    runner = CapaRunner(
        capa_binary=str(tmp_path / "missing-capa.exe"),
        rules_dir=None,
    )
    result = runner.run(str(sample), "pe")

    assert result.status is CapaStatus.EXTERNAL_SERVICE_UNAVAILABLE
    assert result.error == "capa binary not found"
    assert result.matches == []


def test_malformed_json_is_error_with_diagnostics(monkeypatch):
    class FakeProc:
        pid = 4242
        returncode = 0
        stdout = None

        def communicate(self, timeout=None):
            return "not-json {", ""

    monkeypatch.setattr(runner_module.subprocess, "Popen", lambda *a, **k: FakeProc())

    result = CapaRunner(capa_binary=__file__, rules_dir=None)._execute_capa(
        "C:/samples/sample.exe"
    )

    assert result.status is CapaStatus.ERROR
    assert "not valid JSON" in (result.error or "")
    assert result.diagnostics["exit_code"] == 0
    assert "not-json" in result.diagnostics["stdout_excerpt"]


def test_large_installer_file_is_passed_whole_without_timeout_increase(
    tmp_path, monkeypatch
):
    sample = tmp_path / "large-installer.exe"
    sample.write_bytes(b"MZ" + b"\x00" * (2 * 1024 * 1024))
    captured: dict[str, object] = {}

    class FakeProc:
        pid = 4242
        returncode = 0
        stdout = None

        def communicate(self, timeout=None):
            return '{"meta": {"version": "10.0.0"}, "rules": {}}', ""

    def fake_popen(cmd, **kwargs):
        captured["cmd"] = cmd
        return FakeProc()

    monkeypatch.setattr(runner_module.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(CapaRunner, "is_available", lambda self: True)
    runner = CapaRunner(capa_binary=__file__, rules_dir=None)
    result = runner.run(str(sample), "pe")

    assert result.status is CapaStatus.COMPLETED_NO_FINDINGS
    assert captured["cmd"][-1] == str(sample.resolve())
    assert runner.timeout_seconds == 60.0
