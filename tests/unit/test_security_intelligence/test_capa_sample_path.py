"""capa must receive an absolute sample path.

The reference analysis failed because the worker handed capa the relative
``uploads\\...exe`` path while capa ran with a different working directory.
The runner now resolves the sample in the process that owns it.
"""

from __future__ import annotations

from pathlib import Path

from malguard.security_intelligence.capa import runner as runner_module
from malguard.security_intelligence.capa.runner import CapaRunner, CapaStatus


def test_relative_sample_path_is_resolved_before_execution(tmp_path, monkeypatch):
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ")
    monkeypatch.chdir(tmp_path)

    seen: list[str] = []
    monkeypatch.setattr(CapaRunner, "is_available", lambda self: True)
    monkeypatch.setattr(
        CapaRunner,
        "_execute_capa",
        lambda self, path, sha=None: (
            seen.append(path)
            or runner_module.CapaResult(status=CapaStatus.COMPLETED_NO_FINDINGS)
        ),
    )

    result = CapaRunner().run("sample.exe", "pe", "a" * 64)

    assert result.status is CapaStatus.COMPLETED_NO_FINDINGS
    assert seen == [str(sample.resolve())]
    assert Path(seen[0]).is_absolute()


def test_missing_sample_is_refused_without_starting_capa(tmp_path, monkeypatch):
    started: list[str] = []
    monkeypatch.setattr(CapaRunner, "is_available", lambda self: True)
    monkeypatch.setattr(
        CapaRunner,
        "_execute_capa",
        lambda self, path, sha=None: started.append(path),
    )

    result = CapaRunner().run(str(tmp_path / "missing.exe"), "pe")

    assert result.status is CapaStatus.ERROR
    assert "does not exist" in (result.error or "")
    assert started == []


def test_unsupported_format_does_not_touch_the_sample(monkeypatch):
    monkeypatch.setattr(CapaRunner, "is_available", lambda self: True)
    result = CapaRunner().run("sample.pdf", "pdf")
    assert result.status is CapaStatus.UNSUPPORTED_INPUT
