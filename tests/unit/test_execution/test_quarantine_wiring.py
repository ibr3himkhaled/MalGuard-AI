"""SEC-20 trigger policy: opt-in, copy-only, never fatal.

The pipeline only retains a sample when the operator has explicitly enabled
quarantine and the recorded verdict is ``malicious``. These tests pin the
decision itself; ``test_quarantine.py`` pins the manager's filesystem
behaviour.
"""

from __future__ import annotations

from pathlib import Path

from config.settings import settings
from malguard.common.constants import Verdict
from malguard.execution.executor import _quarantine_if_malicious


def _sample(tmp_path: Path) -> Path:
    path = tmp_path / "sample.exe"
    path.write_bytes(b"MZ\x90\x00fake pe bytes")
    return path


def test_disabled_by_default_keeps_nothing(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(settings, "quarantine_malicious", False)
    monkeypatch.setattr(settings, "quarantine_dir", str(tmp_path / "quarantine"))
    sample = _sample(tmp_path)

    assert _quarantine_if_malicious(sample, Verdict.MALICIOUS.value) is False
    assert sample.exists()
    assert not (tmp_path / "quarantine").exists()


def test_malicious_verdict_keeps_a_copy_and_the_original(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(settings, "quarantine_malicious", True)
    monkeypatch.setattr(settings, "quarantine_dir", str(tmp_path / "quarantine"))
    sample = _sample(tmp_path)

    assert _quarantine_if_malicious(sample, Verdict.MALICIOUS.value) is True
    stored = list((tmp_path / "quarantine").iterdir())
    assert len(stored) == 1
    assert stored[0].read_bytes() == sample.read_bytes()
    # The upload-area copy is removed later by cleanup_upload; quarantine
    # itself must not be the thing that deletes it.
    assert sample.exists()


def test_benign_verdict_is_not_retained(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(settings, "quarantine_malicious", True)
    monkeypatch.setattr(settings, "quarantine_dir", str(tmp_path / "quarantine"))
    sample = _sample(tmp_path)

    assert _quarantine_if_malicious(sample, Verdict.BENIGN.value) is False
    assert not (tmp_path / "quarantine").exists()


def test_retention_failure_is_reported_not_raised(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(settings, "quarantine_malicious", True)
    monkeypatch.setattr(settings, "quarantine_dir", str(tmp_path / "quarantine"))

    assert _quarantine_if_malicious(tmp_path / "absent.exe", Verdict.MALICIOUS.value) is False
