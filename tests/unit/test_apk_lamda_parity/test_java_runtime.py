"""Java runtime resolution for the APK backend.

The reference failure was a broken ``java`` on PATH (Windows exit code
0xC0000409) surfacing as an opaque apktool error. These tests pin the
override order and the actionable error text.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from experiments.apk_lamda_parity.extractors.apktool_lamda_extractor import (
    ApktoolLamdaExtractor,
    _java_executable,
)
from experiments.apk_lamda_parity.security.limits import DEFAULT_LIMITS


def test_explicit_java_override_is_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A launcher that answers ``-version`` with exit code 0 stands in for a JVM.
    if os.name == "nt":
        fake_java = tmp_path / "java.cmd"
        fake_java.write_text("@echo off\nexit /b 0\n")
    else:
        fake_java = tmp_path / "java"
        fake_java.write_text("#!/bin/sh\nexit 0\n")
        fake_java.chmod(0o755)
    monkeypatch.setenv("MALGUARD_JAVA", str(fake_java))
    assert _java_executable() == str(fake_java)


def test_crashed_jvm_is_reported_as_a_crash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    extractor = object.__new__(ApktoolLamdaExtractor)
    extractor.apktool_jar = Path("apktool.jar")
    extractor.limits = DEFAULT_LIMITS
    monkeypatch.setattr(
        "experiments.apk_lamda_parity.extractors.apktool_lamda_extractor._java_executable",
        lambda: "java",
    )
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **k: subprocess.CompletedProcess(a[0], 0xC0000409, b"", b""),
    )

    with pytest.raises(RuntimeError) as exc:
        extractor._run_apktool(tmp_path / "sample.apk", tmp_path / "out")

    message = str(exc.value)
    assert "0xC0000409" in message
    assert "no diagnostic output" in message
