"""Frozen capa assets must be found at the short NSIS-safe bundle paths."""

from __future__ import annotations

import sys

from malguard.security_intelligence.capa.runner import CapaRunner


def test_frozen_capa_uses_short_bundle_paths(monkeypatch, tmp_path):
    (tmp_path / "capa").mkdir()
    (tmp_path / "capa" / "capa.exe").write_bytes(b"")
    (tmp_path / "capa-rules").mkdir()

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path), raising=False)

    binary, rules = CapaRunner._discover_capa()

    assert binary == str(tmp_path / "capa" / "capa.exe")
    assert rules == str(tmp_path / "capa-rules")
