"""YARA engine state: empty ruleset vs failed compilation.

The reference analysis surfaced "no rules compiled; call compile_rules first"
for a database with zero enabled rules. That message conflated an empty ruleset
with a ruleset that failed to compile, making an unconfigured scanner
indistinguishable from a broken one. These tests pin the distinction and the
cached-snapshot refresh.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from malguard.security_intelligence.yara import YaraScanner
from malguard.security_intelligence.yara.engine import (
    YaraEngine,
    YaraEngineType,
    YaraScanResult,
    _RealYaraEngine,
)
from malguard.security_intelligence.yara.rules import YaraRuleManager

yara = pytest.importorskip("yara")


def _scan(tmp_path: Path, name: str = "sample.bin") -> dict:
    path = tmp_path / name
    path.write_bytes(b"benign content\n")
    scanner = YaraScanner(rule_manager=YaraRuleManager())
    return scanner.scan(str(path), analysis_id="test-analysis")


def test_empty_ruleset_is_not_configured_not_error(tmp_path: Path) -> None:
    output = _scan(tmp_path)
    result = output["result"]
    assert result["status"] == "not_configured"
    assert result["matches"] == []
    assert "no enabled YARA rules" in (result["error"] or "")


def test_compile_failure_stays_an_error(tmp_path: Path) -> None:
    engine = _RealYaraEngine(yara)
    report = engine.compile_rules({"bad": "rule X { condition: )"})
    assert report["errors"]
    result = engine.scan_file(str(tmp_path / "sample.bin"))
    assert result.status == "error"
    assert "compilation failed" in (result.error or "")


def test_ruleset_change_invalidates_compiled_snapshot(tmp_path: Path) -> None:
    class CountingEngine(YaraEngine):
        engine_type = YaraEngineType.YARA.value

        def __init__(self) -> None:
            self.compile_calls = 0

        def is_available(self) -> bool:
            return True

        def compile_rules(self, rule_sources):
            self.compile_calls += 1
            return {"loaded": 0, "errors": [], "warnings": [], "namespaces": {}}

        def scan_file(self, file_path, timeout_seconds=30.0, max_matches=100):
            return YaraScanResult(engine_type=self.engine_type, status="completed_no_findings")

        def get_ruleset_digest(self):
            return None

    class FakeStore:
        manifest_digest = "digest-a"

        def get_rule_manager(self):
            return YaraRuleManager()

        def get_active_rules(self):
            return []

        def get_ruleset(self):
            return SimpleNamespace(manifest_digest=self.manifest_digest)

    path = tmp_path / "sample.bin"
    path.write_bytes(b"benign content\n")
    engine = CountingEngine()
    store = FakeStore()
    scanner = YaraScanner(engine=engine, rule_store=store)

    scanner.scan(str(path), analysis_id="test-analysis")
    assert engine.compile_calls == 1

    scanner.scan(str(path), analysis_id="test-analysis")
    assert engine.compile_calls == 1, "unchanged ruleset must reuse the snapshot"

    store.manifest_digest = "digest-b"
    scanner.scan(str(path), analysis_id="test-analysis")
    assert engine.compile_calls == 2, "changed ruleset must recompile"
