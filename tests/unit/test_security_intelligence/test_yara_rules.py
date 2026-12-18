"""YARA ruleset verification.

These tests prove the shipped rules are real detections, not placeholders:
production rules compile with non-empty conditions, the demo ruleset is
separate, and the demo marker does not fire on partial or benign input.
"""

from __future__ import annotations

import pytest

from malguard.security_intelligence.yara import YaraScanner
from malguard.security_intelligence.yara.rules import (
    YaraRule,
    YaraRuleCategory,
    YaraRuleManager,
    YaraRuleMetadata,
    build_default_rule_manager,
    build_demo_rule_manager,
)

yara = pytest.importorskip("yara")


def _scan(tmp_path, name: str, content: bytes, rule_manager=None):
    path = tmp_path / name
    path.write_bytes(content)
    scanner = YaraScanner(rule_manager=rule_manager)
    return scanner.scan(str(path), analysis_id="test-analysis")


def _match_ids(scan_output) -> set[str]:
    return {m["rule_id"] for m in scan_output["result"]["matches"]}


def test_production_rules_compile_with_real_conditions():
    manager = build_default_rule_manager()
    report = manager.validate()
    assert report["valid"], report["errors"]
    assert report["rule_count"] >= 3

    scanner = YaraScanner(rule_manager=manager)
    compile_report = scanner.initialize()
    assert compile_report["loaded"] >= 3
    assert compile_report["errors"] == []
    digest = compile_report["digest"]
    assert isinstance(digest, str) and len(digest) == 64


def test_unavailable_engine_reports_unavailable_without_scanning(tmp_path: Path) -> None:
    class NoopManager:
        def __init__(self) -> None:
            self.compile_calls = 0

        def compile_to_sources(self):
            self.compile_calls += 1
            return {"default": "rule X { condition: true }"}

        def list_rules(self):
            return []

    manager = NoopManager()

    class UnavailableEngine:
        engine_type = "unavailable"

        def is_available(self) -> bool:
            return False

        def compile_rules(self, rule_sources):
            raise AssertionError("unavailable engine must not compile")

        def scan_file(self, file_path, timeout_seconds=30.0, max_matches=100):
            raise AssertionError("unavailable engine must not scan")

    scanner = YaraScanner(engine=UnavailableEngine(), rule_manager=manager)
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"benign content\n")
    output = scanner.scan(str(sample), analysis_id="unavailable-yara")

    result = output["result"]
    assert result["status"] == "external_service_unavailable"
    assert result["status"] != "completed_no_findings"
    assert result["matches"] == []
    assert result["error"]
    assert output["evidence"] == []
    assert manager.compile_calls == 0


def test_benign_text_does_not_match(tmp_path):
    output = _scan(
        tmp_path,
        "benign.txt",
        b"quarterly report\nrevenue grew\nno security markers here\n",
    )
    assert output["result"]["matches"] == []
    assert output["result"]["status"] == "completed_no_findings"


def test_script_fixture_matches_with_file_offsets(tmp_path):
    payload = b"powershell -enc AAAA FromBase64String($x); IEX($x)"
    output = _scan(tmp_path, "script.txt", payload)
    matches = output["result"]["matches"]
    assert [m["rule_id"] for m in matches] == ["MALGUARD_SCRIPT_001"]
    patterns = matches[0]["matched_patterns"]
    assert patterns
    assert all(p["offset"] >= 0 for p in patterns)
    assert {p["identifier"] for p in patterns} >= {"$b64", "$iex1"}


def test_ransomware_fixture_requires_both_markers(tmp_path):
    output = _scan(
        tmp_path,
        "ransom.txt",
        b"DECRYPT_INSTRUCTION: pay to recover your files. .encrypted",
    )
    assert "MALGUARD_RANSOMWARE_001" in _match_ids(output)

    only_note = _scan(tmp_path, "note.txt", b"DECRYPT_INSTRUCTION only")
    assert "MALGUARD_RANSOMWARE_001" not in _match_ids(only_note)


def test_demo_rules_are_not_in_production_ruleset():
    production = build_default_rule_manager()
    assert production.get_rule("MALGUARD_DEMO_MARKER_001") is None
    assert "MALGUARD_DEMO_MARKER_001" not in production.compile_to_sources().get(
        "MalGuard_Custom", ""
    )


def test_demo_rule_matches_only_full_marker_pair(tmp_path):
    demo = build_demo_rule_manager()
    full = _scan(
        tmp_path,
        "demo.txt",
        b"beacon malguard-test.invalid 192.0.2.10",
        rule_manager=demo,
    )
    assert _match_ids(full) == {"MALGUARD_DEMO_MARKER_001"}

    domain_only = _scan(
        tmp_path,
        "domain-only.txt",
        b"beacon malguard-test.invalid",
        rule_manager=demo,
    )
    assert domain_only["result"]["matches"] == []

    benign = _scan(tmp_path, "clean.txt", b"nothing to see", rule_manager=demo)
    assert benign["result"]["matches"] == []


def test_invalid_rule_is_rejected_not_compiled(tmp_path):
    manager = YaraRuleManager()
    manager.add_rule(
        YaraRule(
            metadata=YaraRuleMetadata(
                rule_id="MALGUARD_BAD_001",
                rule_name="MalGuard Broken Rule",
                description="intentionally broken test rule",
            ),
            source="strings:\n  $a = \"x\"\ncondition:\n  $a and\n",
            category=YaraRuleCategory.GENERIC_MALWARE,
        )
    )
    scanner = YaraScanner(rule_manager=manager)
    report = scanner.initialize()
    assert report["loaded"] == 0
    assert report["errors"]


def test_placeholder_condition_is_rejected():
    manager = YaraRuleManager()
    manager.add_rule(
        YaraRule(
            metadata=YaraRuleMetadata(
                rule_id="MALGUARD_PLACEHOLDER_001",
                rule_name="MalGuard Placeholder Rule",
                description="condition: true placeholder",
            ),
            source="strings:\n  $a = \"x\"\ncondition:\n  true\n",
        )
    )
    validation = manager.validate()
    assert not validation["valid"]
    assert any("placeholder" in error for error in validation["errors"])
