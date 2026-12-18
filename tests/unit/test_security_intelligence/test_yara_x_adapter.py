"""YARA-X adapter regression tests for namespaces and native scanning."""

from __future__ import annotations

from types import SimpleNamespace

from malguard.security_intelligence.yara.engine import _RealYaraXEngine


class _FakeYaraXRules:
    def __init__(self, sources):
        self.sources = dict(sources)


class _FakeYaraXCompiler:
    def __init__(self):
        self.current_namespace = "default"
        self.sources = {}
        self.errors_found = []
        self.warnings_found = []

    def new_namespace(self, namespace):
        self.current_namespace = namespace

    def add_source(self, source, origin=None):
        if "BROKEN_SOURCE" in source:
            raise ValueError("synthetic compile failure")
        self.sources[self.current_namespace] = source

    def errors(self):
        return list(self.errors_found)

    def warnings(self):
        return list(self.warnings_found)

    def build(self):
        return _FakeYaraXRules(self.sources)


class _FakeYaraXScanner:
    last_instance = None

    def __init__(self, rules):
        self.rules = rules
        self.timeout = None
        self.pattern_limit = None
        self.file_path = None
        type(self).last_instance = self

    def set_timeout(self, seconds):
        self.timeout = seconds

    def max_matches_per_pattern(self, count):
        self.pattern_limit = count

    def scan_file(self, file_path):
        self.file_path = file_path
        matching_rules = []
        for namespace in self.rules.sources:
            matching_rules.append(
                SimpleNamespace(
                    identifier="DUPLICATE_RULE",
                    namespace=namespace,
                    tags=("synthetic",),
                    patterns=(
                        SimpleNamespace(
                            identifier="$marker",
                            matches=(SimpleNamespace(offset=7, length=5),),
                        ),
                    ),
                )
            )
        return SimpleNamespace(matching_rules=matching_rules)


class _FakeYaraX:
    Compiler = _FakeYaraXCompiler
    Scanner = _FakeYaraXScanner


def test_yara_x_compiles_and_scans_all_namespaces_with_native_api(tmp_path):
    engine = _RealYaraXEngine(_FakeYaraX)
    sources = {
        "first_namespace": 'rule DUPLICATE_RULE { strings: $a = "alpha" condition: $a }',
        "second_namespace": 'rule DUPLICATE_RULE { strings: $b = "bravo" condition: $b }',
    }

    report = engine.compile_rules(sources)
    assert report["errors"] == []
    assert report["loaded"] == 2
    assert report["namespaces"] == {
        "first_namespace": ["DUPLICATE_RULE"],
        "second_namespace": ["DUPLICATE_RULE"],
    }

    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"prefix alpha bravo suffix")
    result = engine.scan_file(str(sample), timeout_seconds=13, max_matches=9)

    assert result.status == "completed_with_findings"
    assert result.rules_loaded == 2
    assert {match.rule_namespace for match in result.matches} == {
        "first_namespace",
        "second_namespace",
    }
    assert {match.rule_id for match in result.matches} == {"DUPLICATE_RULE"}
    assert all(
        match.matched_patterns == [
            {"identifier": "$marker", "offset": 7, "length": 5}
        ]
        for match in result.matches
    )
    scanner = _FakeYaraXScanner.last_instance
    assert scanner is not None
    assert scanner.file_path == str(sample)
    assert scanner.timeout == 13
    assert scanner.pattern_limit == 9


def test_yara_x_partial_namespace_compile_failure_never_scans_remaining_rules(
    tmp_path,
):
    _FakeYaraXScanner.last_instance = None
    engine = _RealYaraXEngine(_FakeYaraX)
    report = engine.compile_rules(
        {
            "good_namespace": 'rule GOOD_RULE { condition: true }',
            "broken_namespace": "BROKEN_SOURCE",
        }
    )

    assert report["loaded"] == 0
    assert report["errors"]
    assert engine._compiled_rules is None

    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"sample")
    result = engine.scan_file(str(sample))

    assert result.status == "error"
    assert "compilation failed" in (result.error or "").lower()
    assert _FakeYaraXScanner.last_instance is None
