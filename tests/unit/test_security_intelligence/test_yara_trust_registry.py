"""YARA trust is a server-controlled registry decision, never a rule label.

A rule's ``provenance`` metadata and the ``yara_provenance:`` evidence tag are
self-asserted display strings. Only an operator-approved registry entry that
binds the rule identity to the SHA-256 of its own source text can confirm
malware. Every error path in the registry fails closed.
"""

from __future__ import annotations

import json

import pytest

from config.settings import settings
from malguard.security_intelligence.evidence import EvidenceCollector
from malguard.security_intelligence.models import ConfidenceLevel
from malguard.security_intelligence.yara.engine import YaraMatch, YaraScanResult
from malguard.security_intelligence.yara.rules import (
    YaraRule,
    YaraRuleManager,
    YaraRuleMetadata,
)
from malguard.security_intelligence.yara.scanner import YaraScanner
from malguard.security_intelligence.yara.trust import (
    REPO_TRUST_PATH,
    get_trust_registry,
    load_trust_registry,
    reset_trust_registry,
    rule_source_sha256,
)

SOURCE = 'rule VENDOR_EMOTET_LOADER { strings: $a = "emotet-loader" condition: $a }'
DIGEST = rule_source_sha256(SOURCE)


@pytest.fixture(autouse=True)
def _reset_registry():
    reset_trust_registry()
    yield
    reset_trust_registry()


def _install(tmp_path, payload, monkeypatch, name: str = "registry.json"):
    path = tmp_path / name
    if isinstance(payload, str):
        path.write_text(payload, encoding="utf-8")
    else:
        path.write_text(json.dumps(payload), encoding="utf-8")
    monkeypatch.setattr(settings, "yara_trusted_rules_path", str(path))
    reset_trust_registry()
    return path


def _entry(**overrides):
    entry = {
        "rule_id": "VENDOR_EMOTET_LOADER",
        "source_sha256": DIGEST,
        "provenance": "vendor_signature",
    }
    entry.update(overrides)
    return entry


def _registry(*entries):
    return {"version": 1, "rules": list(entries)}


def test_registry_binds_identity_and_source_digest(tmp_path, monkeypatch) -> None:
    _install(tmp_path, _registry(_entry()), monkeypatch)

    registry = get_trust_registry()

    assert registry.is_trusted("VENDOR_EMOTET_LOADER", DIGEST) is True
    assert registry.trusted_provenance("VENDOR_EMOTET_LOADER", DIGEST) == (
        "vendor_signature"
    )


def test_rule_id_alone_is_not_trusted(tmp_path, monkeypatch) -> None:
    _install(tmp_path, _registry(_entry()), monkeypatch)

    assert get_trust_registry().is_trusted("VENDOR_EMOTET_LOADER", None) is False
    assert get_trust_registry().is_trusted("VENDOR_EMOTET_LOADER", "0" * 64) is False


def test_digest_alone_under_another_rule_id_is_not_trusted(tmp_path, monkeypatch) -> None:
    _install(tmp_path, _registry(_entry()), monkeypatch)

    assert (
        get_trust_registry().is_trusted("MALGUARD_HEURISTIC_LOADER", DIGEST) is False
    )


def test_untrusted_provenance_class_is_rejected_at_load(tmp_path, monkeypatch) -> None:
    _install(
        tmp_path,
        _registry(_entry(provenance="internal_heuristic")),
        monkeypatch,
    )

    assert len(get_trust_registry()) == 0
    assert get_trust_registry().is_trusted("VENDOR_EMOTET_LOADER", DIGEST) is False


def test_non_sha256_digest_is_rejected_at_load(tmp_path, monkeypatch) -> None:
    _install(tmp_path, _registry(_entry(source_sha256="not-a-digest")), monkeypatch)

    assert len(get_trust_registry()) == 0


def test_malformed_registry_fails_closed(tmp_path, monkeypatch) -> None:
    _install(tmp_path, "{this is not json", monkeypatch)

    assert len(get_trust_registry()) == 0
    assert get_trust_registry().is_trusted("VENDOR_EMOTET_LOADER", DIGEST) is False


def test_registry_without_rules_list_fails_closed(tmp_path, monkeypatch) -> None:
    _install(tmp_path, {"version": 1}, monkeypatch)

    assert len(get_trust_registry()) == 0


def test_missing_registry_file_is_an_empty_registry(tmp_path, monkeypatch) -> None:
    missing = tmp_path / "missing.json"
    monkeypatch.setattr(settings, "yara_trusted_rules_path", str(missing))
    reset_trust_registry()

    assert len(get_trust_registry()) == 0


def test_repository_default_registry_does_not_trust_an_arbitrary_rule() -> None:
    registry = load_trust_registry(REPO_TRUST_PATH)

    assert registry.is_trusted("VENDOR_EMOTET_LOADER", DIGEST) is False


class _FakeEngine:
    engine_type = "fake"

    def __init__(self, match: YaraMatch) -> None:
        self.match = match

    def compile_rules(self, sources):
        return {"valid": True}

    def is_available(self) -> bool:
        return True

    def scan_file(self, file_path, timeout_seconds, max_matches):
        return YaraScanResult(
            engine="fake",
            engine_type="fake",
            status="completed_with_findings",
            matches=[self.match],
        )

    def get_ruleset_digest(self):
        return "manifest"


def test_scanner_attaches_the_matched_rule_source_digest(tmp_path, monkeypatch) -> None:
    _install(tmp_path, _registry(_entry()), monkeypatch)
    manager = YaraRuleManager()
    manager.add_rule(
        YaraRule(
            metadata=YaraRuleMetadata(
                rule_id="VENDOR_EMOTET_LOADER",
                rule_name="VENDOR_EMOTET_LOADER",
                description="test",
                provenance="vendor_signature",
            ),
            source=SOURCE,
        )
    )
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"emotet-loader")
    scanner = YaraScanner(
        engine=_FakeEngine(
            YaraMatch(rule_id="VENDOR_EMOTET_LOADER", rule_namespace="test")
        ),
        rule_manager=manager,
    )

    result = scanner.scan(str(sample), "analysis")

    evidence = result["evidence"]
    assert len(evidence) == 1
    assert evidence[0].rule_source_sha256 == DIGEST
    assert evidence[0].confidence is ConfidenceLevel.UNVERIFIED
    # Display metadata still travels, but it is not the trust decision.
    assert "yara_provenance:vendor_signature" in evidence[0].tags


def test_yara_result_to_evidence_carries_the_digest() -> None:
    collector = EvidenceCollector(analysis_id="analysis", file_sha256="a" * 64)
    result = YaraScanResult(
        engine="yara",
        engine_type="yara",
        status="completed_with_findings",
        matches=[
            YaraMatch(
                rule_id="VENDOR_EMOTET_LOADER",
                rule_namespace="test",
                provenance="vendor_signature",
                rule_source_sha256=DIGEST,
            )
        ],
    )

    evidence = result.to_evidence(collector, "analysis", "a" * 64)

    assert evidence[0].rule_source_sha256 == DIGEST
