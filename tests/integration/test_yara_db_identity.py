"""Database-backed YARA identity, metadata, trust, and outcome integration.

The database row id is the canonical rule identity. The compiled YARA
identifier is whatever the row's source declares, which may differ from the
row's display name. These tests drive the real store, the real manager, the
real scanner, and (where the engine is installed) the real YARA compiler.
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path

import pytest
from sqlalchemy import select

from config.settings import settings
from malguard.db.models.yara_rule import YaraRule
from malguard.db.session import session_scope
from malguard.forensics.yara_rules import yara_rule_store
from malguard.security.access_control import Principal
from malguard.security_intelligence.confidence import ConfidenceAssessor
from malguard.security_intelligence.models import ConfidenceLevel
from malguard.security_intelligence.yara.scanner import YaraScanner
from malguard.security_intelligence.yara.trust import (
    reset_trust_registry,
    rule_source_sha256,
)

pytest.importorskip("yara")

MARKER = b"db-hit-marker"
SOURCE = """
rule db_identity_hit
{
    meta:
        severity = "critical"
        confidence = 93
        provenance = "curated_signature"
        malware_family = "DbTestFamily"
        source_reference = "integration fixture"
    strings:
        $a = "db-hit-marker"
    condition:
        $a
}
"""


def _admin() -> Principal:
    return Principal(
        user_id=str(uuid.uuid4()),
        username=f"yara-admin-{uuid.uuid4().hex[:8]}",
        role="admin",
    )


def _active_rule(*, source: str = SOURCE, name: str | None = None) -> YaraRule:
    owner = _admin()
    rule = yara_rule_store.create_rule(
        name=name or f"Display name {uuid.uuid4().hex[:8]}",
        description="DB-backed identity fixture",
        author="analyst",
        category="trojan",
        namespace=f"DBTest{uuid.uuid4().hex[:8]}",
        version="1.0",
        source=source,
        owner=owner,
    )
    assert yara_rule_store.validate_rule(str(rule.id), owner=owner) is not None
    active = yara_rule_store.activate_rule(str(rule.id), owner=owner)
    assert active is not None
    return active


def _scan(tmp_path: Path, content: bytes = MARKER):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(content)
    return YaraScanner(rule_store=yara_rule_store).scan(str(sample), "db-analysis")


def _install_registry(tmp_path: Path, monkeypatch, rule_id: str, digest: str) -> None:
    path = tmp_path / "trust.json"
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "rules": [
                    {
                        "rule_id": rule_id,
                        "source_sha256": digest,
                        "provenance": "curated_signature",
                        "approved_by": "test",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(settings, "yara_trusted_rules_path", str(path))
    reset_trust_registry()


def _cleanup_registry() -> None:
    reset_trust_registry()


def test_db_rule_uses_row_id_and_source_declared_name(tmp_path: Path) -> None:
    rule = _active_rule()

    payload = _scan(tmp_path)

    matches = payload["result"]["matches"]
    assert len(matches) == 1
    match = matches[0]
    assert match["rule_id"] == "db_identity_hit"
    assert match["canonical_rule_id"] == str(rule.id)
    assert match["severity"] == "critical"
    assert match["provenance"] == "curated_signature"

    evidence = payload["evidence"]
    assert len(evidence) == 1
    assert evidence[0].matched_rule == str(rule.id)
    assert evidence[0].rule_source_sha256 == rule_source_sha256(SOURCE)
    assert evidence[0].severity == "critical"


def test_db_manager_uses_declared_name_even_when_row_name_differs(
    tmp_path: Path,
) -> None:
    rule = _active_rule(name="Display name with spaces")
    manager = yara_rule_store.get_rule_manager()

    by_canonical = manager.get_rule(str(rule.id))
    by_compiled_name = manager.get_rule_by_name("db_identity_hit")

    assert by_canonical is not None
    assert by_compiled_name is not None
    assert by_canonical.metadata.rule_id == str(rule.id)
    assert by_canonical.metadata.rule_name == "db_identity_hit"


def test_trust_binds_canonical_id_and_exact_source_digest(
    tmp_path: Path, monkeypatch
) -> None:
    rule = _active_rule()
    digest = rule_source_sha256(SOURCE)
    _install_registry(tmp_path, monkeypatch, str(rule.id), digest)
    try:
        evidence = _scan(tmp_path)["evidence"][0]
        assert evidence.matched_rule == str(rule.id)
        assert (
            ConfidenceAssessor().assess(evidence).confidence
            is ConfidenceLevel.STRONG_STATIC
        )
        assert evidence.rule_source_sha256 != rule_source_sha256(
            SOURCE.replace("db-hit-marker", "other-marker")
        )
    finally:
        _cleanup_registry()


def test_trust_rejects_a_different_source_digest(tmp_path: Path, monkeypatch) -> None:
    rule = _active_rule()
    _install_registry(tmp_path, monkeypatch, str(rule.id), "0" * 64)
    try:
        evidence = _scan(tmp_path)["evidence"][0]
        assert (
            ConfidenceAssessor().assess(evidence).confidence
            is ConfidenceLevel.MODERATE_STATIC
        )
    finally:
        _cleanup_registry()


def test_trust_rejects_a_registry_entry_for_another_identity(
    tmp_path: Path, monkeypatch
) -> None:
    rule = _active_rule()
    digest = rule_source_sha256(SOURCE)
    _install_registry(tmp_path, monkeypatch, "not-the-canonical-id", digest)
    try:
        evidence = _scan(tmp_path)["evidence"][0]
        assert evidence.matched_rule == str(rule.id)
        assert (
            ConfidenceAssessor().assess(evidence).confidence
            is ConfidenceLevel.MODERATE_STATIC
        )
    finally:
        _cleanup_registry()


def test_rule_without_a_declared_identifier_is_dropped(tmp_path: Path) -> None:
    rule = _active_rule()
    broken = SOURCE.replace("rule db_identity_hit", "rule ")
    with session_scope() as db:
        row = db.execute(select(YaraRule).where(YaraRule.id == rule.id)).scalars().one()
        row.source = broken

    payload = _scan(tmp_path)

    assert payload["result"]["matches"] == []
    assert any(
        "declares no rule identifier" in error
        for error in payload["result"]["errors"]
    )


def test_self_asserted_vendor_label_is_not_trust(tmp_path: Path) -> None:
    source = SOURCE.replace(
        'provenance = "curated_signature"', 'provenance = "vendor_signature"'
    )
    rule = _active_rule(source=source)

    evidence = _scan(tmp_path)["evidence"][0]

    assert evidence.matched_rule == str(rule.id)
    assert "yara_provenance:vendor_signature" in evidence.tags
    assert (
        ConfidenceAssessor().assess(evidence).confidence
        is ConfidenceLevel.MODERATE_STATIC
    )


def test_row_source_digest_mismatch_fails_closed(tmp_path: Path) -> None:
    rule = _active_rule()
    with session_scope() as db:
        row = db.execute(select(YaraRule).where(YaraRule.id == rule.id)).scalars().one()
        row.source_sha256 = "0" * 64

    payload = _scan(tmp_path)

    assert payload["result"]["matches"] == []
    assert any("source digest" in error for error in payload["result"]["errors"])


def test_conflicting_compiled_identifiers_fail_closed(tmp_path: Path) -> None:
    conflicting = SOURCE.replace("db_identity_hit", "shared_compiled_name")
    _active_rule(source=conflicting, name=f"First {uuid.uuid4().hex[:8]}")
    _active_rule(source=conflicting, name=f"Second {uuid.uuid4().hex[:8]}")

    payload = _scan(tmp_path)

    assert payload["result"]["matches"] == []
    assert any(
        "shares a compiled identifier" in error
        for error in payload["result"]["errors"]
    )


def test_inactive_db_rule_is_not_compiled_or_matched(tmp_path: Path) -> None:
    owner = _admin()
    rule = yara_rule_store.create_rule(
        name=f"Disabled {uuid.uuid4().hex[:8]}",
        description="disabled fixture",
        author="analyst",
        category="trojan",
        namespace=f"DBDisabled{uuid.uuid4().hex[:8]}",
        version="1.0",
        source=SOURCE,
        owner=owner,
    )
    assert yara_rule_store.validate_rule(str(rule.id), owner=owner) is not None

    payload = _scan(tmp_path)

    assert payload["result"]["matches"] == []
