"""Focused tests for the YARA rule store.

Covers: rule creation/retrieval, ownership-scoped reads, versioned updates,
built-in rule protection (no delete), validation, activation/deactivation,
ruleset rebuild, and linking analyses to rules.
"""

from __future__ import annotations

import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import select

from config.settings import settings
from malguard.db.models.yara_rule import YaraRule
from malguard.db.session import session_scope
from malguard.forensics.yara_rules import yara_rule_store
from malguard.security.access_control import Principal

VALID_SOURCE = 'rule test_rule { strings: $a = "test" condition: $a }'

PRIV_SOURCE = 'rule private_rule { condition: true }'


def _owner(username: str) -> Principal:
    return Principal(user_id=str(uuid.uuid4()), username=username, role="analyst")


def _admin(username: str = "root") -> Principal:
    return Principal(user_id=str(uuid.uuid4()), username=username, role="admin")


def test_create_rule_returns_persisted_row():
    rule = yara_rule_store.create_rule(
        name="Test Rule",
        description="A test rule",
        author="analyst",
        category="trojan",
        namespace="Test",
        version="1.0.0",
        source=VALID_SOURCE,
        owner=_owner("alice"),
    )
    assert rule.id is not None
    assert rule.name == "Test Rule"
    assert rule.category == "trojan"
    assert rule.enabled == "disabled"
    assert rule.validation_status == "unvalidated"
    assert rule.is_builtin is False


def test_create_rule_invalid_category_raises():
    try:
        yara_rule_store.create_rule(
            name="Bad",
            description="d",
            author="a",
            category="not-a-category",
            namespace="N",
            version="1.0.0",
            source=VALID_SOURCE,
            owner=_owner("alice"),
        )
    except ValueError:
        return
    raise AssertionError("expected ValueError for unknown category")


def test_create_rule_source_too_large_raises():
    too_big = "x" * (64 * 1024 + 1)
    try:
        yara_rule_store.create_rule(
            name="Big",
            description="d",
            author="a",
            category="trojan",
            namespace="N",
            version="1.0.0",
            source=too_big,
            owner=_owner("alice"),
        )
    except ValueError:
        return
    raise AssertionError("expected ValueError for oversized source")


def test_get_rule_returns_created_rule():
    owner = _owner("alice")
    rule = yara_rule_store.create_rule(
        name="G", description="d", author="a", category="trojan",
        namespace="N", version="1.0.0", source=VALID_SOURCE, owner=owner,
    )
    fetched = yara_rule_store.get_rule(str(rule.id), owner=owner)
    assert fetched is not None
    assert fetched.name == "G"


def test_get_rule_unknown_id_returns_none():
    assert yara_rule_store.get_rule(str(uuid.uuid4()), owner=_owner("alice")) is None


def test_list_rules_bounded_and_owned():
    alice = _owner("alice")
    bob = _owner("bob")
    yara_rule_store.create_rule(
        name="A1", description="d", author="a", category="trojan",
        namespace="N", version="1.0.0", source=VALID_SOURCE, owner=alice,
    )
    yara_rule_store.create_rule(
        name="B1", description="d", author="a", category="ransomware",
        namespace="N", version="1.0.0", source=VALID_SOURCE, owner=bob,
    )

    alice_rules = yara_rule_store.list_rules(owner=alice)
    assert len(alice_rules) == 1
    assert alice_rules[0].name == "A1"

    bob_rules = yara_rule_store.list_rules(owner=bob)
    assert len(bob_rules) == 1
    assert bob_rules[0].name == "B1"

    # Default (no owner) sees only builtins/unowned - both custom rules hidden.
    public = yara_rule_store.list_rules()
    assert len(public) == 0


def test_list_rules_category_and_enabled_filter():
    owner = _owner("alice")
    yara_rule_store.create_rule(
        name="T1", description="d", author="a", category="trojan",
        namespace="N", version="1.0.0", source=VALID_SOURCE, owner=owner,
    )
    yara_rule_store.create_rule(
        name="R1", description="d", author="a", category="ransomware",
        namespace="N", version="1.0.0", source=VALID_SOURCE, owner=owner,
    )

    trojans = yara_rule_store.list_rules(owner=owner, category="trojan")
    assert len(trojans) == 1
    assert trojans[0].name == "T1"


def test_list_rules_limit_bounded():
    owner = _owner("alice")
    for i in range(15):
        yara_rule_store.create_rule(
            name=f"R{i}", description="d", author="a", category="trojan",
            namespace="N", version="1.0.0", source=VALID_SOURCE, owner=owner,
        )
    rules = yara_rule_store.list_rules(owner=owner, limit=10)
    assert len(rules) == 10
    rules = yara_rule_store.list_rules(owner=owner, limit=1000)
    assert len(rules) == 15  # capped at 500


def test_update_rule_bumps_version_and_new_version_row():
    owner = _owner("alice")
    rule = yara_rule_store.create_rule(
        name="Up", description="d", author="a", category="trojan",
        namespace="N", version="1.0.0", source=VALID_SOURCE, owner=owner,
    )
    versions_before = yara_rule_store.get_rule_versions(str(rule.id), owner=owner)
    assert len(versions_before) == 1

    updated = yara_rule_store.update_rule(
        str(rule.id), owner=owner, description="updated desc",
    )
    assert updated is not None
    assert updated.description == "updated desc"
    assert updated.version != "1.0.0"  # version bumped

    versions_after = yara_rule_store.get_rule_versions(str(rule.id), owner=owner)
    assert len(versions_after) == 2


def test_update_rule_unknown_id_returns_none():
    assert yara_rule_store.update_rule(str(uuid.uuid4()), owner=_owner("alice")) is None


def test_update_rule_source_changes_sha256():
    owner = _owner("alice")
    rule = yara_rule_store.create_rule(
        name="Src", description="d", author="a", category="trojan",
        namespace="N", version="1.0.0", source=VALID_SOURCE, owner=owner,
    )
    old_sha = rule.source_sha256

    new_source = 'rule src_changed { condition: false }'
    updated = yara_rule_store.update_rule(
        str(rule.id), owner=owner, source=new_source,
    )
    assert updated.source_sha256 != old_sha


def test_delete_custom_rule():
    owner = _owner("alice")
    rule = yara_rule_store.create_rule(
        name="Del", description="d", author="a", category="trojan",
        namespace="N", version="1.0.0", source=VALID_SOURCE, owner=owner,
    )
    assert yara_rule_store.delete_rule(str(rule.id), owner=owner) is True
    assert yara_rule_store.get_rule(str(rule.id), owner=owner) is None


def test_delete_builtin_rule_raises():
    owner = _owner("alice")
    rule = yara_rule_store.create_rule(
        name="Builtin", description="d", author="a", category="trojan",
        namespace="N", version="1.0.0", source=VALID_SOURCE, owner=owner,
    )
    with session_scope() as db:
        row = db.execute(
            select(YaraRule).where(YaraRule.id == rule.id)
        ).scalars().first()
        row.is_builtin = True
        db.commit()
    try:
        yara_rule_store.delete_rule(str(rule.id), owner=owner)
    except ValueError:
        return
    raise AssertionError("expected ValueError deleting built-in rule")


def test_delete_unknown_rule_returns_false():
    assert yara_rule_store.delete_rule(str(uuid.uuid4()), owner=_owner("alice")) is False


def test_validate_rule_sets_valid_status():
    owner = _owner("alice")
    rule = yara_rule_store.create_rule(
        name="Val", description="d", author="a", category="trojan",
        namespace="N", version="1.0.0", source=VALID_SOURCE, owner=owner,
    )
    validated = yara_rule_store.validate_rule(str(rule.id), owner=owner)
    assert validated is not None
    assert validated.validation_status == "valid"


def test_validate_rule_invalid_source_sets_compile_error():
    owner = _owner("alice")
    rule = yara_rule_store.create_rule(
        name="BadRule", description="d", author="a", category="trojan",
        namespace="N", version="1.0.0",
        source='rule bad { condition: $a and }', owner=owner,
    )
    validated = yara_rule_store.validate_rule(str(rule.id), owner=owner)
    assert validated is not None
    assert validated.validation_status == "compile_error"
    assert validated.validation_errors is not None


def test_activate_rule_requires_validation():
    owner = _owner("alice")
    admin = _admin()
    rule = yara_rule_store.create_rule(
        name="Act", description="d", author="a", category="trojan",
        namespace="N", version="1.0.0", source=VALID_SOURCE, owner=owner,
    )
    try:
        yara_rule_store.activate_rule(str(rule.id), owner=admin)
    except ValueError:
        return
    raise AssertionError("expected ValueError activating unvalidated rule")


def test_activate_then_deactivate_rule():
    owner = _owner("alice")
    admin = _admin()
    rule = yara_rule_store.create_rule(
        name="Toggle", description="d", author="a", category="trojan",
        namespace="N", version="1.0.0", source=VALID_SOURCE, owner=owner,
    )
    yara_rule_store.validate_rule(str(rule.id), owner=owner)
    activated = yara_rule_store.activate_rule(str(rule.id), owner=admin)
    assert activated.enabled == "enabled"

    active = yara_rule_store.get_active_rules(owner=owner)
    assert any(r.id == rule.id for r in active)

    deactivated = yara_rule_store.deactivate_rule(str(rule.id), owner=admin)
    assert deactivated.enabled == "disabled"
    active_after = yara_rule_store.get_active_rules(owner=owner)
    assert not any(r.id == rule.id for r in active_after)


def test_get_ruleset_created_on_activation():
    owner = _owner("alice")
    admin = _admin()
    rule = yara_rule_store.create_rule(
        name="RS", description="d", author="a", category="trojan",
        namespace="N", version="1.0.0", source=VALID_SOURCE, owner=owner,
    )
    yara_rule_store.validate_rule(str(rule.id), owner=owner)
    yara_rule_store.activate_rule(str(rule.id), owner=admin)

    ruleset = yara_rule_store.get_ruleset()
    assert ruleset is not None
    assert ruleset.manifest_digest is not None
    assert len(ruleset.manifest_digest) == 64

    active = yara_rule_store.get_active_rules(owner=owner)
    assert len(active) == 1
    assert active[0].id == rule.id


def test_link_analysis_to_rule():
    owner = _owner("alice")
    rule = yara_rule_store.create_rule(
        name="Link", description="d", author="a", category="trojan",
        namespace="N", version="1.0.0", source=VALID_SOURCE, owner=owner,
    )
    # Non-existent analysis returns False.
    assert yara_rule_store.link_analysis(
        str(rule.id), f"an-{uuid.uuid4().hex}", owner=owner
    ) is False


def test_test_rule_scans_fixture_files_and_scopes_test_results(
    tmp_path, monkeypatch
):
    owner = _owner("alice")
    other = _owner("bob")
    rule = yara_rule_store.create_rule(
        name="Tst", description="d", author="a", category="trojan",
        namespace="N", version="1.0.0", source=VALID_SOURCE, owner=owner,
    )
    fixture_root = tmp_path / "fixtures"
    fixture_dir = fixture_root / "default"
    fixture_dir.mkdir(parents=True)
    (fixture_dir / "benign.txt").write_text("test payload", encoding="utf-8")
    monkeypatch.setenv("MALGUARD_YARA_FIXTURE_DIR", str(fixture_root))

    class FakeEngine:
        def is_available(self):
            return True

        def compile_rules(self, sources):
            assert sources == {"N": VALID_SOURCE}
            return {"loaded": 1, "errors": []}

        def scan_file(self, file_path, timeout_seconds=30.0, max_matches=100):
            assert Path(file_path).is_file()
            return SimpleNamespace(
                status="completed_with_findings",
                matches=[object()],
                error=None,
            )

    monkeypatch.setattr(
        "malguard.forensics.yara_rules._load_yara_engine",
        lambda: FakeEngine(),
    )
    test = yara_rule_store.test_rule(
        str(rule.id), owner=owner, fixture_id="default"
    )
    assert test is not None
    assert test.fixture_id == "default"
    assert test.files_scanned == 1
    assert test.matches == 1
    assert test.duration_ms >= 0
    assert test.validation_errors is None

    assert yara_rule_store.get_test(str(test.id), owner=owner) is not None
    assert yara_rule_store.get_test(str(test.id), owner=other) is None


def test_test_rule_without_fixture_does_not_create_placeholder(monkeypatch):
    owner = _owner("fixture-owner")
    rule = yara_rule_store.create_rule(
        name="No Fixture", description="d", author="a", category="trojan",
        namespace="N", version="1.0.0", source=VALID_SOURCE, owner=owner,
    )
    monkeypatch.delenv("MALGUARD_YARA_FIXTURE_DIR", raising=False)
    monkeypatch.setattr(settings, "yara_fixture_dir", "")
    with pytest.raises(FileNotFoundError, match="no YARA test was run"):
        yara_rule_store.test_rule(str(rule.id), owner=owner, fixture_id="missing")
