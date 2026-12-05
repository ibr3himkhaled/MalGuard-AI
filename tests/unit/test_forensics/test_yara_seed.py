"""Shipped YARA heuristics are seeded once and never re-enabled."""

from __future__ import annotations

import pytest
from sqlalchemy import select

from malguard.db.models.yara_rule import YaraRule
from malguard.db.session import session_scope
from malguard.forensics.yara_rules import (
    seed_shipped_yara_rules,
    yara_rule_store,
)
from malguard.security_intelligence.yara.engine import load_yara_engine
from malguard.security_intelligence.yara.rules import MALGUARD_CUSTOM_RULES


def _seeded() -> dict[str, int]:
    if not load_yara_engine.is_available():
        pytest.skip("YARA engine is not installed in this environment")
    return seed_shipped_yara_rules()


def test_seeding_is_idempotent_and_activates_shipped_rules():
    first = _seeded()
    assert first["created"] == len(MALGUARD_CUSTOM_RULES)

    second = _seeded()
    assert second["created"] == 0
    assert second["existing"] == len(MALGUARD_CUSTOM_RULES)

    with session_scope() as db:
        rows = db.execute(select(YaraRule)).scalars().all()
    assert len(rows) == len(MALGUARD_CUSTOM_RULES)
    assert all(row.is_builtin for row in rows)
    assert all(row.enabled == "enabled" for row in rows)
    assert all(row.validation_status == "valid" for row in rows)

    active = yara_rule_store.get_active_rules()
    assert len(active) == len(MALGUARD_CUSTOM_RULES)
    assert len(yara_rule_store.get_rule_manager().list_rules()) == len(
        MALGUARD_CUSTOM_RULES
    )


def test_seeding_never_reenables_an_operator_disabled_rule():
    _seeded()
    with session_scope() as db:
        row = db.execute(select(YaraRule)).scalars().first()
        assert row is not None
        name = row.name
        row.enabled = "disabled"
        db.flush()

    _seeded()

    with session_scope() as db:
        again = db.execute(
            select(YaraRule).where(YaraRule.name == name)
        ).scalars().one()
    assert again.enabled == "disabled"


def test_seeded_rule_is_used_by_the_scanner(tmp_path):
    _seeded()
    from malguard.security_intelligence.yara.scanner import YaraScanner

    sample = tmp_path / "cradle.txt"
    sample.write_bytes(b"URLDownloadToFile http://example.invalid/payload.bin")

    result = YaraScanner(rule_store=yara_rule_store).scan(
        str(sample), analysis_id="seed-scan"
    )

    assert result["result"]["status"] == "completed_with_findings"
    assert result["evidence"], "a matching seeded rule must produce evidence"
