"""Focused tests for the watchlist and alert store.

Covers: entry creation/validation, ownership-scoped reads, built-in protection,
exact indicator matching, alert idempotency, and alert lifecycle.
"""

from __future__ import annotations

import uuid

from malguard.forensics.watchlist_alerts import alert_store, watchlist_store
from malguard.security.access_control import Principal

VALID_SHA256 = "a" * 64
VALID_DOMAIN = "example.com"
VALID_IPV4 = "192.0.2.10"
VALID_URL = "https://example.com/path"


def _owner(username: str) -> Principal:
    return Principal(user_id=str(uuid.uuid4()), username=username, role="analyst")


def test_create_entry_validates_and_normalizes():
    entry = watchlist_store.create_entry(
        indicator_type="sha256",
        original_value=VALID_SHA256,
        normalized_value=VALID_SHA256,
        description="Test hash",
        severity="medium",
        tags=["test"],
        owner=_owner("alice"),
    )
    assert entry.id is not None
    assert entry.indicator_type == "sha256"
    assert entry.normalized_value == VALID_SHA256
    assert entry.severity == "medium"
    assert entry.enabled is True
    assert entry.is_builtin is False


def test_create_entry_unsupported_type_raises():
    try:
        watchlist_store.create_entry(
            indicator_type="not-a-type",
            original_value="x",
            normalized_value="x",
            description="d",
            severity="medium",
            tags=[],
            owner=_owner("alice"),
        )
    except ValueError:
        return
    raise AssertionError("expected ValueError for unsupported indicator type")


def test_create_entry_invalid_severity_raises():
    try:
        watchlist_store.create_entry(
            indicator_type="sha256",
            original_value=VALID_SHA256,
            normalized_value=VALID_SHA256,
            description="d",
            severity="not-a-severity",
            tags=[],
            owner=_owner("alice"),
        )
    except ValueError:
        return
    raise AssertionError("expected ValueError for invalid severity")


def test_get_entry_returns_created_entry():
    owner = _owner("alice")
    entry = watchlist_store.create_entry(
        indicator_type="domain",
        original_value=VALID_DOMAIN,
        normalized_value=VALID_DOMAIN,
        description="Test domain",
        severity="high",
        tags=["c2"],
        owner=owner,
    )
    fetched = watchlist_store.get_entry(str(entry.id), owner=owner)
    assert fetched is not None
    assert fetched.normalized_value == VALID_DOMAIN


def test_get_entry_unknown_id_returns_none():
    assert watchlist_store.get_entry(str(uuid.uuid4()), owner=_owner("alice")) is None


def test_list_entries_ownership_scoped():
    alice = _owner("alice")
    bob = _owner("bob")
    watchlist_store.create_entry(
        indicator_type="sha256", original_value=VALID_SHA256,
        normalized_value=VALID_SHA256, description="A", severity="medium",
        tags=[], owner=alice,
    )
    watchlist_store.create_entry(
        indicator_type="domain", original_value=VALID_DOMAIN,
        normalized_value=VALID_DOMAIN, description="B", severity="high",
        tags=[], owner=bob,
    )

    alice_entries = watchlist_store.list_entries(owner=alice)
    assert len(alice_entries) == 1
    assert alice_entries[0].description == "A"

    bob_entries = watchlist_store.list_entries(owner=bob)
    assert len(bob_entries) == 1
    assert bob_entries[0].description == "B"


def test_list_entries_include_all_for_matching():
    alice = _owner("alice")
    watchlist_store.create_entry(
        indicator_type="ipv4", original_value=VALID_IPV4,
        normalized_value=VALID_IPV4, description="IP", severity="critical",
        tags=[], owner=alice,
    )
    # include_all=True ignores ownership
    all_entries = watchlist_store.list_entries(
        owner=None, indicator_type="ipv4", enabled=True, include_all=True,
    )
    assert len(all_entries) >= 1


def test_update_entry_changes_fields():
    owner = _owner("alice")
    entry = watchlist_store.create_entry(
        indicator_type="sha256", original_value=VALID_SHA256,
        normalized_value=VALID_SHA256, description="Original", severity="low",
        tags=[], owner=owner,
    )
    updated = watchlist_store.update_entry(
        str(entry.id), owner=owner,
        description="Updated", severity="high", tags=["updated"],
    )
    assert updated is not None
    assert updated.description == "Updated"
    assert updated.severity == "high"
    assert updated.tags == ["updated"]


def test_update_entry_unknown_id_returns_none():
    assert watchlist_store.update_entry(str(uuid.uuid4()), owner=_owner("alice")) is None


def test_delete_entry():
    owner = _owner("alice")
    entry = watchlist_store.create_entry(
        indicator_type="url", original_value=VALID_URL,
        normalized_value=VALID_URL, description="URL", severity="medium",
        tags=[], owner=owner,
    )
    assert watchlist_store.delete_entry(str(entry.id), owner=owner) is True
    assert watchlist_store.get_entry(str(entry.id), owner=owner) is None


def test_delete_builtin_entry_raises():
    owner = _owner("alice")
    entry = watchlist_store.create_entry(
        indicator_type="sha256", original_value=VALID_SHA256,
        normalized_value=VALID_SHA256, description="Builtin", severity="high",
        tags=[], owner=owner, is_builtin=True,
    )
    try:
        watchlist_store.delete_entry(str(entry.id), owner=owner)
    except ValueError:
        return
    raise AssertionError("expected ValueError deleting built-in entry")


def test_create_alert_idempotent():
    owner = _owner("alice")
    entry = watchlist_store.create_entry(
        indicator_type="domain", original_value=VALID_DOMAIN,
        normalized_value=VALID_DOMAIN, description="D", severity="high",
        tags=[], owner=owner,
    )
    alert1 = alert_store.create_alert(
        watchlist_entry_id=str(entry.id),
        analysis_id=f"an-{uuid.uuid4().hex}",
        evidence_id=None,
        matched_indicator_type="domain",
        matched_indicator_value=VALID_DOMAIN,
        matched_indicator_defanged="example[.]com",
        severity="high",
        source_engine="ioc_extractor",
    )
    assert alert1 is not None
    assert alert1.status == "new"

    # Same match context returns existing alert (idempotent).
    alert2 = alert_store.create_alert(
        watchlist_entry_id=str(entry.id),
        analysis_id=alert1.analysis_id,
        evidence_id=None,
        matched_indicator_type="domain",
        matched_indicator_value=VALID_DOMAIN,
        matched_indicator_defanged="example[.]com",
        severity="high",
        source_engine="ioc_extractor",
    )
    assert alert2 is not None
    assert str(alert2.id) == str(alert1.id)


def test_acknowledge_alert():
    owner = _owner("alice")
    entry = watchlist_store.create_entry(
        indicator_type="sha256", original_value=VALID_SHA256,
        normalized_value=VALID_SHA256, description="H", severity="medium",
        tags=[], owner=owner,
    )
    alert = alert_store.create_alert(
        watchlist_entry_id=str(entry.id),
        analysis_id=f"an-{uuid.uuid4().hex}",
        evidence_id=None,
        matched_indicator_type="sha256",
        matched_indicator_value=VALID_SHA256,
        matched_indicator_defanged=None,
        severity="medium",
        source_engine="ioc_extractor",
    )
    acked = alert_store.acknowledge_alert(
        str(alert.id), owner=owner, acknowledged_by="alice"
    )
    assert acked is not None
    assert acked.status == "acknowledged"
    assert acked.acknowledged_by == "alice"
    assert acked.acknowledged_at is not None


def test_resolve_alert():
    owner = _owner("alice")
    entry = watchlist_store.create_entry(
        indicator_type="ipv4", original_value=VALID_IPV4,
        normalized_value=VALID_IPV4, description="IP", severity="critical",
        tags=[], owner=owner,
    )
    alert = alert_store.create_alert(
        watchlist_entry_id=str(entry.id),
        analysis_id=f"an-{uuid.uuid4().hex}",
        evidence_id=None,
        matched_indicator_type="ipv4",
        matched_indicator_value=VALID_IPV4,
        matched_indicator_defanged=None,
        severity="critical",
        source_engine="ioc_extractor",
    )
    resolved = alert_store.resolve_alert(str(alert.id), owner=owner)
    assert resolved is not None
    assert resolved.status == "resolved"


def test_dismiss_alert():
    owner = _owner("alice")
    entry = watchlist_store.create_entry(
        indicator_type="domain", original_value=VALID_DOMAIN,
        normalized_value=VALID_DOMAIN, description="D", severity="low",
        tags=[], owner=owner,
    )
    alert = alert_store.create_alert(
        watchlist_entry_id=str(entry.id),
        analysis_id=f"an-{uuid.uuid4().hex}",
        evidence_id=None,
        matched_indicator_type="domain",
        matched_indicator_value=VALID_DOMAIN,
        matched_indicator_defanged=None,
        severity="low",
        source_engine="ioc_extractor",
    )
    dismissed = alert_store.dismiss_alert(str(alert.id), owner=owner)
    assert dismissed is not None
    assert dismissed.status == "dismissed"


def test_list_alerts_filtered():
    owner = _owner("alice")
    entry = watchlist_store.create_entry(
        indicator_type="sha256", original_value=VALID_SHA256,
        normalized_value=VALID_SHA256, description="H", severity="high",
        tags=[], owner=owner,
    )
    alert_store.create_alert(
        watchlist_entry_id=str(entry.id),
        analysis_id=f"an-{uuid.uuid4().hex}",
        evidence_id=None,
        matched_indicator_type="sha256",
        matched_indicator_value=VALID_SHA256,
        matched_indicator_defanged=None,
        severity="high",
        source_engine="ioc_extractor",
    )
    alerts = alert_store.list_alerts(owner=owner, status="new")
    assert len(alerts) == 1
    assert alerts[0].status == "new"

    alerts = alert_store.list_alerts(owner=owner, status="resolved")
    assert len(alerts) == 0
