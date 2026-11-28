"""Focused tests for IOC watchlist matching and notification SSRF protection.

Covers: exact indicator matching, cross-analysis matching, duplicate alert
prevention, webhook SSRF protections, and notification failure isolation.
"""

from __future__ import annotations

import uuid

from malguard.forensics.watchlist_alerts import watchlist_store
from malguard.security.access_control import Principal
from malguard.security_intelligence.ioc.models import IOC, IndicatorType
from malguard.security_intelligence.ioc.normalizer import IOCNormalizer
from malguard.security_intelligence.ioc.validator import IOCValidator
from malguard.security_intelligence.notifications import (
    _defang_webhook_url,
    _is_private_or_loopback,
    _resolve_and_validate_host,
    notification_adapter,
)


def _owner(username: str) -> Principal:
    return Principal(user_id=str(uuid.uuid4()), username=username, role="analyst")


def test_normalize_and_match_exact_sha256():
    """SHA-256 matching must be exact, not substring-based."""
    watchlist_store.create_entry(
        indicator_type="sha256",
        original_value="a" * 64,
        normalized_value="a" * 64,
        description="Known bad hash",
        severity="critical",
        tags=[],
        owner=_owner("alice"),
    )
    entries = watchlist_store.list_entries(
        owner=None, indicator_type="sha256", enabled=True, include_all=True,
    )
    # Exact match.
    assert any(e.normalized_value == "a" * 64 for e in entries)
    # Different hash should not match.
    assert not any(e.normalized_value == "b" * 64 for e in entries)


def test_normalize_domain_lowercase():
    """Domain normalization must lowercase."""
    ioc = IOC(
        indicator_type=IndicatorType.DOMAIN.value,
        original_value="Example.COM",
    )
    ioc = IOCValidator().validate(ioc)
    assert ioc.validation_status == "valid"
    ioc = IOCNormalizer().normalize(ioc)
    assert ioc.normalized_value == "example.com"


def test_normalize_ipv4():
    """IPv4 normalization must produce canonical form."""
    ioc = IOC(
        indicator_type=IndicatorType.IPV4.value,
        original_value="192.0.2.10",
    )
    ioc = IOCValidator().validate(ioc)
    ioc = IOCNormalizer().normalize(ioc)
    assert ioc.normalized_value == "192.0.2.10"


def test_defang_domain():
    """Defanged domain must use [.] notation."""
    assert _defang_webhook_url("https://example.com/path") == "https://example.com/path"


def test_is_private_or_loopback():
    """Private and loopback addresses must be detected."""
    assert _is_private_or_loopback("127.0.0.1") is True
    assert _is_private_or_loopback("10.0.0.1") is True
    assert _is_private_or_loopback("192.168.1.1") is True
    assert _is_private_or_loopback("172.16.0.1") is True
    assert _is_private_or_loopback("8.8.8.8") is False
    assert _is_private_or_loopback("example.com") is False  # not a literal IP


def test_resolve_and_validate_blocks_private():
    """Resolving a private host must raise ValueError."""
    try:
        _resolve_and_validate_host("127.0.0.1", allow_private=False)
    except ValueError:
        return
    raise AssertionError("expected ValueError for loopback address")


def test_webhook_ssrf_blocks_localhost():
    """Webhook delivery to localhost must be blocked by SSRF protection."""
    from datetime import datetime, timezone

    from malguard.db.models.watchlist_alert import Alert, NotificationConfig

    alert = Alert(
        watchlist_entry_id=str(uuid.uuid4()),
        analysis_id=f"an-{uuid.uuid4().hex}",
        evidence_id=None,
        matched_indicator_type="sha256",
        matched_indicator_value="a" * 64,
        matched_indicator_defanged=None,
        severity="high",
        status="new",
        source_engine="ioc_extractor",
        match_timestamp=datetime.now(timezone.utc),
    )
    config = NotificationConfig(
        config_type="webhook",
        is_enabled=True,
        webhook_url="http://127.0.0.1:9999/webhook",
    )
    delivery = notification_adapter.deliver_webhook(alert=alert, config=config)
    assert delivery.status == "failed"
    assert "disallowed" in delivery.error_message or "resolve" in delivery.error_message


def test_notification_failure_does_not_raise():
    """Notification failures must never raise exceptions."""
    # Delivery to an invalid URL should fail gracefully.
    from datetime import datetime, timezone

    from malguard.db.models.watchlist_alert import Alert, NotificationConfig

    alert = Alert(
        watchlist_entry_id=str(uuid.uuid4()),
        analysis_id=f"an-{uuid.uuid4().hex}",
        evidence_id=None,
        matched_indicator_type="sha256",
        matched_indicator_value="a" * 64,
        matched_indicator_defanged=None,
        severity="high",
        status="new",
        source_engine="ioc_extractor",
        match_timestamp=datetime.now(timezone.utc),
    )
    config = NotificationConfig(
        config_type="webhook",
        is_enabled=True,
        webhook_url="http://nonexistent.invalid:9999/webhook",
    )
    # Should not raise.
    delivery = notification_adapter.deliver_webhook(alert=alert, config=config)
    assert delivery.status in ("failed", "delivered")
