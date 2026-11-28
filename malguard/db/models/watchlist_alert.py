"""Persistent watchlist and alerting database models.

Phase 6 adds durable watchlist management and alerting so MalGuard can monitor
known threat indicators across incoming analyses.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from malguard.db.base import Base, TimestampMixin, UUIDMixin

WATCHLIST_INDICATOR_TYPES = (
    "sha256",
    "sha1",
    "md5",
    "ipv4",
    "ipv6",
    "domain",
    "url",
    "yara_rule_id",
)

WATCHLIST_SEVERITIES = ("low", "medium", "high", "critical")

ALERT_STATUSES = ("new", "acknowledged", "resolved", "dismissed")

NOTIFICATION_DESTINATION_TYPES = ("webhook", "email")

NOTIFICATION_DELIVERY_STATUSES = ("pending", "delivered", "failed", "retrying")


class WatchlistEntry(Base, TimestampMixin, UUIDMixin):
    """One watchlist indicator submitted by an analyst.

    Entries are ownership-scoped: an analyst sees only their own entries
    (plus administrators see all). Built-in entries (shipped with MalGuard)
    are visible to everyone and cannot be deleted by non-admins.
    """

    __tablename__ = "watchlist_entries"
    __table_args__ = (
        CheckConstraint(
            "indicator_type IN ('sha256', 'sha1', 'md5', 'ipv4', 'ipv6', "
            "'domain', 'url', 'yara_rule_id')",
            name="watchlist_entry_indicator_type_is_known",
        ),
        CheckConstraint(
            "severity IN ('low', 'medium', 'high', 'critical')",
            name="watchlist_entry_severity_is_known",
        ),
        UniqueConstraint(
            "owner_id",
            "indicator_type",
            "normalized_value",
            name="uq_watchlist_entry_owner_type_value",
        ),
        Index(
            "ix_watchlist_entries_indicator",
            "indicator_type",
            "normalized_value",
        ),
        Index("ix_watchlist_entries_enabled", "enabled"),
        Index("ix_watchlist_entries_owner", "owner_id"),
        Index("ix_watchlist_entries_created", "created_at"),
    )

    #: Indicator type: sha256, sha1, md5, ipv4, ipv6, domain, url, yara_rule_id.
    indicator_type: Mapped[str] = mapped_column(String(32), nullable=False)
    #: Value exactly as entered by the analyst (preserved for provenance).
    original_value: Mapped[str] = mapped_column(Text, nullable=False)
    #: Normalized canonical form used for matching (e.g. lowercased domain,
    #: normalized IP, lowercase hex hash).
    normalized_value: Mapped[str] = mapped_column(Text, nullable=False)
    #: Analyst description or notes.
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    #: Entry severity/priority.
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    #: Tags or category for grouping/filtering.
    tags: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=[])
    #: Whether the entry is currently active for matching.
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    #: Whether this is a built-in entry (shipped with MalGuard).
    is_builtin: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    #: Owning user (UUID), or NULL for built-in entries visible to all.
    owner_id: Mapped[str | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    #: Denormalised owner username so ownership checks never need a join.
    owner_username: Mapped[str | None] = mapped_column(String(64), nullable=True)

    alerts = relationship(
        "Alert",
        back_populates="watchlist_entry",
        cascade="all, delete-orphan",
        order_by="Alert.match_timestamp.desc()",
    )


class Alert(Base, TimestampMixin, UUIDMixin):
    """One alert: a watchlist entry matched an IOC in an analysis.

    Alerts are idempotent: a unique constraint on
    (watchlist_entry_id, analysis_id, matched_indicator_value) prevents
    duplicate alerts for the same match context.
    """

    __tablename__ = "alerts"
    __table_args__ = (
        CheckConstraint(
            "status IN ('new', 'acknowledged', 'resolved', 'dismissed')",
            name="alert_status_is_known",
        ),
        CheckConstraint(
            "severity IN ('low', 'medium', 'high', 'critical')",
            name="alert_severity_is_known",
        ),
        UniqueConstraint(
            "watchlist_entry_id",
            "analysis_id",
            "matched_indicator_value",
            name="uq_alert_entry_analysis_value",
        ),
        Index("ix_alerts_status", "status"),
        Index("ix_alerts_severity", "severity"),
        Index("ix_alerts_analysis", "analysis_id"),
        Index("ix_alerts_entry", "watchlist_entry_id"),
        Index("ix_alerts_match_timestamp", "match_timestamp"),
    )

    #: Watchlist entry that was matched.
    watchlist_entry_id: Mapped[str] = mapped_column(
        ForeignKey("watchlist_entries.id", ondelete="CASCADE"), nullable=False
    )
    #: Source analysis external_id where the match was found.
    analysis_id: Mapped[str] = mapped_column(String(64), nullable=False)
    #: Related evidence record id, when available.
    evidence_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    #: Indicator type that matched.
    matched_indicator_type: Mapped[str] = mapped_column(String(32), nullable=False)
    #: Matched indicator value (normalized form).
    matched_indicator_value: Mapped[str] = mapped_column(Text, nullable=False)
    #: Defanged/safe form for UI display.
    matched_indicator_defanged: Mapped[str | None] = mapped_column(Text, nullable=True)
    #: Alert severity (inherited from watchlist entry or overridden).
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    #: Alert lifecycle status.
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    #: Engine that produced the match (ioc_extractor, yara, misp, ...).
    source_engine: Mapped[str] = mapped_column(String(64), nullable=False)
    #: Principal who acknowledged the alert.
    acknowledged_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    #: When the alert was acknowledged.
    acknowledged_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    #: Optional analyst notes.
    analyst_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    #: When the match was detected.
    match_timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )

    watchlist_entry = relationship("WatchlistEntry", back_populates="alerts")
    deliveries = relationship(
        "NotificationDelivery",
        back_populates="alert",
        cascade="all, delete-orphan",
        order_by="NotificationDelivery.created_at.desc()",
    )


class NotificationDelivery(Base, TimestampMixin, UUIDMixin):
    """One notification delivery attempt for an alert.

    Delivery status is tracked so failures are visible and retries can be
    bounded. Notification failures never break analysis or alert creation.
    """

    __tablename__ = "notification_deliveries"
    __table_args__ = (
        CheckConstraint(
            "destination_type IN ('webhook', 'email')",
            name="notification_destination_type_is_known",
        ),
        CheckConstraint(
            "status IN ('pending', 'delivered', 'failed', 'retrying')",
            name="notification_status_is_known",
        ),
        Index("ix_notification_deliveries_alert", "alert_id"),
        Index("ix_notification_deliveries_status", "status"),
        Index("ix_notification_deliveries_next_retry", "next_retry_at"),
    )

    alert_id: Mapped[str] = mapped_column(
        ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False
    )
    destination_type: Mapped[str] = mapped_column(String(32), nullable=False)
    #: Defanged destination (URL without credentials, email with masked local).
    destination: Mapped[str | None] = mapped_column(String(256), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    http_status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    delivered_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    next_retry_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    alert = relationship("Alert", back_populates="deliveries")


class NotificationConfig(Base, TimestampMixin, UUIDMixin):
    """Notification channel configuration (webhook URL, SMTP settings).

    Secrets (SMTP password, webhook secret) are stored separately in
    NotificationConfigSecret and never returned by the API.
    """

    __tablename__ = "notification_configs"
    __table_args__ = (
        CheckConstraint(
            "config_type IN ('webhook', 'email')",
            name="notification_config_type_is_known",
        ),
        UniqueConstraint(
            "config_type",
            name="uq_notification_config_type",
        ),
    )

    config_type: Mapped[str] = mapped_column(String(32), nullable=False)
    is_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    webhook_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    smtp_host: Mapped[str | None] = mapped_column(String(256), nullable=True)
    smtp_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    smtp_username: Mapped[str | None] = mapped_column(String(256), nullable=True)
    from_address: Mapped[str | None] = mapped_column(String(256), nullable=True)
    to_addresses: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=[])
    created_by: Mapped[str | None] = mapped_column(String(128), nullable=True)

    secrets = relationship(
        "NotificationConfigSecret",
        back_populates="config",
        cascade="all, delete-orphan",
    )


class NotificationConfigSecret(Base, TimestampMixin, UUIDMixin):
    """Encrypted secret value for a notification config (SMTP password, etc.).

    Kept in a separate table so the config row can be serialized without
    leaking credentials.
    """

    __tablename__ = "notification_config_secrets"
    __table_args__ = (
        ForeignKeyConstraint(
            ["config_id"],
            ["notification_configs.id"],
            name="fk_notification_config_secrets_config_id",
            ondelete="CASCADE",
        ),
    )

    config_id: Mapped[str] = mapped_column(
        ForeignKey("notification_configs.id", ondelete="CASCADE"), nullable=False
    )
    secret_key: Mapped[str] = mapped_column(String(64), nullable=False)
    encrypted_value: Mapped[str] = mapped_column(Text, nullable=False)

    config = relationship("NotificationConfig", back_populates="secrets")


__all__ = [
    "WatchlistEntry",
    "Alert",
    "NotificationDelivery",
    "NotificationConfig",
    "NotificationConfigSecret",
    "WATCHLIST_INDICATOR_TYPES",
    "WATCHLIST_SEVERITIES",
    "ALERT_STATUSES",
    "NOTIFICATION_DESTINATION_TYPES",
    "NOTIFICATION_DELIVERY_STATUSES",
]
