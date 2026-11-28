"""Persistent watchlist and alerting models.

Phase 6 adds durable watchlist management and alerting so MalGuard can monitor
known threat indicators across incoming analyses. Watchlist entries are
analyst-submitted indicators (hashes, IPs, domains, URLs, YARA rule IDs) that
are matched against IOCs extracted during analysis. Matches produce alerts
that track through a lifecycle: new -> acknowledged -> resolved/dismissed.

Design decisions:

* Watchlist entries are ownership-scoped like analyses: an analyst sees only
  their own entries (plus administrators see all). Built-in/shared entries
  can be added later without schema change via an ``is_builtin`` flag.
* Indicator values are normalized with the existing IOCNormalizer/IOCValidator
  from Phase 3 so matching is exact, never substring-based.
* Alerts are idempotent: a unique constraint on
  (watchlist_entry_id, analysis_id, normalized_value) prevents duplicate
  alerts for the same match context.
* Notification delivery (webhook/email) is isolated from the critical analysis
  path: failures are recorded and never break analysis or alert creation.
* Nothing here stores malware binaries. Indicator values are small strings.
"""

from __future__ import annotations

from datetime import datetime
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "m6w4t6c4l6i5s7t8"
down_revision: Union[str, None] = "y4r4r1n6g7h8"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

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


def upgrade() -> None:
    op.create_table(
        "watchlist_entries",
        sa.Column("indicator_type", sa.String(length=32), nullable=False),
        sa.Column("original_value", sa.Text(), nullable=False),
        sa.Column("normalized_value", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("tags", sa.JSON(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("is_builtin", sa.Boolean(), nullable=False),
        sa.Column("owner_id", sa.Uuid(), nullable=True),
        sa.Column("owner_username", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_watchlist_entries")),
        sa.UniqueConstraint(
            "owner_id",
            "indicator_type",
            "normalized_value",
            name="uq_watchlist_entry_owner_type_value",
        ),
        sa.CheckConstraint(
            "indicator_type IN ('sha256', 'sha1', 'md5', 'ipv4', 'ipv6', 'domain', 'url', 'yara_rule_id')",
            name="watchlist_entry_indicator_type_is_known",
        ),
        sa.CheckConstraint(
            "severity IN ('low', 'medium', 'high', 'critical')",
            name="watchlist_entry_severity_is_known",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id"],
            ["users.id"],
            name=op.f("fk_watchlist_entries_owner_id_users"),
            ondelete="SET NULL",
        ),
    )
    with op.batch_alter_table("watchlist_entries", schema=None) as batch_op:
        batch_op.create_index(
            "ix_watchlist_entries_indicator", ["indicator_type", "normalized_value"], unique=False
        )
        batch_op.create_index(
            "ix_watchlist_entries_enabled", ["enabled"], unique=False
        )
        batch_op.create_index(
            "ix_watchlist_entries_owner", ["owner_id"], unique=False
        )
        batch_op.create_index(
            "ix_watchlist_entries_created", ["created_at"], unique=False
        )

    op.create_table(
        "alerts",
        sa.Column("watchlist_entry_id", sa.Uuid(), nullable=False),
        sa.Column("analysis_id", sa.String(length=64), nullable=False),
        sa.Column("evidence_id", sa.String(length=128), nullable=True),
        sa.Column("matched_indicator_type", sa.String(length=32), nullable=False),
        sa.Column("matched_indicator_value", sa.Text(), nullable=False),
        sa.Column("matched_indicator_defanged", sa.Text(), nullable=True),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("source_engine", sa.String(length=64), nullable=False),
        sa.Column("acknowledged_by", sa.String(length=128), nullable=True),
        sa.Column("acknowledged_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("analyst_notes", sa.Text(), nullable=True),
        sa.Column("match_timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_alerts")),
        sa.UniqueConstraint(
            "watchlist_entry_id",
            "analysis_id",
            "matched_indicator_value",
            name="uq_alert_entry_analysis_value",
        ),
        sa.CheckConstraint(
            "status IN ('new', 'acknowledged', 'resolved', 'dismissed')",
            name="alert_status_is_known",
        ),
        sa.CheckConstraint(
            "severity IN ('low', 'medium', 'high', 'critical')",
            name="alert_severity_is_known",
        ),
        sa.ForeignKeyConstraint(
            ["watchlist_entry_id"],
            ["watchlist_entries.id"],
            name=op.f("fk_alerts_watchlist_entry_id"),
            ondelete="CASCADE",
        ),
    )
    with op.batch_alter_table("alerts", schema=None) as batch_op:
        batch_op.create_index(
            "ix_alerts_status", ["status"], unique=False
        )
        batch_op.create_index(
            "ix_alerts_severity", ["severity"], unique=False
        )
        batch_op.create_index(
            "ix_alerts_analysis", ["analysis_id"], unique=False
        )
        batch_op.create_index(
            "ix_alerts_entry", ["watchlist_entry_id"], unique=False
        )
        batch_op.create_index(
            "ix_alerts_match_timestamp", ["match_timestamp"], unique=False
        )

    op.create_table(
        "notification_deliveries",
        sa.Column("alert_id", sa.Uuid(), nullable=False),
        sa.Column("destination_type", sa.String(length=32), nullable=False),
        sa.Column("destination", sa.String(length=256), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("http_status_code", sa.Integer(), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("attempt_count", sa.Integer(), nullable=False),
        sa.Column("delivered_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("next_retry_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_notification_deliveries")),
        sa.CheckConstraint(
            "destination_type IN ('webhook', 'email')",
            name="notification_destination_type_is_known",
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'delivered', 'failed', 'retrying')",
            name="notification_status_is_known",
        ),
        sa.ForeignKeyConstraint(
            ["alert_id"],
            ["alerts.id"],
            name=op.f("fk_notification_deliveries_alert_id"),
            ondelete="CASCADE",
        ),
    )
    with op.batch_alter_table("notification_deliveries", schema=None) as batch_op:
        batch_op.create_index(
            "ix_notification_deliveries_alert", ["alert_id"], unique=False
        )
        batch_op.create_index(
            "ix_notification_deliveries_status", ["status"], unique=False
        )
        batch_op.create_index(
            "ix_notification_deliveries_next_retry", ["next_retry_at"], unique=False
        )

    op.create_table(
        "notification_configs",
        sa.Column("config_type", sa.String(length=32), nullable=False),
        sa.Column("is_enabled", sa.Boolean(), nullable=False),
        sa.Column("webhook_url", sa.String(length=512), nullable=True),
        sa.Column("smtp_host", sa.String(length=256), nullable=True),
        sa.Column("smtp_port", sa.Integer(), nullable=True),
        sa.Column("smtp_username", sa.String(length=256), nullable=True),
        # smtp_password is intentionally NOT stored here; see
        # notification_config_secrets for credential separation.
        sa.Column("from_address", sa.String(length=256), nullable=True),
        sa.Column("to_addresses", sa.JSON(), nullable=False),
        sa.Column("created_by", sa.String(length=128), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_notification_configs")),
        sa.UniqueConstraint(
            "config_type",
            name="uq_notification_config_type",
        ),
        sa.CheckConstraint(
            "config_type IN ('webhook', 'email')",
            name="notification_config_type_is_known",
        ),
    )

    op.create_table(
        "notification_config_secrets",
        sa.Column("config_id", sa.Uuid(), nullable=False),
        sa.Column("secret_key", sa.String(length=64), nullable=False),
        sa.Column("encrypted_value", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_notification_config_secrets")),
        sa.ForeignKeyConstraint(
            ["config_id"],
            ["notification_configs.id"],
            name=op.f("fk_notification_config_secrets_config_id"),
            ondelete="CASCADE",
        ),
    )


def downgrade() -> None:
    op.drop_table("notification_config_secrets")
    op.drop_table("notification_configs")
    op.drop_table("notification_deliveries")
    op.drop_table("alerts")
    op.drop_table("watchlist_entries")
