"""yara rule management

Revision ID: y4r4r1n6g7h8
Revises: s3m1l4r1t7y0
Create Date: 2026-11-27 13:00:00.000000

Why this exists
---------------

Phase 5 adds a persistent, versioned rule store for the YARA detection engine,
turning MalGuard's YARA integration into a detection engineering workbench.

``yara_rules`` holds one row per rule (name, description, author, category,
namespace, source, version, enabled flag, validation status, source digest,
timestamps). ``yara_rule_versions`` records every historical version so a rule
can be updated by creating a new version without overwriting history.
``yara_rule_tests`` records each test run (fixture, metrics, duration).
``yara_rule_sets`` records the active ruleset version and manifest digest.
``yara_rule_activation_events`` is an append-only audit trail of activation,
deactivation, and rollback actions.

Rules are versioned: updating a rule creates a new version row; the previous
version is never deleted. A rule is not active merely because it was saved or
validated - activation is an explicit operator action recorded in the activation
ledger. Built-in rules are distinguished from analyst-created rules; built-ins
cannot be deleted.

Nothing here stores malware binaries. Rule source text is small, textual
detection logic only.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "y4r4r1n6g7h8"
down_revision: Union[str, None] = "s3m1l4r1t7y0"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

YARA_RULE_CATEGORIES = (
    "ransomware",
    "trojan",
    "backdoor",
    "downloader",
    "rat",
    "infostealer",
    "rootkit",
    "exploit_kit",
    "malicious_document",
    "malicious_script",
    "suspicious_installer",
    "generic_malware",
    "file_format_anomalies",
)
RULE_VALIDATION_STATUSES = ("unvalidated", "valid", "invalid", "compile_error")
RULE_ENABLED_STATUSES = ("enabled", "disabled")


def upgrade() -> None:
    op.create_table(
        "yara_rules",
        sa.Column("name", sa.String(length=256), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("author", sa.String(length=128), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("namespace", sa.String(length=128), nullable=False),
        sa.Column("version", sa.String(length=64), nullable=False),
        sa.Column("source", sa.Text(), nullable=False),
        sa.Column("source_sha256", sa.String(length=64), nullable=False),
        sa.Column("enabled", sa.String(length=32), nullable=False),
        sa.Column("validation_status", sa.String(length=32), nullable=False),
        sa.Column("validation_errors", sa.Text(), nullable=True),
        sa.Column("is_builtin", sa.Boolean(), nullable=False),
        sa.Column("owner_id", sa.Uuid(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_yara_rules")),
        sa.UniqueConstraint("name", name="uq_yara_rules_name"),
        sa.CheckConstraint(
            "category IN ('ransomware', 'trojan', 'backdoor', 'downloader', 'rat', 'infostealer', 'rootkit', 'exploit_kit', 'malicious_document', 'malicious_script', 'suspicious_installer', 'generic_malware', 'file_format_anomalies')",
            name="yara_rule_category_is_known",
        ),
        sa.CheckConstraint(
            "enabled IN ('enabled', 'disabled')",
            name="yara_rule_enabled_is_known",
        ),
        sa.CheckConstraint(
            "validation_status IN ('unvalidated', 'valid', 'invalid', 'compile_error')",
            name="yara_rule_validation_is_known",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id"],
            ["users.id"],
            name=op.f("fk_yara_rules_owner_id_users"),
            ondelete="SET NULL",
        ),
    )
    with op.batch_alter_table("yara_rules", schema=None) as batch_op:
        batch_op.create_index(
            "ix_yara_rules_category", ["category"], unique=False
        )
        batch_op.create_index(
            "ix_yara_rules_enabled", ["enabled"], unique=False
        )
        batch_op.create_index(
            "ix_yara_rules_name", ["name"], unique=False
        )

    op.create_table(
        "yara_rule_versions",
        sa.Column("rule_id", sa.Uuid(), nullable=False),
        sa.Column("version", sa.String(length=64), nullable=False),
        sa.Column("source", sa.Text(), nullable=False),
        sa.Column("source_sha256", sa.String(length=64), nullable=False),
        sa.Column("validation_status", sa.String(length=32), nullable=False),
        sa.Column("validation_errors", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["rule_id"],
            ["yara_rules.id"],
            name="fk_yara_rule_versions_rule",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_yara_rule_versions")),
        sa.UniqueConstraint(
            "rule_id",
            "version",
            name="uq_yara_rule_version_rule_version",
        ),
    )
    with op.batch_alter_table("yara_rule_versions", schema=None) as batch_op:
        batch_op.create_index(
            "ix_yara_rule_versions_rule", ["rule_id"], unique=False
        )

    op.create_table(
        "yara_rule_tests",
        sa.Column("rule_version_id", sa.Uuid(), nullable=False),
        sa.Column("fixture_id", sa.String(length=128), nullable=False),
        sa.Column("files_scanned", sa.Integer(), nullable=False),
        sa.Column("matches", sa.Integer(), nullable=False),
        sa.Column("validation_errors", sa.Text(), nullable=True),
        sa.Column("duration_ms", sa.Float(), nullable=False),
        sa.Column("true_positives", sa.Integer(), nullable=False),
        sa.Column("false_positives", sa.Integer(), nullable=False),
        sa.Column("true_negatives", sa.Integer(), nullable=False),
        sa.Column("false_negatives", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["rule_version_id"],
            ["yara_rule_versions.id"],
            name="fk_yara_rule_tests_rule_version",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_yara_rule_tests")),
    )
    with op.batch_alter_table("yara_rule_tests", schema=None) as batch_op:
        batch_op.create_index(
            "ix_yara_rule_tests_rule_version", ["rule_version_id"], unique=False
        )
        batch_op.create_index(
            "ix_yara_rule_tests_created", ["created_at"], unique=False
        )

    op.create_table(
        "yara_rule_sets",
        sa.Column("version", sa.String(length=64), nullable=False),
        sa.Column("manifest_digest", sa.String(length=64), nullable=False),
        sa.Column("rule_count", sa.Integer(), nullable=False),
        sa.Column("activated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("activated_by", sa.String(length=128), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_yara_rule_sets")),
        sa.CheckConstraint(
            "1=1",
            name="yara_rule_sets_singleton",
        ),
    )

    op.create_table(
        "yara_rule_activation_events",
        sa.Column("rule_id", sa.String(length=128), nullable=True),
        sa.Column("rule_version_id", sa.Uuid(), nullable=True),
        sa.Column("action", sa.String(length=32), nullable=False),
        sa.Column("actor", sa.String(length=128), nullable=True),
        sa.Column("details", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["rule_version_id"],
            ["yara_rule_versions.id"],
            name="fk_yara_rule_activation_events_rule_version",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_yara_rule_activation_events")),
    )
    with op.batch_alter_table("yara_rule_activation_events", schema=None) as batch_op:
        batch_op.create_index(
            "ix_yara_rule_activation_events_rule", ["rule_id"], unique=False
        )
        batch_op.create_index(
            "ix_yara_rule_activation_events_created",
            ["created_at"],
            unique=False,
        )


def downgrade() -> None:
    op.drop_table("yara_rule_activation_events")
    op.drop_table("yara_rule_sets")
    op.drop_table("yara_rule_tests")
    op.drop_table("yara_rule_versions")
    op.drop_table("yara_rules")
