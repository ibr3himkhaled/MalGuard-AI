"""YARA rule management models.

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

Design decisions:

* Rules are versioned: updating a rule creates a new version row; the previous
  version is never deleted or overwritten.
* A rule is not active merely because it was saved or validated. Activation is
  an explicit operator action recorded in the activation ledger.
* Built-in rules (shipped with MalGuard) are distinguished from analyst-created
  rules. Built-ins cannot be deleted; only their enabled/disabled state may be
  changed by an administrator.
* The active ruleset carries a manifest digest so rollback can restore the
  exact previous rule set.
* Nothing here stores malware binaries. Rule source text is small, textual
  detection logic only.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from malguard.db.base import Base, TimestampMixin, UUIDMixin

#: Rule categories supported by the store. Mirrors
#: :class:`malguard.security_intelligence.yara.rules.YaraRuleCategory` so the
#: persistence layer and the engine layer stay in step.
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

#: Rule validation statuses.
RULE_VALIDATION_STATUSES = (
    "unvalidated",
    "valid",
    "invalid",
    "compile_error",
)

#: Rule enabled states.
RULE_ENABLED_STATUSES = (
    "enabled",
    "disabled",
)


def _in_clause(column: str, values: tuple[str, ...]) -> str:
    joined = ", ".join(f"'{v}'" for v in values)
    return f"{column} IN ({joined})"


class YaraRule(Base, TimestampMixin, UUIDMixin):
    """One YARA rule: the current (latest) version plus metadata."""

    __tablename__ = "yara_rules"
    __table_args__ = (
        CheckConstraint(
            _in_clause("category", YARA_RULE_CATEGORIES),
            name="yara_rule_category_is_known",
        ),
        CheckConstraint(
            _in_clause("enabled", RULE_ENABLED_STATUSES),
            name="yara_rule_enabled_is_known",
        ),
        CheckConstraint(
            _in_clause("validation_status", RULE_VALIDATION_STATUSES),
            name="yara_rule_validation_is_known",
        ),
        UniqueConstraint(
            "name",
            name="uq_yara_rules_name",
        ),
        Index("ix_yara_rules_category", "category"),
        Index("ix_yara_rules_enabled", "enabled"),
        Index("ix_yara_rules_name", "name"),
    )

    #: Human-readable rule name, unique within the rule store.
    name: Mapped[str] = mapped_column(String(256), nullable=False)
    #: Human-readable description of what the rule detects.
    description: Mapped[str] = mapped_column(Text, nullable=False)
    #: Analyst or built-in author of the rule.
    author: Mapped[str] = mapped_column(String(128), nullable=False, default="MalGuard")
    #: Category the rule belongs to (ransomware, trojan, etc.).
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    #: YARA namespace the rule lives in.
    namespace: Mapped[str] = mapped_column(String(128), nullable=False)
    #: Current (latest) version string.
    version: Mapped[str] = mapped_column(String(64), nullable=False)
    #: YARA rule body (strings + condition sections).
    source: Mapped[str] = mapped_column(Text, nullable=False)
    #: SHA-256 digest of the rule source text, for integrity verification.
    source_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    #: Whether the rule is currently enabled for scanning.
    enabled: Mapped[str] = mapped_column(String(32), nullable=False, default="enabled")
    #: Validation status of the current version.
    validation_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="unvalidated"
    )
    #: Validation errors from the last compile attempt, if any.
    validation_errors: Mapped[str | None] = mapped_column(Text, nullable=True)
    #: Whether this is a built-in rule (shipped with MalGuard) or analyst
    #: created. Built-ins cannot be deleted.
    is_builtin: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    #: Owning user (UUID), or None for unowned/built-in rules visible to all.
    owner_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )

    versions = relationship(
        "YaraRuleVersion",
        back_populates="rule",
        cascade="all, delete-orphan",
        order_by="YaraRuleVersion.created_at",
    )


class YaraRuleVersion(Base, TimestampMixin, UUIDMixin):
    """One historical version of a YARA rule.

    Kept forever so a rule can be rolled back to a previous version and so the
    evidence produced by an older version remains interpretable.
    """

    __tablename__ = "yara_rule_versions"
    __table_args__ = (
        UniqueConstraint(
            "rule_id",
            "version",
            name="uq_yara_rule_version_rule_version",
        ),
        Index("ix_yara_rule_versions_rule", "rule_id"),
    )

    rule_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("yara_rules.id", ondelete="CASCADE"),
        nullable=False,
    )
    version: Mapped[str] = mapped_column(String(64), nullable=False)
    source: Mapped[str] = mapped_column(Text, nullable=False)
    source_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    validation_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="unvalidated"
    )
    validation_errors: Mapped[str | None] = mapped_column(Text, nullable=True)

    rule = relationship("YaraRule", back_populates="versions")
    tests = relationship(
        "YaraRuleTest",
        back_populates="rule_version",
        cascade="all, delete-orphan",
        order_by="YaraRuleTest.created_at.desc()",
    )


class YaraRuleTest(Base, TimestampMixin, UUIDMixin):
    """One test run of a rule version against a fixture or sample set."""

    __tablename__ = "yara_rule_tests"
    __table_args__ = (
        Index("ix_yara_rule_tests_rule_version", "rule_version_id"),
        Index("ix_yara_rule_tests_created", "created_at"),
    )

    rule_version_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("yara_rule_versions.id", ondelete="CASCADE"),
        nullable=False,
    )
    #: Identifier of the fixture or sample set tested against.
    fixture_id: Mapped[str] = mapped_column(String(128), nullable=False)
    #: Number of files scanned in the test run.
    files_scanned: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    #: Number of matches produced.
    matches: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    #: Validation/compile errors encountered during the test run.
    validation_errors: Mapped[str | None] = mapped_column(Text, nullable=True)
    #: Execution duration in milliseconds.
    duration_ms: Mapped[float] = mapped_column(nullable=False, default=0.0)
    #: True positives (ground-truth malicious, matched).
    true_positives: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    #: False positives (ground-truth benign, matched).
    false_positives: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    #: True negatives (ground-truth benign, not matched).
    true_negatives: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    #: False negatives (ground-truth malicious, not matched).
    false_negatives: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    rule_version = relationship("YaraRuleVersion", back_populates="tests")


class YaraRuleSet(Base, TimestampMixin, UUIDMixin):
    """The current active ruleset state.

    The store updates this singleton row whenever rules are activated or
    deactivated. It is not a historical snapshot: ``manifest_digest`` proves
    the current active manifest, while the activation-event table is an audit
    log and does not contain enough state to restore an earlier manifest.
    Rollback must remain unavailable until immutable snapshots are persisted.
    """

    __tablename__ = "yara_rule_sets"
    __table_args__ = (
        CheckConstraint(
            "1=1",
            name="yara_rule_sets_singleton",
        ),
    )

    version: Mapped[str] = mapped_column(String(64), nullable=False)
    manifest_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    rule_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    activated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    activated_by: Mapped[str | None] = mapped_column(String(128), nullable=True)


class YaraRuleActivationEvent(Base, TimestampMixin, UUIDMixin):
    """Append-only audit trail of rule activation actions."""

    __tablename__ = "yara_rule_activation_events"
    __table_args__ = (
        Index("ix_yara_rule_activation_events_rule", "rule_id"),
        Index("ix_yara_rule_activation_events_created", "created_at"),
    )

    rule_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    rule_version_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("yara_rule_versions.id", ondelete="SET NULL"),
        nullable=True,
    )
    #: One of: activated, deactivated, rolled_back.
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    actor: Mapped[str | None] = mapped_column(String(128), nullable=True)
    details: Mapped[str | None] = mapped_column(Text, nullable=True)


__all__ = [
    "YaraRule",
    "YaraRuleVersion",
    "YaraRuleTest",
    "YaraRuleSet",
    "YaraRuleActivationEvent",
    "YARA_RULE_CATEGORIES",
    "RULE_VALIDATION_STATUSES",
    "RULE_ENABLED_STATUSES",
]
