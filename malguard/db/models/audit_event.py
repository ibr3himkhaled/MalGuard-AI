"""Append-only audit trail.

Exists because M5 gave the application real accounts and roles, and at that
point "who did this" stopped being answerable from the request log alone. Rows
are never updated in place; a correction is a new row.

Deliberately *not* a security log of secrets: no passwords, no tokens, no
feature values, no file contents. The ``detail`` column holds small structural
facts about an action (which id, which transition), and is length-capped in the
repository layer so a caller cannot use it as free storage.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Index, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from malguard.db.base import Base, TimestampMixin, UUIDMixin, utcnow

#: Coarse action vocabulary. Kept small on purpose: a free-form action string
#: turns an audit log into an unstructured log.
AUDIT_ACTIONS = (
    "auth.login",
    "auth.login_failed",
    "auth.logout",
    "auth.password_changed",
    "token.created",
    "token.revoked",
    "yara.rule_activated",
    "yara.rule_deactivated",
    "yara.ruleset_rolled_back",
    "model.activated",
    "admin.security_policy_changed",
    "analysis.created",
    "analysis.status_changed",
    "analysis.read",
    "report.generated",
    "feature_vector.stored",
    "admin.user_created",
    "admin.user_disabled",
    "legacy.import",
    "legacy.rollback",
    "rescan.job_created",
    "rescan.job_cancelled",
    "rescan.schedule_upserted",
    "retention.cleaned",
)

#: Cap on ``detail``, enforced by the repository. 4 KiB is ample for structured
#: facts and too small for a payload.
DETAIL_MAX_CHARS = 4096


class AuditEvent(Base, TimestampMixin, UUIDMixin):
    __tablename__ = "audit_events"
    __table_args__ = (
        Index("ix_audit_events_occurred", "occurred_at"),
        Index("ix_audit_events_actor_occurred", "actor_id", "occurred_at"),
        Index("ix_audit_events_subject", "subject_type", "subject_id"),
    )

    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    action: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    outcome: Mapped[str] = mapped_column(String(16), nullable=False, default="ok")

    #: NULL for an anonymous or system action, which is a real state rather than
    #: a missing value.
    actor_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    actor_username: Mapped[str | None] = mapped_column(String(64), nullable=True)
    subject_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    subject_id: Mapped[str | None] = mapped_column(String(128), nullable=True)

    detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    #: Correlates the rows of one request without storing the client address,
    #: which is personal data with its own retention question.
    request_id: Mapped[str | None] = mapped_column(String(64), nullable=True)

    actor = relationship("User", back_populates="audit_events")

    def __repr__(self) -> str:  # pragma: no cover - diagnostics only
        return f"<AuditEvent {self.action} {self.outcome} at={self.occurred_at!r}>"
