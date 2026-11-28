"""Persistent analyst feedback database models.

Phase 7 adds durable analyst feedback so reviewers can confirm or dispute
MalGuard analysis verdicts, record false positives and false negatives, and
build a reliable feedback dataset for future model evaluation.
"""

from __future__ import annotations

import uuid
from typing import Any

import sqlalchemy as sa
from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from malguard.db.base import Base, TimestampMixin, UUIDMixin

FEEDBACK_ASSESSMENTS = (
    "confirmed_correct",
    "false_positive",
    "false_negative",
    "inconclusive",
)

FEEDBACK_CATEGORIES = (
    "confirmed_correct",
    "false_positive",
    "false_negative",
    "inconclusive",
)


class AnalystFeedback(Base, TimestampMixin, UUIDMixin):
    """One analyst review of an analysis result.

    Feedback is a separate, clearly-labelled analyst assessment -- it never
    modifies the original verdict, risk score, or ML prediction. The system
    context at review time (verdict, risk level/score, ML prediction, model
    name/version, route, file type) is snapshotted so it is never affected
    by later model updates.
    """

    __tablename__ = "analyst_feedback"
    __table_args__ = (
        CheckConstraint(
            "assessment IN ('confirmed_correct', 'false_positive', "
            "'false_negative', 'inconclusive')",
            name="feedback_assessment_is_known",
        ),
        CheckConstraint(
            "category IN ('confirmed_correct', 'false_positive', "
            "'false_negative', 'inconclusive')",
            name="feedback_category_is_known",
        ),
        UniqueConstraint(
            "analysis_id",
            "analyst_user_id",
            name="uq_analyst_feedback_analysis_analyst",
        ),
        Index("ix_analyst_feedback_analysis", "analysis_id"),
        Index("ix_analyst_feedback_analyst", "analyst_user_id"),
        Index("ix_analyst_feedback_assessment", "assessment"),
        Index("ix_analyst_feedback_category", "category"),
        Index("ix_analyst_feedback_model", "model_name", "model_version"),
        Index("ix_analyst_feedback_file_type", "file_type"),
        Index("ix_analyst_feedback_created", "created_at"),
    )

    #: Public analysis external_id being reviewed.
    analysis_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("analyses.external_id", ondelete="CASCADE"), nullable=False,
    )
    #: Analyst who submitted the feedback (NULL if user row was removed).
    analyst_user_id: Mapped[str | None] = mapped_column(
        String(64), nullable=True
    )
    #: Denormalised analyst username so ownership checks never need a join.
    analyst_username: Mapped[str] = mapped_column(String(64), nullable=False)
    #: System verdict at review time (snapshotted).
    system_verdict: Mapped[str] = mapped_column(String(32), nullable=False)
    #: System risk level at review time (snapshotted).
    system_risk_level: Mapped[str | None] = mapped_column(String(16), nullable=True)
    #: System risk score at review time (snapshotted).
    system_risk_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    #: Whether the system produced a score at review time (snapshotted).
    system_is_scored: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=sa.false()
    )
    #: ML prediction at review time (snapshotted).
    ml_prediction: Mapped[int | None] = mapped_column(Integer, nullable=True)
    #: ML confidence at review time (snapshotted).
    ml_confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    #: Model name at review time (snapshotted).
    model_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    #: Model version at review time (snapshotted).
    model_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    #: Model route at review time (snapshotted).
    model_route: Mapped[str | None] = mapped_column(String(64), nullable=True)
    #: File type of the analyzed file (snapshotted).
    file_type: Mapped[str] = mapped_column(String(32), nullable=False)
    #: Analyst assessment: confirmed_correct, false_positive, false_negative, inconclusive.
    assessment: Mapped[str] = mapped_column(String(32), nullable=False)
    #: Feedback category (mirrors assessment for query convenience).
    category: Mapped[str] = mapped_column(String(32), nullable=False)
    #: Analyst's reason for the assessment.
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    #: Optional tags for grouping/filtering.
    tags: Mapped[list[str]] = mapped_column(JSON, nullable=False, server_default="[]")
    #: Reviewer confidence, if provided.
    reviewer_confidence: Mapped[str | None] = mapped_column(String(16), nullable=True)

    analysis = relationship("Analysis", back_populates="feedback")


class FeedbackAudit(Base, TimestampMixin, UUIDMixin):
    """Append-only audit trail of analyst feedback changes.

    Preserves review history rather than silently overwriting previous
    revisions.
    """

    __tablename__ = "feedback_audit"
    __table_args__ = (
        CheckConstraint(
            "action IN ('created', 'updated', 'deleted')",
            name="feedback_audit_action_is_known",
        ),
        Index("ix_feedback_audit_feedback_id", "feedback_id"),
        Index("ix_feedback_audit_created", "created_at"),
    )

    #: Feedback record that was changed.
    feedback_id: Mapped[str] = mapped_column(
        String(64), nullable=False
    )
    #: What happened: created, updated, deleted.
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    #: Principal who made the change.
    actor: Mapped[str | None] = mapped_column(String(128), nullable=True)
    #: Previous field values (as JSON), or None for creation.
    previous: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    #: New field values (as JSON), or None for deletion.
    current: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)


__all__ = [
    "AnalystFeedback",
    "FeedbackAudit",
    "FEEDBACK_ASSESSMENTS",
    "FEEDBACK_CATEGORIES",
]
