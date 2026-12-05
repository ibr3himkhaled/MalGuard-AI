"""Investigation case models: the durable record of one forensic investigation.

M7 made the database the durable source of truth for Security Intelligence
evidence. Investigation cases extend that same principle: a case, the analyses
linked to it, the analyst notes on it, and the timeline events recorded for it
all live in the database so they survive restarts and are owned like analyses.

Design decisions:

* A case is owned (like an analysis) and may not be read, linked to, or
  exported by another user's principal. Ownership flows through ``owner_id``
  with ``owner_username`` mirrored for audit history.
* Case statuses are constrained to ``open``, ``in_progress`` and ``closed`` so
  the UI can render a status pill without inventing states.
* Analyses are linked through an association table with a unique constraint, so
  the same analysis cannot be added to the same case twice. Removing the link
  never deletes the underlying analysis.
* Timeline events are recorded as they happen (case created, analysis linked,
  note added, status changed, evidence exported). They are not reconstructed
  for periods before this table existed, so no historical event is invented.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from malguard.db.base import Base, TimestampMixin, UUIDMixin

#: Statuses an investigation case may hold. ``closed`` is terminal in the sense
#: that no new evidence or analyses are expected, but it can be reopened.
CASE_STATUSES = ("open", "in_progress", "closed")


def _in_clause(column: str, values: tuple[str, ...]) -> str:
    joined = ", ".join(f"'{v}'" for v in values)
    return f"{column} IN ({joined})"


class InvestigationCase(Base, TimestampMixin, UUIDMixin):
    """One investigation case: a container for linked analyses and evidence."""

    __tablename__ = "investigation_cases"
    __table_args__ = (
        CheckConstraint(
            _in_clause("status", CASE_STATUSES), name="case_status_is_known"
        ),
        Index("ix_cases_owner_created", "owner_id", "created_at"),
        Index("ix_cases_status_created", "status", "created_at"),
        Index(
            "ix_investigation_cases_case_number",
            "case_number",
            unique=True,
        ),
    )

    #: Human-readable, sortable case identifier, e.g. ``CASE-20261127-0001``.
    case_number: Mapped[str] = mapped_column(
        String(32), nullable=False
    )
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=True, default="")
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="open"
    )
    #: NULL for a case with no signed-in owner. Authentication still applies;
    #: ownership is an extra authorisation axis.
    owner_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    #: Denormalised so ownership checks never need a join, and survive user
    #: deletion.
    owner_username: Mapped[str | None] = mapped_column(String(64), nullable=True)
    #: Set when the case is moved to ``closed``; NULL while open.
    closed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    analyses = relationship(
        "CaseAnalysisLink",
        back_populates="case",
        cascade="all, delete-orphan",
        order_by="CaseAnalysisLink.created_at",
    )
    notes = relationship(
        "CaseNote",
        back_populates="case",
        cascade="all, delete-orphan",
        order_by="CaseNote.created_at",
    )
    timeline_events = relationship(
        "CaseTimelineEvent",
        back_populates="case",
        cascade="all, delete-orphan",
        order_by="CaseTimelineEvent.created_at",
    )


class CaseAnalysisLink(Base, TimestampMixin, UUIDMixin):
    """One analysis associated with one case.

    The link records the association only; the analysis row itself is owned by
    ``analyses`` and is never deleted or modified by case operations.
    """

    __tablename__ = "case_analyses"
    __table_args__ = (
        UniqueConstraint(
            "case_id",
            "analysis_id",
            name="uq_case_analysis",
        ),
        Index("ix_case_analyses_analysis", "analysis_id"),
    )

    case_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("investigation_cases.id", ondelete="CASCADE"),
        nullable=False,
    )
    #: References ``analyses.external_id`` (the public analysis id), not the
    #: surrogate ``analyses.id``, so callers use the same id the API returns.
    #: No FK is declared: analysis deletion does not remove case links, so
    #: existing databases may hold orphan ids and enforcing one needs a data
    #: audit plus a migration before it can be added safely.
    analysis_id: Mapped[str] = mapped_column(String(64), nullable=False)

    case = relationship("InvestigationCase", back_populates="analyses")


class CaseNote(Base, TimestampMixin, UUIDMixin):
    """One analyst note on one case."""

    __tablename__ = "case_notes"

    case_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("investigation_cases.id", ondelete="CASCADE"),
        nullable=False,
    )
    content: Mapped[str] = mapped_column(Text, nullable=False)
    #: Username of the analyst who wrote the note, for attribution.
    created_by: Mapped[str | None] = mapped_column(String(64), nullable=True)

    case = relationship("InvestigationCase", back_populates="notes")


class CaseTimelineEvent(Base, TimestampMixin, UUIDMixin):
    """One chronological timeline event recorded for one case.

    Events are appended as actions are taken through the case API. They are
    never fabricated for periods before this table existed.
    """

    __tablename__ = "case_timeline_events"
    __table_args__ = (
        Index("ix_case_timeline_events_case_created", "case_id", "created_at"),
    )

    case_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("investigation_cases.id", ondelete="CASCADE"),
        nullable=False,
    )
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    actor: Mapped[str | None] = mapped_column(String(64), nullable=True)
    #: Reference id the event points at: analysis_id, evidence_id, note id, etc.
    reference_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    #: Structured details the caller supplied (bounded JSON).
    details: Mapped[dict | None] = mapped_column(Text, nullable=True)

    case = relationship("InvestigationCase", back_populates="timeline_events")


__all__ = [
    "InvestigationCase",
    "CaseAnalysisLink",
    "CaseNote",
    "CaseTimelineEvent",
    "CASE_STATUSES",
]
