"""Durable Security Intelligence evidence.

The Security Intelligence Layer used to keep its evidence in a process-local
FIFO overlay bounded at 256 analyses. That is a cache, not storage: a restart
lost the evidence and the 257th analysis silently pushed the first one out.
These two tables make the evidence durable without changing the API shape that
the detail, explain, STIX and report paths already consume.

There are two representations on purpose:

* ``security_intelligence_runs.payload`` is the exact serialized
  ``security_intelligence`` dictionary the API served when the analysis
  finished. It is the compatibility contract, and it is what a read returns.
* ``security_intelligence_evidence`` is a normalized projection of that
  payload: one row per observation, with the fields an investigation workspace
  needs to filter and page by. It can always be rebuilt from the payload.

Both are written in the same transaction, so a reader never sees a run whose
projection half-exists. A projection failure is recorded on the run rather
than thrown away; the payload still carries every observation, and
``persistence_error`` says the queryable copy is missing.

What is **not** stored here:

* the uploaded sample binary -- it is deleted after analysis by default;
* an optional quarantine copy -- ``security/quarantine.py`` only copies a
  malicious sample when the operator opts in, and its lifetime is independent
  of this row. Deleting an analysis cascades to evidence metadata, never to a
  quarantined file.

Evidence is owner-scoped through its analysis, exactly like the analysis row
itself; these tables deliberately carry no separate owner column that could
disagree with it.
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import (
    JSON,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from malguard.db.base import Base, TimestampMixin, UUIDMixin


class SecurityIntelligenceRun(Base, TimestampMixin, UUIDMixin):
    """One Security Intelligence outcome for one analysis."""

    __tablename__ = "security_intelligence_runs"
    __table_args__ = (
        Index(
            "ix_si_runs_analysis_id",
            "analysis_id",
            unique=True,
        ),
    )

    analysis_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("analyses.id", ondelete="CASCADE", name="fk_si_runs_analysis"),
        nullable=False,
    )
    #: Denormalised from the payload for filtering without opening the JSON.
    file_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    file_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    #: The exact serialized ``security_intelligence`` value. This is the read
    #: contract; the evidence table below is its queryable projection.
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    evidence_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    #: Set when the normalized projection could not be written. Never contains
    #: an exception string or a filesystem path: those go to the log.
    persistence_error: Mapped[str | None] = mapped_column(Text, nullable=True)

    analysis = relationship("Analysis", back_populates="security_intelligence")
    evidence = relationship(
        "SecurityIntelligenceEvidence",
        back_populates="run",
        cascade="all, delete-orphan",
        order_by="SecurityIntelligenceEvidence.ordinal",
    )


class SecurityIntelligenceEvidence(Base, TimestampMixin, UUIDMixin):
    """One normalized observation from one engine, scoped to an analysis."""

    __tablename__ = "security_intelligence_evidence"
    __table_args__ = (
        UniqueConstraint(
            "analysis_id",
            "evidence_id",
            name="uq_si_evidence_analysis_evidence",
        ),
        Index(
            "ix_si_evidence_analysis_ordinal",
            "analysis_id",
            "ordinal",
        ),
        Index(
            "ix_si_evidence_analysis_engine",
            "analysis_id",
            "engine",
        ),
    )

    run_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey(
            "security_intelligence_runs.id",
            ondelete="CASCADE",
            name="fk_si_evidence_run",
        ),
        nullable=False,
    )
    #: Denormalised so bounded retrieval and owner scoping are one join, not
    #: a walk through the run.
    analysis_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("analyses.id", ondelete="CASCADE", name="fk_si_evidence_analysis"),
        nullable=False,
    )
    evidence_id: Mapped[str] = mapped_column(String(64), nullable=False)
    #: Original position in the EvidenceStore, preserved so a page reconstructs
    #: the same order the API showed.
    ordinal: Mapped[int] = mapped_column(Integer, nullable=False)

    engine: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    engine_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    component: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    finding_type: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    severity: Mapped[str] = mapped_column(
        String(32), nullable=False, default="informational"
    )
    confidence: Mapped[str] = mapped_column(
        String(32), nullable=False, default="unverified"
    )
    confidence_basis: Mapped[str | None] = mapped_column(Text, nullable=True)
    source: Mapped[str] = mapped_column(String(32), nullable=False, default="file_system")

    indicator_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    indicator_value: Mapped[str | None] = mapped_column(Text, nullable=True)
    attck_technique_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    observed_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    raw_evidence_reference: Mapped[str | None] = mapped_column(Text, nullable=True)
    #: Correlation links, kept as a list so a group of observations that
    #: describe one indicator can be followed without deleting any original.
    related_evidence_ids: Mapped[list[str]] = mapped_column(
        JSON, nullable=False, default=list
    )
    #: The full normalized Evidence dictionary, exactly as the API serves it.
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)

    run = relationship("SecurityIntelligenceRun", back_populates="evidence")


__all__ = ["SecurityIntelligenceEvidence", "SecurityIntelligenceRun"]
