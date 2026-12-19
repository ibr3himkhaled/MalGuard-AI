"""Analysis jobs: the durable record of one file's journey through the system.

This is the table the whole of M7 hangs off. Design decisions worth stating:

``external_id`` is the application's own analysis identifier (the UUID the API
hands out, and the key the legacy JSON file used). It is ``UNIQUE`` and it is
what every public route and stored artefact refers to. The surrogate ``id``
primary key exists only to give foreign keys something compact to point at, and
is never exposed.

``status`` and ``verdict`` are separate on purpose. ``status`` is the lifecycle
position; ``verdict`` is the security conclusion, which may be ``inconclusive``
or ``failed`` for a job that itself completed. M6 established that a missing
inference must never read as benign, and collapsing these two columns is exactly
how that regresses.

The score columns are **not** here. Risk lives in :class:`RiskAssessment` and
detection in :class:`DetectionResult`; duplicating them on this row for
convenience would create two sources of truth that a partial write could
disagree with.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from malguard.common.constants import AnalysisStatus, Verdict
from malguard.db.base import Base, TimestampMixin, UUIDMixin

#: Frozen at import so a CHECK constraint and the lifecycle validator cannot
#: drift apart.
STATUS_VALUES = tuple(sorted(s.value for s in AnalysisStatus))
VERDICT_VALUES = tuple(sorted(v.value for v in Verdict))


def _in_clause(column: str, values: tuple[str, ...]) -> str:
    joined = ", ".join(f"'{v}'" for v in values)
    return f"{column} IN ({joined})"


class Analysis(Base, TimestampMixin, UUIDMixin):
    __tablename__ = "analyses"
    __table_args__ = (
        CheckConstraint(
            _in_clause("status", STATUS_VALUES), name="status_is_known"
        ),
        CheckConstraint(
            _in_clause("verdict", VERDICT_VALUES), name="verdict_is_known"
        ),
        # A completed job must have finished; a live one must not have.
        CheckConstraint(
            "(status = 'completed' AND completed_at IS NOT NULL) OR "
            "(status <> 'completed' AND status <> 'failed') OR completed_at IS NOT NULL",
            name="terminal_has_completed_at",
        ),
        # A job that claims a verdict must not contradict itself: only a
        # completed analysis may assert malicious or benign.
        CheckConstraint(
            "(verdict NOT IN ('malicious', 'benign')) OR status = 'completed'",
            name="verdict_requires_completed",
        ),
        # M3's D2 contract, kept as a storage-level guarantee: without a
        # detection result there is no verdict to assert.
        CheckConstraint(
            "verdict NOT IN ('malicious', 'benign') OR is_malicious IS NOT NULL",
            name="asserted_verdict_needs_flag",
        ),
        Index("ix_analyses_status_created", "status", "created_at"),
        Index("ix_analyses_owner_created", "owner_id", "created_at"),
        Index("ix_analyses_created", "created_at"),
    )

    external_id: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False, index=True
    )
    file_sample_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("file_samples.id", ondelete="CASCADE"), nullable=False, index=True
    )
    #: The name *this* analysis was given, which is not necessarily the name on
    #: its :class:`~malguard.db.models.file_sample.FileSample`.
    #:
    #: ``file_samples`` is one row per SHA-256, deliberately, so re-analysing the
    #: same bytes does not duplicate the metadata. That creates a real problem
    #: with history: ``benign.ps1`` and ``test.ps1`` share a digest, the sample
    #: row keeps whichever name arrived first, and every other analysis that
    #: digest would then be displayed under a filename it was never uploaded
    #: with. M7's own history contains ten such records. The per-analysis name is
    #: therefore recorded here, and falls back to the sample's name only when
    #: absent.
    original_file_name: Mapped[str | None] = mapped_column(
        String(512), nullable=True
    )
    #: NULL for a job with no signed-in owner. Authentication itself still
    #: applies; ownership is an extra authorisation axis, never a substitute.
    owner_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    #: Denormalised so history ordering and ownership checks never need a join,
    #: and so the owner survives the user row being removed.
    owner_username: Mapped[str | None] = mapped_column(String(64), nullable=True)

    file_type: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default=AnalysisStatus.QUEUED.value
    )
    verdict: Mapped[str] = mapped_column(
        String(32), nullable=False, default=Verdict.INCONCLUSIVE.value
    )
    #: The evidence-based outcome (malicious / benign / suspicious / low_risk /
    #: inconclusive / failed). ``verdict`` keeps the four values its CHECK
    #: constraint has always allowed; this column carries the exact outcome so
    #: a history listing never has to load the observability blob to show it.
    #: NULL on rows written before this column existed: those rows keep the
    #: verdict they were stored with.
    system_outcome: Mapped[str | None] = mapped_column(String(32), nullable=True)
    #: 'static_only' when the verdict was decided from static evidence because
    #: this build has no model for the input's language; NULL otherwise. Kept
    #: apart from the verdict so a reloaded analysis still says which it was.
    verdict_basis: Mapped[str | None] = mapped_column(String(32), nullable=True)
    #: Tri-state on purpose. NULL means "no verdict was reached", which is not
    #: the same claim as ``False`` ("scanned and found clean").
    is_malicious: Mapped[bool | None] = mapped_column(Boolean, nullable=True)

    explanation: Mapped[str | None] = mapped_column(Text, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    ml_error: Mapped[str | None] = mapped_column(Text, nullable=True)

    #: The PE subtype this upload was detected as (``win32``, ``win64``,
    #: ``dotnet``, ``unknown``). NULL for every non-PE analysis **and for a PE
    #: whose subtype could not be determined** -- the two absences mean different
    #: things and the UI must not merge them.
    #:
    #: It lives here rather than on ``detection_results`` because the case that
    #: matters most is the one with no detection row at all: an unsupported
    #: subtype produces no prediction, and naming the subtype is precisely what
    #: lets the dashboard say "not currently validated for this PE subtype"
    #: instead of a bare "inconclusive". A nullable column that is null whenever
    #: the answer is unknown is the honest encoding.
    pe_subtype: Mapped[str | None] = mapped_column(String(32), nullable=True)

    #: Serialized observability payloads (structural validation, provenance,
    #: feature diagnostics, trace, consistency, deobfuscation, Authenticode).
    #: They were process-local until this column existed, so a restart silently
    #: dropped them from otherwise-complete analyses. NULL means the producer
    #: recorded nothing; it is never upgraded into evidence.
    observability: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)

    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    duration_ms: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    #: Set when a job was found unfinished at startup and closed out, so an
    #: operator can tell a crash from a real failure.
    interrupted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    file_sample = relationship("FileSample", back_populates="analyses")
    owner = relationship("User", back_populates="analyses")
    detection = relationship(
        "DetectionResult",
        back_populates="analysis",
        uselist=False,
        cascade="all, delete-orphan",
    )
    risk = relationship(
        "RiskAssessment",
        back_populates="analysis",
        uselist=False,
        cascade="all, delete-orphan",
    )
    findings = relationship(
        "RiskFinding", back_populates="analysis", cascade="all, delete-orphan"
    )
    feature_vectors = relationship(
        "FeatureVector", back_populates="analysis", cascade="all, delete-orphan"
    )
    reports = relationship("ReportRecord", back_populates="analysis")
    security_intelligence = relationship(
        "SecurityIntelligenceRun",
        back_populates="analysis",
        uselist=False,
        cascade="all, delete-orphan",
    )
    feedback = relationship(
        "AnalystFeedback",
        back_populates="analysis",
        cascade="all, delete-orphan",
        order_by="AnalystFeedback.created_at.desc()",
    )

    @property
    def is_terminal(self) -> bool:
        return self.status in (AnalysisStatus.COMPLETED.value, AnalysisStatus.FAILED.value)
