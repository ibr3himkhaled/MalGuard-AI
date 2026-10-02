"""Risk assessment: the score, and the factors that produced it.

Split into a 1:1 header and 1:N findings because they have different shapes and
different query patterns. The header answers "how risky, and on what basis";
the findings answer "why".

``scored`` is explicit. A crashed analysis has a risk row with
``scored = False`` and NULL ``score``, which is how the summary PDF's M6 bug
(a crashed analysis's ``0.0`` averaged in as a low score) becomes structurally
impossible rather than merely guarded against in one code path.
"""

from __future__ import annotations

import uuid

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Float,
    ForeignKey,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from malguard.db.base import Base, TimestampMixin, UUIDMixin

KNOWN_SEVERITIES = ("low", "medium", "high", "critical")
KNOWN_RISK_LEVELS = ("low", "medium", "high", "critical", "inconclusive")


class RiskAssessment(Base, TimestampMixin, UUIDMixin):
    __tablename__ = "risk_assessments"
    __table_args__ = (
        CheckConstraint(
            "level IN ('low', 'medium', 'high', 'critical', 'inconclusive')",
            name="level_is_known",
        ),
        CheckConstraint(
            "score IS NULL OR (score >= 0.0 AND score <= 100.0)",
            name="score_in_range",
        ),
        # A score without a basis, or a basis without a score, is a half-written
        # row. Refuse it in the database rather than trusting every writer.
        CheckConstraint(
            "(scored = 0 AND score IS NULL) OR (scored = 1 AND score IS NOT NULL)",
            name="scored_matches_score",
        ),
        UniqueConstraint("analysis_id", name="uq_risk_assessments_analysis"),
    )

    analysis_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("analyses.id", ondelete="CASCADE"), nullable=False, index=True
    )
    level: Mapped[str] = mapped_column(String(16), nullable=False, default="inconclusive")
    score: Mapped[float | None] = mapped_column(Float, nullable=True)
    scored: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    score_basis: Mapped[str | None] = mapped_column(Text, nullable=True)
    #: M6: the model only *weights* reliability; it never sets severity. Kept so
    #: the weight that was applied is auditable after the fact.
    model_confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    model_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    model_version: Mapped[str | None] = mapped_column(String(32), nullable=True)

    analysis = relationship("Analysis", back_populates="risk")


class RiskFinding(Base, TimestampMixin, UUIDMixin):
    __tablename__ = "risk_findings"
    __table_args__ = (
        CheckConstraint(
            "severity IN ('low', 'medium', 'high', 'critical')", name="severity_is_known"
        ),
        # M6: every factor states whether it came from a static indicator or from
        # model output. A finding that does not say is not trustworthy.
        #
        # The vocabulary is the engine's, not the schema's: M10 moved this
        # CHECK from 'model_output' to 'model_signal' because
        # EVIDENCE_MODEL_SIGNAL is "model_signal", and the engine, the report
        # generator and analysis_detail.html all speak that word. A finding
        # tagged 'model_signal' could not be written before that migration.
        CheckConstraint(
            "evidence IN ('static_indicator', 'model_signal')",
            name="evidence_is_known",
        ),
        UniqueConstraint("analysis_id", "factor_name", name="uq_risk_findings_factor"),
    )

    analysis_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("analyses.id", ondelete="CASCADE"), nullable=False, index=True
    )
    factor_name: Mapped[str] = mapped_column(String(128), nullable=False)
    contribution: Mapped[float] = mapped_column(Float, nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    evidence: Mapped[str] = mapped_column(String(32), nullable=False, default="static_indicator")

    analysis = relationship("Analysis", back_populates="findings")
