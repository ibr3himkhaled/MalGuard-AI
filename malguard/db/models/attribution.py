"""Durable attribution models for Phase 11.

Attribution is evidence-based and conservative: family/campaign names come only
from verified metadata or analyst-reviewed records. Every attribution record
preserves supporting/conflicting evidence references, provenance, method, and
history. Original system attributions are never overwritten by analyst reviews.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    false,
    true,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from malguard.db.base import Base, TimestampMixin, UUIDMixin

ATTRIBUTION_STATUSES = ("Attributed", "Candidate", "Unknown", "Inconclusive")
ATTRIBUTION_KINDS = ("family", "campaign")
ATTRIBUTION_ACTOR_TYPES = ("system", "analyst")
REVIEW_DECISIONS = ("accept", "reject", "correct", "inconclusive")


def _in_clause(column: str, values: tuple[str, ...]) -> str:
    joined = ", ".join(f"'{v}'" for v in values)
    return f"{column} IN ({joined})"


class MalwareFamily(Base, TimestampMixin, UUIDMixin):
    """A verified or observed malware family identity.

    Families are created from verified rule metadata or analyst-reviewed
    corrections. Unverified arbitrary strings must not create family records.
    """

    __tablename__ = "malware_families"
    __table_args__ = (
        UniqueConstraint("name_normalized", name="uq_malware_families_name_normalized"),
        Index("ix_malware_families_verified", "verified"),
    )

    name: Mapped[str] = mapped_column(String(256), nullable=False)
    name_normalized: Mapped[str] = mapped_column(String(256), nullable=False)
    verified: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=false()
    )
    source: Mapped[str] = mapped_column(
        String(64), nullable=False, default="system", server_default="system"
    )
    #: Provenance/evidence summary for how this family identity became known.
    provenance: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)

    attributions = relationship("AnalysisAttribution", back_populates="family")


class Campaign(Base, TimestampMixin, UUIDMixin):
    """A campaign candidate or verified campaign identity.

    Campaigns require meaningful multi-signal evidence. Names may be neutral
    placeholders (Campaign Candidate 001) unless externally verified by an
    analyst-reviewed source.
    """

    __tablename__ = "campaigns"
    __table_args__ = (
        UniqueConstraint("campaign_key", name="uq_campaigns_campaign_key"),
        Index("ix_campaigns_status", "status"),
    )

    campaign_key: Mapped[str] = mapped_column(String(128), nullable=False)
    name: Mapped[str] = mapped_column(String(256), nullable=False)
    name_normalized: Mapped[str] = mapped_column(String(256), nullable=False)
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="candidate", server_default="candidate"
    )
    verified: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=false()
    )
    source: Mapped[str] = mapped_column(
        String(64), nullable=False, default="system", server_default="system"
    )
    first_observed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_observed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    #: Bounded summary: shared IOCs, ATT&CK, sample/case counts.
    summary: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    attributions = relationship("AnalysisAttribution", back_populates="campaign")


class AnalysisAttribution(Base, TimestampMixin, UUIDMixin):
    """One attribution result for one analysis.

    System-generated attributions are append-only by version; analyst reviews are
    stored separately and never overwrite the original machine attribution.
    """

    __tablename__ = "analysis_attributions"
    __table_args__ = (
        CheckConstraint(_in_clause("status", ATTRIBUTION_STATUSES), name="attribution_status_is_known"),
        CheckConstraint(_in_clause("kind", ATTRIBUTION_KINDS), name="attribution_kind_is_known"),
        CheckConstraint(_in_clause("actor_type", ATTRIBUTION_ACTOR_TYPES), name="attribution_actor_is_known"),
        Index("ix_analysis_attributions_analysis", "analysis_id", "kind", "created_at"),
        Index("ix_analysis_attributions_family", "family_id"),
        Index("ix_analysis_attributions_campaign", "campaign_id"),
        Index("ix_analysis_attributions_current", "analysis_id", "kind", "is_current"),
    )

    analysis_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("analyses.external_id", ondelete="CASCADE"), nullable=False
    )
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    family_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("malware_families.id", ondelete="SET NULL"), nullable=True
    )
    campaign_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("campaigns.id", ondelete="SET NULL"), nullable=True
    )
    #: Stable candidate label when no verified family/campaign exists.
    candidate_label: Mapped[str | None] = mapped_column(String(256), nullable=True)
    #: Explainable confidence level: high/medium/low/none - not statistically calibrated.
    confidence_level: Mapped[str] = mapped_column(
        String(16), nullable=False, default="none", server_default="none"
    )
    #: Documented numeric score for ordering only; not calibrated probability.
    confidence_score: Mapped[float] = mapped_column(
        Float, nullable=False, default=0.0, server_default="0"
    )
    confidence_explanation: Mapped[str | None] = mapped_column(Text, nullable=True)
    #: Supporting/conflicting evidence references (durable IDs/types), not payload copies.
    supporting_evidence: Mapped[list[dict]] = mapped_column(JSON, nullable=False, default=list)
    conflicting_evidence: Mapped[list[dict]] = mapped_column(JSON, nullable=False, default=list)
    source_types: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    related_techniques: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    related_iocs: Mapped[list[dict]] = mapped_column(JSON, nullable=False, default=list)
    similar_samples: Mapped[list[dict]] = mapped_column(JSON, nullable=False, default=list)
    method: Mapped[str] = mapped_column(
        String(128), nullable=False, default="deterministic_heuristic_v1",
        server_default="deterministic_heuristic_v1",
    )
    method_version: Mapped[str] = mapped_column(
        String(32), nullable=False, default="1.0", server_default="1.0"
    )
    actor_type: Mapped[str] = mapped_column(
        String(16), nullable=False, default="system", server_default="system"
    )
    actor: Mapped[str | None] = mapped_column(String(128), nullable=True)
    is_current: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=true()
    )
    #: For analyst reviews/corrections, points to the system attribution reviewed.
    supersedes_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("analysis_attributions.id", ondelete="SET NULL"), nullable=True
    )
    details: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    family = relationship("MalwareFamily", back_populates="attributions")
    campaign = relationship("Campaign", back_populates="attributions")
    reviews = relationship("AttributionReview", back_populates="attribution", cascade="all, delete-orphan")


class AttributionReview(Base, TimestampMixin, UUIDMixin):
    """Analyst review of a system attribution. Preserves original attribution."""

    __tablename__ = "attribution_reviews"
    __table_args__ = (
        CheckConstraint(_in_clause("decision", REVIEW_DECISIONS), name="attribution_review_decision_is_known"),
        Index("ix_attribution_reviews_attribution", "attribution_id", "created_at"),
        Index("ix_attribution_reviews_analysis", "analysis_id", "created_at"),
    )

    attribution_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("analysis_attributions.id", ondelete="CASCADE"), nullable=False
    )
    analysis_id: Mapped[str] = mapped_column(String(64), nullable=False)
    reviewer: Mapped[str] = mapped_column(String(128), nullable=False)
    decision: Mapped[str] = mapped_column(String(32), nullable=False)
    #: Corrected family/campaign name when decision=correct; must be analyst-supplied.
    corrected_name: Mapped[str | None] = mapped_column(String(256), nullable=True)
    corrected_kind: Mapped[str | None] = mapped_column(String(32), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    #: Snapshot of the machine attribution at review time.
    machine_snapshot: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    attribution = relationship("AnalysisAttribution", back_populates="reviews")


__all__ = [
    "ATTRIBUTION_ACTOR_TYPES",
    "ATTRIBUTION_KINDS",
    "ATTRIBUTION_STATUSES",
    "REVIEW_DECISIONS",
    "AnalysisAttribution",
    "AttributionReview",
    "Campaign",
    "MalwareFamily",
]
