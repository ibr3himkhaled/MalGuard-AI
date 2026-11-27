"""Cross-analysis IOC observation index.

Phase 1 made persistent Security Intelligence evidence the durable source of
truth. This module adds a lightweight, queryable index of IOC observations
*across* analyses so an analyst can pivot from one indicator to every
accessible analysis, sample, and case that references it.

Design decisions:

* The index is a *projection* of Phase 1 persistent evidence
  (``security_intelligence_evidence``). It never duplicates the full evidence
  payload; it stores only the fields needed to pivot and page, plus a reference
  back to the source evidence row and its analysis.
* Indicator values are normalized with the existing
  :class:`malguard.security_intelligence.ioc.normalizer.IOCNormalizer` and
  validated with :class:`malguard.security_intelligence.ioc.validator.IOCValidator`
  -- no second implementation, and arbitrary strings are never treated as IOCs.
* A unique constraint on ``(analysis_id, indicator_type, normalized_value)``
  makes indexing idempotent: re-indexing an analysis replaces its observations
  without creating duplicates.
* Indexes on ``(indicator_type, normalized_value)`` and ``analysis_id`` keep
  cross-analysis pivot queries bounded and index-backed.
* Ownership is enforced at query time through the analysis row, exactly like
  the rest of the store: an analyst never discovers another user's analysis
  through an IOC.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Index,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from malguard.db.base import Base, TimestampMixin, UUIDMixin

#: Indicator types the index persists. These mirror
#: :class:`malguard.security_intelligence.ioc.models.IndicatorType` but are
#: stored as plain strings so the table is self-describing.
IOC_TYPES = ("sha256", "sha1", "md5", "ipv4", "ipv6", "domain", "url")


def _in_clause(column: str, values: tuple[str, ...]) -> str:
    joined = ", ".join(f"'{v}'" for v in values)
    return f"{column} IN ({joined})"


class IOCObservation(Base, TimestampMixin, UUIDMixin):
    """One normalized IOC observation from one analysis.

    ``analysis_id`` is the public analysis ``external_id`` (the id the API
    returns), so the index can be joined to ``analyses`` for ownership and
    file metadata without exposing the surrogate key.
    """

    __tablename__ = "ioc_observations"
    __table_args__ = (
        CheckConstraint(
            _in_clause("indicator_type", IOC_TYPES), name="ioc_type_is_known"
        ),
        #: Idempotency: re-indexing one analysis never duplicates an
        #: observation for the same (type, value).
        UniqueConstraint(
            "analysis_id",
            "indicator_type",
            "normalized_value",
            name="uq_ioc_observation_analysis_type_value",
        ),
        #: The pivot lookup: find every analysis that references one indicator.
        Index("ix_ioc_observations_indicator", "indicator_type", "normalized_value"),
        #: Per-analysis lookup for re-indexing and graph expansion.
        Index("ix_ioc_observations_analysis", "analysis_id"),
    )

    #: Public analysis id (``analyses.external_id``), ownership-scoped at read.
    analysis_id: Mapped[str] = mapped_column(String(64), nullable=False)
    #: One of IOC_TYPES, validated at index time.
    indicator_type: Mapped[str] = mapped_column(String(32), nullable=False)
    #: Normalized canonical form used for matching (e.g. lowercased domain,
    #: normalized IP, lowercase hex hash).
    normalized_value: Mapped[str] = mapped_column(Text, nullable=False)
    #: Value exactly as observed in the file (preserved for provenance).
    original_value: Mapped[str | None] = mapped_column(Text, nullable=True)
    #: Reference back to the source Phase 1 evidence row.
    evidence_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    #: Engine that produced the observation (yara, ioc_extractor, capa, ...).
    source_engine: Mapped[str | None] = mapped_column(String(64), nullable=True)
    confidence: Mapped[str | None] = mapped_column(String(32), nullable=True)
    confidence_basis: Mapped[str | None] = mapped_column(Text, nullable=True)
    #: Provenance reference (source_reference / external_reference).
    provenance: Mapped[str | None] = mapped_column(Text, nullable=True)
    #: Earliest observation timestamp for this (analysis, indicator, value).
    first_observed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    #: Latest observation timestamp, when available.
    last_observed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )


__all__ = ["IOCObservation", "IOC_TYPES"]
