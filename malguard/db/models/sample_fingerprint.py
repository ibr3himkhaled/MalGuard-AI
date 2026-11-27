"""Similarity fingerprint persistence.

Phase 4 adds cross-analysis sample similarity and clustering. Similarity
fingerprints are projected into a queryable table so an analyst can find
structurally related samples even when their SHA-256 hashes differ.

``sample_fingerprints`` holds one row per (sample, algorithm):

* ``sample_sha256`` -- references ``file_samples.sha256`` (the content-addressed
  sample row, not the analysis). One sample may have many analyses but one
  fingerprint per algorithm.
* ``analysis_id`` -- the analysis that produced this fingerprint
  (``analyses.external_id``), nullable when the fingerprint was backfilled or
  recomputed outside a live analysis run.
* ``file_type`` / ``file_subtype`` -- the detected format at fingerprint time,
  so incompatible formats are never compared.
* ``algorithm`` / ``algorithm_version`` -- the fingerprint algorithm used
  (``sha256_exact``, ``simhash``, or ``tlsh`` when the optional tlsh package is
  installed).
* ``fingerprint_value`` -- the fingerprint string used for matching.
* ``feature_summary`` -- bounded JSON of the salient shared characteristics
  (e.g. PE section names, import hashes, PDF object counts, script keyword
  counts) so the UI can show *why* two samples are similar without re-hydrating
  the full feature vector.
* ``similarity_threshold`` -- the distance/similarity threshold at which this
  fingerprint is considered a match with another of the same algorithm.

A unique constraint on ``(sample_sha256, algorithm)`` makes fingerprint
generation idempotent: re-fingerprinting a sample replaces its row without
creating duplicates. Indexes on ``(algorithm, fingerprint_value)`` and
``sample_sha256`` keep nearest-neighbour queries index-backed and bounded.

Nothing here stores malware binaries. Fingerprints are derivable summaries,
never file content. The existing default sample-deletion policy is unchanged:
fingerprints outlive the sample, which is by design so historical analyses
remain comparable.
"""

from __future__ import annotations

from sqlalchemy import (
    JSON,
    CheckConstraint,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from malguard.db.base import Base, TimestampMixin, UUIDMixin

#: Fingerprint algorithms supported by the store. ``sha256_exact`` is always
#: available; ``simhash`` is the pure-standard-library fallback; ``tlsh`` is
#: used only when the optional third-party tlsh package is installed.
FINGERPRINT_ALGORITHMS = ("sha256_exact", "simhash", "tlsh")


def _in_clause(column: str, values: tuple[str, ...]) -> str:
    joined = ", ".join(f"'{v}'" for v in values)
    return f"{column} IN ({joined})"


class SampleFingerprint(Base, TimestampMixin, UUIDMixin):
    """One similarity fingerprint for one file sample, under one algorithm."""

    __tablename__ = "sample_fingerprints"
    __table_args__ = (
        CheckConstraint(
            _in_clause("algorithm", FINGERPRINT_ALGORITHMS),
            name="fingerprint_algorithm_is_known",
        ),
        UniqueConstraint(
            "sample_sha256",
            "algorithm",
            name="uq_sample_fingerprint_sample_algo",
        ),
        Index("ix_sample_fingerprints_algorithm_value", "algorithm", "fingerprint_value"),
    )

    #: References ``file_samples.sha256`` -- the content-addressed sample row,
    #: not the analysis. One sample may have many analyses but one fingerprint
    #: per algorithm.
    sample_sha256: Mapped[str] = mapped_column(
        ForeignKey("file_samples.sha256", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    #: The analysis that produced this fingerprint. Nullable so a fingerprint
    #: can survive its producing analysis or be backfilled outside a live run.
    analysis_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    #: Detected format at fingerprint time, so incompatible formats are never
    #: compared as similar.
    file_type: Mapped[str] = mapped_column(String(32), nullable=False)
    #: Detected PE subtype (or equivalent), nullable for non-PE or undetermined.
    file_subtype: Mapped[str | None] = mapped_column(String(32), nullable=True)
    #: Fingerprint algorithm used.
    algorithm: Mapped[str] = mapped_column(String(32), nullable=False)
    #: Algorithm version string (e.g. the SimHash bit width or tlsh version).
    algorithm_version: Mapped[str] = mapped_column(String(32), nullable=False)
    #: The fingerprint string used for matching (hex digest, SimHash bitstring,
    #: or tlsh hash).
    fingerprint_value: Mapped[str] = mapped_column(Text, nullable=False, index=True)
    #: Bounded JSON of salient shared characteristics so the UI can explain *why*
    #: two samples are similar without re-hydrating the full feature vector.
    feature_summary: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    #: Distance/similarity threshold at which this fingerprint matches another
    #: of the same algorithm. Meaning depends on the algorithm.
    similarity_threshold: Mapped[float | None] = mapped_column(nullable=True)

    sample = relationship("FileSample", back_populates="fingerprints")


__all__ = ["SampleFingerprint", "FINGERPRINT_ALGORITHMS"]
