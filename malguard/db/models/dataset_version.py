from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column

from malguard.db.base import Base, TimestampMixin, UUIDMixin

#: Mirrors :class:`malguard.datasets.validation.ValidationState`. Constrained by
#: CHECK so an invalid value fails at write time, not at read time.
VALIDATION_STATES = (
    "available",
    "missing",
    "validation_pending",
    "validated",
    "validation_failed",
    "unsupported",
)

#: Mirrors :class:`malguard.datasets.validation.ValidationTier`.
VALIDATION_TIERS = ("none", "probe", "structure", "schema", "labels", "integrity", "full")


def _in_list(column: str, allowed: tuple[str, ...]) -> str:
    values = ", ".join(f"'{v}'" for v in allowed)
    return f"{column} IS NULL OR {column} IN ({values})"


class DatasetVersion(Base, TimestampMixin, UUIDMixin):
    """A registered dataset plus what is actually known about it.

    The governing rule: **a NULL means "not measured", never zero.** M7 stored
    ``file_count``/``malware_count``/``benign_count`` as NOT NULL defaulting to
    ``0``, so a dataset nobody had counted was indistinguishable from a dataset
    genuinely containing nothing. Those columns are nullable here, and
    ``counts_known`` records whether the numbers are measured or merely
    inherited.

    Every expensive measurement carries a ``*_complete`` flag. A bounded scan
    that stopped at its budget must not be readable as a finished one, so
    ``integrity_complete = False`` alongside a partial ``duplicate_bytes`` is a
    supported, meaningful state.

    ``is_ready`` is constrained in the database:
    ``is_ready = false OR COALESCE(validation_state, '') = 'validated'``. The
    ``COALESCE`` is required rather than stylistic: ``NULL = 'validated'``
    evaluates to UNKNOWN in SQL, and a CHECK constraint passes when it is
    UNKNOWN, so the naive form would let an unmeasured row claim readiness.
    """

    __tablename__ = "dataset_versions"

    __table_args__ = (
        CheckConstraint(
            _in_list("validation_state", VALIDATION_STATES),
            name="ck_dataset_versions_validation_state_is_known",
        ),
        CheckConstraint(
            _in_list("validation_tier", VALIDATION_TIERS),
            name="ck_dataset_versions_validation_tier_is_known",
        ),
        CheckConstraint(
            "(file_count IS NULL OR file_count >= 0) "
            "AND (malware_count IS NULL OR malware_count >= 0) "
            "AND (benign_count IS NULL OR benign_count >= 0) "
            "AND (num_samples IS NULL OR num_samples >= 0) "
            "AND (total_bytes IS NULL OR total_bytes >= 0) "
            "AND (duplicate_bytes IS NULL OR duplicate_bytes >= 0) "
            "AND (files_hashed IS NULL OR files_hashed >= 0) "
            "AND (unique_files IS NULL OR unique_files >= 0) "
            "AND (duplicate_files IS NULL OR duplicate_files >= 0)",
            name="ck_dataset_versions_non_negative",
        ),
        CheckConstraint(
            "required_feature_coverage IS NULL OR "
            "(required_feature_coverage >= 0.0 AND required_feature_coverage <= 1.0)",
            name="ck_dataset_versions_coverage_is_fraction",
        ),
        # COALESCE is load-bearing, not stylistic. `NULL = 'validated'` is
        # UNKNOWN in SQL and a CHECK constraint passes when it is UNKNOWN, so
        # the naive form would let an unmeasured row claim readiness.
        CheckConstraint(
            "is_ready = false OR COALESCE(validation_state, '') = 'validated'",
            name="ck_dataset_versions_ready_requires_validated",
        ),
    )

    name: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    version: Mapped[str] = mapped_column(String(32), nullable=False)
    source_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    target_analyzer: Mapped[str] = mapped_column(String(32), nullable=False)
    storage_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)

    # -- counts: NULL = unmeasured --------------------------------------------
    file_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    malware_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    benign_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    num_samples: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    counts_known: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    class_balance: Mapped[float | None] = mapped_column(Float, nullable=True)

    # -- validation -----------------------------------------------------------
    validation_state: Mapped[str | None] = mapped_column(
        String(32), nullable=True, index=True
    )
    validation_tier: Mapped[str | None] = mapped_column(String(32), nullable=True)
    validation_checked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    validation_complete: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    validation_detail: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    # -- integrity ------------------------------------------------------------
    total_bytes: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    files_hashed: Mapped[int | None] = mapped_column(Integer, nullable=True)
    unique_files: Mapped[int | None] = mapped_column(Integer, nullable=True)
    duplicate_files: Mapped[int | None] = mapped_column(Integer, nullable=True)
    duplicate_bytes: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    integrity_complete: Mapped[bool | None] = mapped_column(Boolean, nullable=True)

    # -- schema identity ------------------------------------------------------
    schema_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    required_features: Mapped[int | None] = mapped_column(Integer, nullable=True)
    required_feature_coverage: Mapped[float | None] = mapped_column(Float, nullable=True)
    feature_schema: Mapped[list | None] = mapped_column(JSON, nullable=True)

    # -- manifest binding -----------------------------------------------------
    manifest_digest: Mapped[str | None] = mapped_column(
        String(64), nullable=True, index=True
    )
    manifest_generated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # -- legacy M7 columns ----------------------------------------------------
    #: Free-text health from M7. Retained for backward compatibility only; the
    #: source of truth is ``validation_state``. M8 backfilled it on upgrade.
    health_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    missing_value_pct: Mapped[float | None] = mapped_column(Float, nullable=True)
    duplicate_percent: Mapped[float | None] = mapped_column(Float, nullable=True)

    is_ready: Mapped[bool] = mapped_column(default=False)

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return (
            f"<DatasetVersion {self.name} v{self.version} "
            f"state={self.validation_state!r} ready={self.is_ready}>"
        )
