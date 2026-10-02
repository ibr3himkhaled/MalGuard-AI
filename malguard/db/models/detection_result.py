"""The machine-learning outcome for one analysis.

Separate from :class:`Analysis` so that "there was no prediction" is a missing
row rather than a set of NULL columns spread across the job.

The two schema identifiers are nullable and are **not** defaulted to an empty
string. M3's D2 contract is that a prediction is only meaningful against the
schema it was verified for; a row imported from the legacy store that predates
those fields must say "not recorded" rather than claim an empty schema that
looks like a real one.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    JSON,
    BigInteger,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from malguard.db.base import Base, TimestampMixin, UUIDMixin, utcnow


class DetectionResult(Base, TimestampMixin, UUIDMixin):
    __tablename__ = "detection_results"
    __table_args__ = (
        CheckConstraint("prediction IN (0, 1)", name="prediction_is_binary"),
        CheckConstraint(
            "confidence IS NULL OR (confidence >= 0.0 AND confidence <= 1.0)",
            name="confidence_in_range",
        ),
        CheckConstraint(
            "feature_importance_kind <> 'shap' OR local_explanation IS NOT NULL",
            name="shap_kind_needs_explanation",
        ),
        UniqueConstraint("analysis_id", name="uq_detection_results_analysis"),
    )

    analysis_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("analyses.id", ondelete="CASCADE"), nullable=False, index=True
    )
    model_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("model_metadata.id"), nullable=True, index=True
    )
    model_name: Mapped[str] = mapped_column(String(128), nullable=False)
    model_version: Mapped[str] = mapped_column(String(32), nullable=False)

    prediction: Mapped[int] = mapped_column(BigInteger, nullable=False)
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)

    #: M3's schema provenance. NULL means "not recorded", never "".
    feature_schema_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    schema_id: Mapped[str | None] = mapped_column(String(64), nullable=True)

    feature_importance: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    #: ``impurity`` | ``coefficient`` | ``shap`` | ``unknown``. M6 established
    #: that a bare ``feature_importance`` field is ambiguous without this.
    feature_importance_kind: Mapped[str] = mapped_column(
        String(32), nullable=False, default="unknown"
    )
    #: ``global`` | ``local``. What kind of importance this actually is.
    feature_importance_scope: Mapped[str] = mapped_column(
        String(16), nullable=False, default="global"
    )
    local_explanation: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    predicted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )

    analysis = relationship("Analysis", back_populates="detection")
    model = relationship("ModelMetadata", back_populates="detections")
