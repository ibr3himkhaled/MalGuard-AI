from __future__ import annotations

import uuid

from sqlalchemy import Float, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from malguard.db.base import Base, TimestampMixin, UUIDMixin


class FeatureImportance(Base, TimestampMixin, UUIDMixin):
    __tablename__ = "feature_importances"

    model_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("model_metadata.id"), nullable=False
    )
    feature_name: Mapped[str] = mapped_column(String(128), nullable=False)
    importance_value: Mapped[float] = mapped_column(Float, nullable=False)
    rank: Mapped[int] = mapped_column(Integer, nullable=False)

    model = relationship("ModelMetadata", back_populates="feature_importances")
