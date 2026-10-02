from __future__ import annotations

import uuid

from sqlalchemy import JSON, Boolean, Float, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from malguard.db.base import Base, TimestampMixin, UUIDMixin


class BenchmarkResult(Base, TimestampMixin, UUIDMixin):
    __tablename__ = "benchmark_results"

    dataset_name: Mapped[str] = mapped_column(String(128), nullable=False)
    dataset_version: Mapped[str] = mapped_column(String(32), nullable=False)
    model_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("model_metadata.id"), nullable=False
    )
    metrics: Mapped[dict] = mapped_column(JSON, nullable=False)
    cv_scores: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    training_duration: Mapped[float] = mapped_column(Float, nullable=False)
    inference_speed: Mapped[float] = mapped_column(Float, nullable=False)
    rank: Mapped[int] = mapped_column(Integer, nullable=False)
    is_best: Mapped[bool] = mapped_column(Boolean, default=False)

    model = relationship("ModelMetadata", back_populates="benchmark_results")
