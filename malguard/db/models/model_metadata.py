"""Registered model versions.

``(name, version)`` is unique: the pair is what a trained artefact is called,
and two rows claiming the same pair would make "which model produced this
prediction" unanswerable.
"""

from __future__ import annotations

from sqlalchemy import (
    JSON,
    Boolean,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from malguard.db.base import Base, TimestampMixin, UUIDMixin


class ModelMetadata(Base, TimestampMixin, UUIDMixin):
    __tablename__ = "model_metadata"
    __table_args__ = (
        UniqueConstraint("name", "version", name="uq_model_metadata_name"),
    )

    name: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    version: Mapped[str] = mapped_column(String(32), nullable=False)
    model_type: Mapped[str] = mapped_column(String(64), nullable=False)
    target_analyzer: Mapped[str] = mapped_column(String(32), nullable=False)
    dataset_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    dataset_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    metrics: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    #: Internal path to the artefact. Never exposed through the API.
    file_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    feature_names: Mapped[list | None] = mapped_column(JSON, nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    #: Number of features the artefact expects. Cross-checked against the
    #: feature schema before a prediction is accepted (M3's D2 contract).
    feature_count: Mapped[int | None] = mapped_column(nullable=True)

    # M7: analyses no longer point at a model directly. A job has a detection
    # result, and the detection result names the model, so "which model produced
    # this verdict" is answerable and an analysis that made no prediction has no
    # dangling model reference. The old ``analyses`` relationship had no foreign
    # key backing it and could not be configured by the ORM.
    detections = relationship("DetectionResult", back_populates="model")
    benchmark_results = relationship(
        "BenchmarkResult", back_populates="model", cascade="all, delete-orphan"
    )
    feature_importances = relationship(
        "FeatureImportance", back_populates="model", cascade="all, delete-orphan"
    )
    background_datasets = relationship(
        "ShapBackgroundDataset", back_populates="model"
    )
