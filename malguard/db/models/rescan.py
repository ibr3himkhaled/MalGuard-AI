"""Phase 12: managed retention, retro-hunt jobs, and immutable rescan history.

Design:
- Retained sample bytes live only in the managed retention store when explicitly
  enabled; metadata/status lives here. No absolute storage paths are exposed by API.
- Retro-hunt jobs are durable DB records with progress, counters, config snapshot,
  and restart recovery markers. In-memory task_queue is status-only and not used.
- Each rescan creates an immutable RescanRecord; original Analysis rows are never
  overwritten. Records store snapshots/digests needed for change comparison.
- Cleanup and lifecycle events are auditable via AuditEvent actions recorded by
  services; rescan tables keep timestamps/outcomes for operational state.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    JSON,
    BigInteger,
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
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from malguard.db.base import Base, TimestampMixin, UUIDMixin

RESCAN_JOB_STATUSES = (
    "queued",
    "running",
    "completed",
    "completed_with_errors",
    "cancelled",
    "failed",
)
RESCAN_JOB_TYPES = ("manual", "one_time", "recurring", "detection_update")
RESCAN_CRITERIA_TYPES = (
    "all_eligible_retained",
    "date_range",
    "file_type",
    "analysis_ids",
    "case_id",
    "detection_update",
)
RESCAN_RECORD_STATUSES = ("completed", "failed", "inconclusive", "cancelled")
RETAINED_SAMPLE_STATUSES = ("retained", "expired", "deleted", "missing", "corrupted")
CHANGE_CLASSIFICATIONS = (
    "newly_detected",
    "no_longer_detected",
    "verdict_changed",
    "risk_increased",
    "risk_decreased",
    "model_updated",
    "evidence_updated",
    "no_significant_change",
    "inconclusive_comparison",
)
SCHEDULE_STATUSES = ("enabled", "disabled")


def _in_clause(column: str, values: tuple[str, ...]) -> str:
    joined = ", ".join(f"'{v}'" for v in values)
    return f"{column} IN ({joined})"


class RetainedSample(Base, TimestampMixin, UUIDMixin):
    __tablename__ = "retained_samples"
    __table_args__ = (
        CheckConstraint(_in_clause("status", RETAINED_SAMPLE_STATUSES), name="retained_sample_status_is_known"),
        UniqueConstraint("sha256", name="uq_retained_samples_sha256"),
        Index("ix_retained_samples_status_expires", "status", "expires_at"),
        Index("ix_retained_samples_owner_created", "owner_id", "created_at"),
    )

    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    original_file_name: Mapped[str] = mapped_column(String(512), nullable=False)
    file_type: Mapped[str] = mapped_column(String(32), nullable=False)
    file_size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    mime_type: Mapped[str | None] = mapped_column(String(128), nullable=True)
    storage_ref: Mapped[str] = mapped_column(String(512), nullable=False)
    storage_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="retained", server_default="retained"
    )
    retained_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    cleanup_outcome: Mapped[str | None] = mapped_column(String(64), nullable=True)
    cleanup_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    source_analysis_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("analyses.external_id", ondelete="SET NULL"), nullable=True
    )
    owner_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    owner_username: Mapped[str | None] = mapped_column(String(64), nullable=True)
    metadata_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    rescan_records = relationship("RescanRecord", back_populates="retained_sample")


class RescanJob(Base, TimestampMixin, UUIDMixin):
    __tablename__ = "rescan_jobs"
    __table_args__ = (
        CheckConstraint(_in_clause("status", RESCAN_JOB_STATUSES), name="rescan_job_status_is_known"),
        CheckConstraint(_in_clause("job_type", RESCAN_JOB_TYPES), name="rescan_job_type_is_known"),
        CheckConstraint(_in_clause("criteria_type", RESCAN_CRITERIA_TYPES), name="rescan_job_criteria_is_known"),
        Index("ix_rescan_jobs_owner_created", "owner_id", "created_at"),
        Index("ix_rescan_jobs_status_created", "status", "created_at"),
        Index("ix_rescan_jobs_schedule", "schedule_id", "created_at"),
    )

    job_type: Mapped[str] = mapped_column(
        String(32), nullable=False, default="manual", server_default="manual"
    )
    criteria_type: Mapped[str] = mapped_column(String(64), nullable=False)
    criteria: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    config_snapshot: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="queued", server_default="queued"
    )
    requested_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    owner_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    owner_username: Mapped[str | None] = mapped_column(String(64), nullable=True)
    schedule_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("rescan_schedules.id", ondelete="SET NULL"), nullable=True
    )
    total_eligible: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    total_unavailable: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    processed_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    succeeded_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    failed_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    skipped_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    error_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    cancel_requested: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=false()
    )
    cancel_requested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    records = relationship("RescanRecord", back_populates="job", cascade="all, delete-orphan")
    schedule = relationship("RescanSchedule", back_populates="jobs", foreign_keys=[schedule_id])


class RescanSchedule(Base, TimestampMixin, UUIDMixin):
    __tablename__ = "rescan_schedules"
    __table_args__ = (
        CheckConstraint(_in_clause("status", SCHEDULE_STATUSES), name="rescan_schedule_status_is_known"),
        CheckConstraint(_in_clause("criteria_type", RESCAN_CRITERIA_TYPES), name="rescan_schedule_criteria_is_known"),
        Index("ix_rescan_schedules_status_next", "status", "next_run_at"),
    )

    name: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="disabled", server_default="disabled"
    )
    criteria_type: Mapped[str] = mapped_column(String(64), nullable=False)
    criteria: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    interval_minutes: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1440, server_default="1440"
    )
    max_samples_per_run: Mapped[int] = mapped_column(
        Integer, nullable=False, default=100, server_default="100"
    )
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_job_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("rescan_jobs.id", ondelete="SET NULL"), nullable=True
    )
    owner_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    owner_username: Mapped[str | None] = mapped_column(String(64), nullable=True)
    enabled_by: Mapped[str | None] = mapped_column(String(128), nullable=True)

    jobs = relationship("RescanJob", back_populates="schedule", foreign_keys="RescanJob.schedule_id")


class RescanRecord(Base, TimestampMixin, UUIDMixin):
    __tablename__ = "rescan_records"
    __table_args__ = (
        CheckConstraint(_in_clause("status", RESCAN_RECORD_STATUSES), name="rescan_record_status_is_known"),
        Index("ix_rescan_records_job_created", "job_id", "created_at"),
        Index("ix_rescan_records_original_created", "original_analysis_id", "created_at"),
        Index("ix_rescan_records_sample_created", "sample_sha256", "created_at"),
        UniqueConstraint("job_id", "sample_sha256", "config_digest", name="uq_rescan_job_sample_config"),
    )

    job_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("rescan_jobs.id", ondelete="CASCADE"), nullable=False
    )
    original_analysis_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("analyses.external_id", ondelete="SET NULL"), nullable=True
    )
    retained_sample_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("retained_samples.id", ondelete="SET NULL"), nullable=True
    )
    sample_sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    file_name: Mapped[str] = mapped_column(String(512), nullable=False)
    file_type: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    original_verdict: Mapped[str | None] = mapped_column(String(32), nullable=True)
    rescan_verdict: Mapped[str | None] = mapped_column(String(32), nullable=True)
    original_risk_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    rescan_risk_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    original_risk_level: Mapped[str | None] = mapped_column(String(32), nullable=True)
    rescan_risk_level: Mapped[str | None] = mapped_column(String(32), nullable=True)
    model_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    model_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    model_digest: Mapped[str | None] = mapped_column(String(128), nullable=True)
    ruleset_digest: Mapped[str | None] = mapped_column(String(128), nullable=True)
    config_digest: Mapped[str] = mapped_column(String(128), nullable=False)
    config_snapshot: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    comparison_summary: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    change_classification: Mapped[str] = mapped_column(
        String(64), nullable=False, default="no_significant_change",
        server_default="no_significant_change",
    )
    original_snapshot: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    rescan_snapshot: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    job = relationship("RescanJob", back_populates="records")
    retained_sample = relationship("RetainedSample", back_populates="rescan_records")
    findings = relationship("RescanFinding", back_populates="record", cascade="all, delete-orphan")


class RescanFinding(Base, TimestampMixin, UUIDMixin):
    __tablename__ = "rescan_findings"
    __table_args__ = (
        CheckConstraint(_in_clause("classification", CHANGE_CLASSIFICATIONS), name="rescan_finding_class_is_known"),
        Index("ix_rescan_findings_record_created", "record_id", "created_at"),
        Index("ix_rescan_findings_case_created", "case_id", "created_at"),
    )

    record_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("rescan_records.id", ondelete="CASCADE"), nullable=False
    )
    job_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("rescan_jobs.id", ondelete="CASCADE"), nullable=False
    )
    original_analysis_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("analyses.external_id", ondelete="SET NULL"), nullable=True
    )
    sample_sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    classification: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(
        String(32), nullable=False, default="info", server_default="info"
    )
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    details: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    evidence_refs: Mapped[list[dict]] = mapped_column(JSON, nullable=False, default=list)
    rule_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    model_identity: Mapped[str | None] = mapped_column(String(256), nullable=True)
    case_id: Mapped[str | None] = mapped_column(String(64), nullable=True)

    record = relationship("RescanRecord", back_populates="findings")


__all__ = [
    "CHANGE_CLASSIFICATIONS",
    "RESCAN_CRITERIA_TYPES",
    "RESCAN_JOB_STATUSES",
    "RESCAN_JOB_TYPES",
    "RESCAN_RECORD_STATUSES",
    "RETAINED_SAMPLE_STATUSES",
    "SCHEDULE_STATUSES",
    "RetainedSample",
    "RescanFinding",
    "RescanJob",
    "RescanRecord",
    "RescanSchedule",
]
