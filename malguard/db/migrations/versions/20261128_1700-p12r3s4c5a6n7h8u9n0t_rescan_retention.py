"""Phase 12 retro-hunt, rescan history, managed retention, and scheduling.

Durable tables for:
- managed retained samples (default off, metadata only; bytes in managed store)
- retro-hunt jobs and optional schedules
- immutable rescan records and change findings

Original analyses remain immutable; rescan records reference them.
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "p12r3s4c5a6n7h8u9n0t"
down_revision = "p11a1t2t3r4i5b6u7"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "retained_samples",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("original_file_name", sa.String(length=512), nullable=False),
        sa.Column("file_type", sa.String(length=32), nullable=False),
        sa.Column("file_size", sa.BigInteger(), nullable=False),
        sa.Column("mime_type", sa.String(length=128), nullable=True),
        sa.Column("storage_ref", sa.String(length=512), nullable=False),
        sa.Column("storage_digest", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="retained"),
        sa.Column("retained_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cleanup_outcome", sa.String(length=64), nullable=True),
        sa.Column("cleanup_error", sa.Text(), nullable=True),
        sa.Column("source_analysis_id", sa.String(length=64), nullable=True),
        sa.Column("owner_id", sa.Uuid(), nullable=True),
        sa.Column("owner_username", sa.String(length=64), nullable=True),
        sa.Column("metadata_json", sa.JSON(), nullable=True),
        sa.CheckConstraint(
            "status IN ('retained','expired','deleted','missing','corrupted')",
            name="retained_sample_status_is_known",
        ),
        sa.ForeignKeyConstraint(["owner_id"], ["users.id"], name=op.f("fk_retained_samples_owner_id_users"), ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["source_analysis_id"], ["analyses.external_id"], name=op.f("fk_retained_samples_source_analysis_id_analyses"), ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_retained_samples")),
        sa.UniqueConstraint("sha256", name="uq_retained_samples_sha256"),
    )
    op.create_index("ix_retained_samples_status_expires", "retained_samples", ["status", "expires_at"])
    op.create_index("ix_retained_samples_owner_created", "retained_samples", ["owner_id", "created_at"])

    op.create_table(
        "rescan_schedules",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False, server_default="disabled"),
        sa.Column("criteria_type", sa.String(length=64), nullable=False),
        sa.Column("criteria", sa.JSON(), nullable=False),
        sa.Column("interval_minutes", sa.Integer(), nullable=False, server_default="1440"),
        sa.Column("max_samples_per_run", sa.Integer(), nullable=False, server_default="100"),
        sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_job_id", sa.Uuid(), nullable=True),
        sa.Column("owner_id", sa.Uuid(), nullable=True),
        sa.Column("owner_username", sa.String(length=64), nullable=True),
        sa.Column("enabled_by", sa.String(length=128), nullable=True),
        sa.CheckConstraint("status IN ('enabled','disabled')", name="rescan_schedule_status_is_known"),
        sa.CheckConstraint(
            "criteria_type IN ('all_eligible_retained','date_range','file_type','analysis_ids','case_id','detection_update')",
            name="rescan_schedule_criteria_is_known",
        ),
        sa.ForeignKeyConstraint(["owner_id"], ["users.id"], name=op.f("fk_rescan_schedules_owner_id_users"), ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_rescan_schedules")),
    )
    op.create_index("ix_rescan_schedules_status_next", "rescan_schedules", ["status", "next_run_at"])

    op.create_table(
        "rescan_jobs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("job_type", sa.String(length=32), nullable=False, server_default="manual"),
        sa.Column("criteria_type", sa.String(length=64), nullable=False),
        sa.Column("criteria", sa.JSON(), nullable=False),
        sa.Column("config_snapshot", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="queued"),
        sa.Column("requested_by", sa.String(length=128), nullable=True),
        sa.Column("owner_id", sa.Uuid(), nullable=True),
        sa.Column("owner_username", sa.String(length=64), nullable=True),
        sa.Column("schedule_id", sa.Uuid(), nullable=True),
        sa.Column("total_eligible", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("total_unavailable", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("processed_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("succeeded_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("failed_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("skipped_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("error_summary", sa.Text(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cancel_requested", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("cancel_requested_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_heartbeat_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "status IN ('queued','running','completed','completed_with_errors','cancelled','failed')",
            name="rescan_job_status_is_known",
        ),
        sa.CheckConstraint("job_type IN ('manual','one_time','recurring','detection_update')", name="rescan_job_type_is_known"),
        sa.CheckConstraint(
            "criteria_type IN ('all_eligible_retained','date_range','file_type','analysis_ids','case_id','detection_update')",
            name="rescan_job_criteria_is_known",
        ),
        sa.ForeignKeyConstraint(["owner_id"], ["users.id"], name=op.f("fk_rescan_jobs_owner_id_users"), ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["schedule_id"], ["rescan_schedules.id"], name=op.f("fk_rescan_jobs_schedule_id_rescan_schedules"), ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_rescan_jobs")),
    )
    op.create_index("ix_rescan_jobs_owner_created", "rescan_jobs", ["owner_id", "created_at"])
    op.create_index("ix_rescan_jobs_status_created", "rescan_jobs", ["status", "created_at"])
    op.create_index("ix_rescan_jobs_schedule", "rescan_jobs", ["schedule_id", "created_at"])

    with op.batch_alter_table("rescan_schedules") as batch_op:
        batch_op.create_foreign_key(
            op.f("fk_rescan_schedules_last_job_id_rescan_jobs"),
            "rescan_jobs",
            ["last_job_id"],
            ["id"],
            ondelete="SET NULL",
        )

    op.create_table(
        "rescan_records",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("job_id", sa.Uuid(), nullable=False),
        sa.Column("original_analysis_id", sa.String(length=64), nullable=True),
        sa.Column("retained_sample_id", sa.Uuid(), nullable=True),
        sa.Column("sample_sha256", sa.String(length=64), nullable=False),
        sa.Column("file_name", sa.String(length=512), nullable=False),
        sa.Column("file_type", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("original_verdict", sa.String(length=32), nullable=True),
        sa.Column("rescan_verdict", sa.String(length=32), nullable=True),
        sa.Column("original_risk_score", sa.Float(), nullable=True),
        sa.Column("rescan_risk_score", sa.Float(), nullable=True),
        sa.Column("original_risk_level", sa.String(length=32), nullable=True),
        sa.Column("rescan_risk_level", sa.String(length=32), nullable=True),
        sa.Column("model_name", sa.String(length=128), nullable=True),
        sa.Column("model_version", sa.String(length=64), nullable=True),
        sa.Column("model_digest", sa.String(length=128), nullable=True),
        sa.Column("ruleset_digest", sa.String(length=128), nullable=True),
        sa.Column("config_digest", sa.String(length=128), nullable=False),
        sa.Column("config_snapshot", sa.JSON(), nullable=False),
        sa.Column("comparison_summary", sa.JSON(), nullable=True),
        sa.Column("change_classification", sa.String(length=64), nullable=False, server_default="no_significant_change"),
        sa.Column("original_snapshot", sa.JSON(), nullable=True),
        sa.Column("rescan_snapshot", sa.JSON(), nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("status IN ('completed','failed','inconclusive','cancelled')", name="rescan_record_status_is_known"),
        sa.ForeignKeyConstraint(["job_id"], ["rescan_jobs.id"], name=op.f("fk_rescan_records_job_id_rescan_jobs"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["original_analysis_id"], ["analyses.external_id"], name=op.f("fk_rescan_records_original_analysis_id_analyses"), ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["retained_sample_id"], ["retained_samples.id"], name=op.f("fk_rescan_records_retained_sample_id_retained_samples"), ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_rescan_records")),
        sa.UniqueConstraint("job_id", "sample_sha256", "config_digest", name="uq_rescan_job_sample_config"),
    )
    op.create_index("ix_rescan_records_job_created", "rescan_records", ["job_id", "created_at"])
    op.create_index("ix_rescan_records_original_created", "rescan_records", ["original_analysis_id", "created_at"])
    op.create_index("ix_rescan_records_sample_created", "rescan_records", ["sample_sha256", "created_at"])
    op.create_index("ix_rescan_records_sample_sha256", "rescan_records", ["sample_sha256"])

    op.create_table(
        "rescan_findings",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("record_id", sa.Uuid(), nullable=False),
        sa.Column("job_id", sa.Uuid(), nullable=False),
        sa.Column("original_analysis_id", sa.String(length=64), nullable=True),
        sa.Column("sample_sha256", sa.String(length=64), nullable=False),
        sa.Column("classification", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False, server_default="info"),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("details", sa.JSON(), nullable=True),
        sa.Column("evidence_refs", sa.JSON(), nullable=False),
        sa.Column("rule_id", sa.String(length=128), nullable=True),
        sa.Column("model_identity", sa.String(length=256), nullable=True),
        sa.Column("case_id", sa.String(length=64), nullable=True),
        sa.CheckConstraint(
            "classification IN ('newly_detected','no_longer_detected','verdict_changed','risk_increased','risk_decreased','model_updated','evidence_updated','no_significant_change','inconclusive_comparison')",
            name="rescan_finding_class_is_known",
        ),
        sa.ForeignKeyConstraint(["job_id"], ["rescan_jobs.id"], name=op.f("fk_rescan_findings_job_id_rescan_jobs"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["original_analysis_id"], ["analyses.external_id"], name=op.f("fk_rescan_findings_original_analysis_id_analyses"), ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["record_id"], ["rescan_records.id"], name=op.f("fk_rescan_findings_record_id_rescan_records"), ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_rescan_findings")),
    )
    op.create_index("ix_rescan_findings_record_created", "rescan_findings", ["record_id", "created_at"])
    op.create_index("ix_rescan_findings_case_created", "rescan_findings", ["case_id", "created_at"])
    op.create_index("ix_rescan_findings_sample_sha256", "rescan_findings", ["sample_sha256"])


def downgrade() -> None:
    op.drop_index("ix_rescan_findings_sample_sha256", table_name="rescan_findings")
    op.drop_index("ix_rescan_findings_case_created", table_name="rescan_findings")
    op.drop_index("ix_rescan_findings_record_created", table_name="rescan_findings")
    op.drop_table("rescan_findings")
    op.drop_index("ix_rescan_records_sample_sha256", table_name="rescan_records")
    op.drop_index("ix_rescan_records_sample_created", table_name="rescan_records")
    op.drop_index("ix_rescan_records_original_created", table_name="rescan_records")
    op.drop_index("ix_rescan_records_job_created", table_name="rescan_records")
    op.drop_table("rescan_records")
    # SQLite cannot ALTER constraints directly; batch mode rebuilds the table
    # while preserving its rows and the same downgrade semantics on all dialects.
    with op.batch_alter_table("rescan_schedules") as batch_op:
        batch_op.drop_constraint(
            op.f("fk_rescan_schedules_last_job_id_rescan_jobs"), type_="foreignkey"
        )
    op.drop_index("ix_rescan_jobs_schedule", table_name="rescan_jobs")
    op.drop_index("ix_rescan_jobs_status_created", table_name="rescan_jobs")
    op.drop_index("ix_rescan_jobs_owner_created", table_name="rescan_jobs")
    op.drop_table("rescan_jobs")
    op.drop_index("ix_rescan_schedules_status_next", table_name="rescan_schedules")
    op.drop_table("rescan_schedules")
    op.drop_index("ix_retained_samples_owner_created", table_name="retained_samples")
    op.drop_index("ix_retained_samples_status_expires", table_name="retained_samples")
    op.drop_table("retained_samples")
