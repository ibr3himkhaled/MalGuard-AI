"""durable security intelligence evidence

Revision ID: d5a1e7c3b9f2
Revises: b2d84c1af307
Create Date: 2026-11-27 09:00:00.000000

Why this exists
---------------

The Security Intelligence observability payload lived only in the M11
in-memory overlay: 256 analyses, FIFO, gone on restart. That is a cache, and
evidence that disappears on restart cannot be investigated. The two tables
here make the payload durable and add a normalized, bounded-retrieval
projection without changing the API dictionary consumers already read.

``security_intelligence_runs.payload`` is the exact serialized
``security_intelligence`` object. ``security_intelligence_evidence`` holds one
row per observation for filtering and pagination. Both are written in the same
transaction; a projection failure is recorded on the run and the payload still
carries every observation.

Nothing here stores an uploaded sample or a quarantine copy. The sample binary
is still deleted after analysis, and quarantine remains an opt-in, copy-only
side effect with its own lifetime.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "d5a1e7c3b9f2"
down_revision: Union[str, None] = "b2d84c1af307"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "security_intelligence_runs",
        sa.Column("analysis_id", sa.Uuid(), nullable=False),
        sa.Column("file_sha256", sa.String(length=64), nullable=True),
        sa.Column("file_type", sa.String(length=32), nullable=True),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("evidence_count", sa.Integer(), nullable=False),
        sa.Column("persistence_error", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["analysis_id"],
            ["analyses.id"],
            name="fk_si_runs_analysis",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_security_intelligence_runs")),
    )
    with op.batch_alter_table("security_intelligence_runs", schema=None) as batch_op:
        batch_op.create_index(
            "ix_si_runs_analysis_id", ["analysis_id"], unique=True
        )

    op.create_table(
        "security_intelligence_evidence",
        sa.Column("run_id", sa.Uuid(), nullable=False),
        sa.Column("analysis_id", sa.Uuid(), nullable=False),
        sa.Column("evidence_id", sa.String(length=64), nullable=False),
        sa.Column("ordinal", sa.Integer(), nullable=False),
        sa.Column("engine", sa.String(length=64), nullable=False),
        sa.Column("engine_version", sa.String(length=64), nullable=True),
        sa.Column("component", sa.String(length=64), nullable=False),
        sa.Column("finding_type", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("confidence", sa.String(length=32), nullable=False),
        sa.Column("confidence_basis", sa.Text(), nullable=True),
        sa.Column("source", sa.String(length=32), nullable=False),
        sa.Column("indicator_type", sa.String(length=32), nullable=True),
        sa.Column("indicator_value", sa.Text(), nullable=True),
        sa.Column("attck_technique_id", sa.String(length=32), nullable=True),
        sa.Column("observed_at", sa.String(length=64), nullable=True),
        sa.Column("raw_evidence_reference", sa.Text(), nullable=True),
        sa.Column("related_evidence_ids", sa.JSON(), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["analysis_id"],
            ["analyses.id"],
            name="fk_si_evidence_analysis",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["run_id"],
            ["security_intelligence_runs.id"],
            name="fk_si_evidence_run",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_security_intelligence_evidence")),
        sa.UniqueConstraint(
            "analysis_id",
            "evidence_id",
            name="uq_si_evidence_analysis_evidence",
        ),
    )
    with op.batch_alter_table("security_intelligence_evidence", schema=None) as batch_op:
        batch_op.create_index(
            "ix_si_evidence_analysis_engine",
            ["analysis_id", "engine"],
            unique=False,
        )
        batch_op.create_index(
            "ix_si_evidence_analysis_ordinal",
            ["analysis_id", "ordinal"],
            unique=False,
        )


def downgrade() -> None:
    op.drop_table("security_intelligence_evidence")
    op.drop_table("security_intelligence_runs")
