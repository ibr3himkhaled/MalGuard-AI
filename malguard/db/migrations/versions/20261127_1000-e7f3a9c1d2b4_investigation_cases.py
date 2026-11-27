"""investigation cases

Revision ID: e7f3a9c1d2b4
Revises: d5a1e7c3b9f2
Create Date: 2026-11-27 10:00:00.000000

Why this exists
---------------

Phase 1 made the database the durable source of truth for Security Intelligence
evidence. Investigation cases extend that principle: a case, the analyses linked
to it, the analyst notes on it, and the timeline events recorded for it all live
in the database so they survive restarts and are owned like analyses.

``investigation_cases`` holds one row per case (title, description, status,
owner, timestamps). ``case_analyses`` links cases to existing analyses without
duplicating or deleting them. ``case_notes`` holds analyst notes. ``case_timeline_events``
records case actions chronologically so a timeline can be rebuilt from the
database rather than from memory.

Nothing here stores an uploaded sample binary. Samples are still deleted after
analysis by default, and quarantine remains opt-in and copy-only.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "e7f3a9c1d2b4"
down_revision: Union[str, None] = "d5a1e7c3b9f2"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

CASE_STATUSES = ("open", "in_progress", "closed")


def upgrade() -> None:
    op.create_table(
        "investigation_cases",
        sa.Column("case_number", sa.String(length=32), nullable=False),
        sa.Column("title", sa.String(length=256), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("owner_id", sa.Uuid(), nullable=True),
        sa.Column("owner_username", sa.String(length=64), nullable=True),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["owner_id"],
            ["users.id"],
            name="fk_cases_owner",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_investigation_cases")),
        sa.CheckConstraint(
            "status IN ('open', 'in_progress', 'closed')",
            name="case_status_is_known",
        ),
    )
    with op.batch_alter_table("investigation_cases", schema=None) as batch_op:
        batch_op.create_index(
            "ix_cases_owner_created", ["owner_id", "created_at"], unique=False
        )
        batch_op.create_index(
            "ix_cases_status_created", ["status", "created_at"], unique=False
        )
        batch_op.create_index(
            "ix_investigation_cases_case_number",
            ["case_number"],
            unique=True,
        )

    op.create_table(
        "case_analyses",
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("analysis_id", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["case_id"],
            ["investigation_cases.id"],
            name="fk_case_analyses_case",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_case_analyses")),
        sa.UniqueConstraint(
            "case_id", "analysis_id", name="uq_case_analysis"
        ),
    )
    with op.batch_alter_table("case_analyses", schema=None) as batch_op:
        batch_op.create_index(
            "ix_case_analyses_analysis", ["analysis_id"], unique=False
        )

    op.create_table(
        "case_notes",
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("created_by", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["case_id"],
            ["investigation_cases.id"],
            name="fk_case_notes_case",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_case_notes")),
    )

    op.create_table(
        "case_timeline_events",
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("actor", sa.String(length=64), nullable=True),
        sa.Column("reference_id", sa.String(length=128), nullable=True),
        sa.Column("details", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["case_id"],
            ["investigation_cases.id"],
            name="fk_case_timeline_events_case",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_case_timeline_events")),
    )
    with op.batch_alter_table("case_timeline_events", schema=None) as batch_op:
        batch_op.create_index(
            "ix_case_timeline_events_case_created",
            ["case_id", "created_at"],
            unique=False,
        )


def downgrade() -> None:
    op.drop_table("case_timeline_events")
    op.drop_table("case_notes")
    op.drop_table("case_analyses")
    op.drop_table("investigation_cases")
