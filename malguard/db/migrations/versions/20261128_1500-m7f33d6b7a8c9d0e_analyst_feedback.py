"""Persistent analyst feedback model.

Phase 7 adds durable analyst feedback so reviewers can confirm or dispute
MalGuard analysis verdicts, record false positives and false negatives, and
build a reliable feedback dataset for future model evaluation.

Design decisions:

* Feedback is associated with the exact analysis and prediction context it
  reviews -- system verdict, risk level/score, ML prediction, model name and
  version, route and file type are all snapshotted at review time so they are
  never affected by later model updates.
* Feedback never modifies the original verdict, risk score, or ML prediction.
  It is a separate, clearly-labelled analyst assessment.
* One feedback record per analysis per analyst -- duplicate submissions for the
  same (analysis, analyst) pair are rejected rather than silently overwritten.
* Updates and deletions are tracked through an append-only audit trail
  (``feedback_audit`` table) so review history is preserved.
* Feedback is ownership-scoped: an analyst can only submit, view, update or
  delete their own feedback; administrators see all.
* Nothing here retrains models, changes verdicts, or promotes candidates.
  Automatic retraining is explicitly out of scope for this phase.
"""

from __future__ import annotations

from datetime import datetime
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "m7f33d6b7a8c9d0e"
down_revision: Union[str, None] = "m6w4t6c4l6i5s7t8"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

FEEDBACK_ASSESSMENTS = (
    "confirmed_correct",
    "false_positive",
    "false_negative",
    "inconclusive",
)

FEEDBACK_CATEGORIES = (
    "confirmed_correct",
    "false_positive",
    "false_negative",
    "inconclusive",
)


def upgrade() -> None:
    op.create_table(
        "analyst_feedback",
        sa.Column("analysis_id", sa.String(length=64), nullable=False),
        sa.Column("analyst_user_id", sa.String(length=64), nullable=True),
        sa.Column("analyst_username", sa.String(length=64), nullable=False),
        sa.Column("system_verdict", sa.String(length=32), nullable=False),
        sa.Column("system_risk_level", sa.String(length=16), nullable=True),
        sa.Column("system_risk_score", sa.Float(), nullable=True),
        sa.Column("system_is_scored", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("ml_prediction", sa.Integer(), nullable=True),
        sa.Column("ml_confidence", sa.Float(), nullable=True),
        sa.Column("model_name", sa.String(length=128), nullable=True),
        sa.Column("model_version", sa.String(length=32), nullable=True),
        sa.Column("model_route", sa.String(length=64), nullable=True),
        sa.Column("file_type", sa.String(length=32), nullable=False),
        sa.Column("assessment", sa.String(length=32), nullable=False),
        sa.Column("category", sa.String(length=32), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("tags", sa.JSON(), nullable=False, server_default="[]"),
        sa.Column("reviewer_confidence", sa.String(length=16), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_analyst_feedback")),
        sa.UniqueConstraint(
            "analysis_id",
            "analyst_user_id",
            name="uq_analyst_feedback_analysis_analyst",
        ),
        sa.CheckConstraint(
            "assessment IN ('confirmed_correct', 'false_positive', 'false_negative', 'inconclusive')",
            name="feedback_assessment_is_known",
        ),
        sa.CheckConstraint(
            "category IN ('confirmed_correct', 'false_positive', 'false_negative', 'inconclusive')",
            name="feedback_category_is_known",
        ),
        sa.ForeignKeyConstraint(
            ["analysis_id"],
            ["analyses.external_id"],
            name=op.f("fk_analyst_feedback_analysis_id"),
            ondelete="CASCADE",
        ),
    )
    with op.batch_alter_table("analyst_feedback", schema=None) as batch_op:
        batch_op.create_index(
            "ix_analyst_feedback_analysis", ["analysis_id"], unique=False
        )
        batch_op.create_index(
            "ix_analyst_feedback_analyst", ["analyst_user_id"], unique=False
        )
        batch_op.create_index(
            "ix_analyst_feedback_assessment", ["assessment"], unique=False
        )
        batch_op.create_index(
            "ix_analyst_feedback_category", ["category"], unique=False
        )
        batch_op.create_index(
            "ix_analyst_feedback_model", ["model_name", "model_version"], unique=False
        )
        batch_op.create_index(
            "ix_analyst_feedback_file_type", ["file_type"], unique=False
        )
        batch_op.create_index(
            "ix_analyst_feedback_created", ["created_at"], unique=False
        )

    op.create_table(
        "feedback_audit",
        sa.Column("feedback_id", sa.String(length=64), nullable=False),
        sa.Column("action", sa.String(length=32), nullable=False),
        sa.Column("actor", sa.String(length=128), nullable=True),
        sa.Column("previous", sa.JSON(), nullable=True),
        sa.Column("current", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_feedback_audit")),
        sa.CheckConstraint(
            "action IN ('created', 'updated', 'deleted')",
            name="feedback_audit_action_is_known",
        ),
    )
    with op.batch_alter_table("feedback_audit", schema=None) as batch_op:
        batch_op.create_index(
            "ix_feedback_audit_feedback_id", ["feedback_id"], unique=False
        )
        batch_op.create_index(
            "ix_feedback_audit_created", ["created_at"], unique=False
        )


def downgrade() -> None:
    op.drop_table("feedback_audit")
    op.drop_table("analyst_feedback")
