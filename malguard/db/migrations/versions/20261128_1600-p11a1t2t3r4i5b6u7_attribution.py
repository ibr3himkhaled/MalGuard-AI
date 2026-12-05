"""Phase 11 attribution persistence.

Adds durable, evidence-backed malware family/campaign attribution records.
Attribution is conservative and append-only by version: analyst reviews are
stored separately and never overwrite original system attributions.
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "p11a1t2t3r4i5b6u7"
down_revision = "m7f33d6b7a8c9d0e"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "malware_families",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("name", sa.String(length=256), nullable=False),
        sa.Column("name_normalized", sa.String(length=256), nullable=False),
        sa.Column("verified", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("source", sa.String(length=64), nullable=False, server_default="system"),
        sa.Column("provenance", sa.JSON(), nullable=True),
        sa.Column("description", sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_malware_families")),
        sa.UniqueConstraint("name_normalized", name="uq_malware_families_name_normalized"),
    )
    op.create_index("ix_malware_families_verified", "malware_families", ["verified"])

    op.create_table(
        "campaigns",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("campaign_key", sa.String(length=128), nullable=False),
        sa.Column("name", sa.String(length=256), nullable=False),
        sa.Column("name_normalized", sa.String(length=256), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="candidate"),
        sa.Column("verified", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("source", sa.String(length=64), nullable=False, server_default="system"),
        sa.Column("first_observed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_observed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("summary", sa.JSON(), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_campaigns")),
        sa.UniqueConstraint("campaign_key", name="uq_campaigns_campaign_key"),
    )
    op.create_index("ix_campaigns_status", "campaigns", ["status"])

    op.create_table(
        "analysis_attributions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("analysis_id", sa.String(length=64), nullable=False),
        sa.Column("kind", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("family_id", sa.Uuid(), nullable=True),
        sa.Column("campaign_id", sa.Uuid(), nullable=True),
        sa.Column("candidate_label", sa.String(length=256), nullable=True),
        sa.Column("confidence_level", sa.String(length=16), nullable=False, server_default="none"),
        sa.Column("confidence_score", sa.Float(), nullable=False, server_default="0"),
        sa.Column("confidence_explanation", sa.Text(), nullable=True),
        sa.Column("supporting_evidence", sa.JSON(), nullable=False),
        sa.Column("conflicting_evidence", sa.JSON(), nullable=False),
        sa.Column("source_types", sa.JSON(), nullable=False),
        sa.Column("related_techniques", sa.JSON(), nullable=False),
        sa.Column("related_iocs", sa.JSON(), nullable=False),
        sa.Column("similar_samples", sa.JSON(), nullable=False),
        sa.Column("method", sa.String(length=128), nullable=False, server_default="deterministic_heuristic_v1"),
        sa.Column("method_version", sa.String(length=32), nullable=False, server_default="1.0"),
        sa.Column("actor_type", sa.String(length=16), nullable=False, server_default="system"),
        sa.Column("actor", sa.String(length=128), nullable=True),
        sa.Column("is_current", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("supersedes_id", sa.Uuid(), nullable=True),
        sa.Column("details", sa.JSON(), nullable=True),
        sa.CheckConstraint("status IN ('Attributed','Candidate','Unknown','Inconclusive')", name="attribution_status_is_known"),
        sa.CheckConstraint("kind IN ('family','campaign')", name="attribution_kind_is_known"),
        sa.CheckConstraint("actor_type IN ('system','analyst')", name="attribution_actor_is_known"),
        sa.ForeignKeyConstraint(["analysis_id"], ["analyses.external_id"], name=op.f("fk_analysis_attributions_analysis_id_analyses"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["family_id"], ["malware_families.id"], name=op.f("fk_analysis_attributions_family_id_malware_families"), ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["campaign_id"], ["campaigns.id"], name=op.f("fk_analysis_attributions_campaign_id_campaigns"), ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["supersedes_id"], ["analysis_attributions.id"], name=op.f("fk_analysis_attributions_supersedes_id_analysis_attributions"), ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_analysis_attributions")),
    )
    op.create_index("ix_analysis_attributions_analysis", "analysis_attributions", ["analysis_id", "kind", "created_at"])
    op.create_index("ix_analysis_attributions_family", "analysis_attributions", ["family_id"])
    op.create_index("ix_analysis_attributions_campaign", "analysis_attributions", ["campaign_id"])
    op.create_index("ix_analysis_attributions_current", "analysis_attributions", ["analysis_id", "kind", "is_current"])

    op.create_table(
        "attribution_reviews",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("attribution_id", sa.Uuid(), nullable=False),
        sa.Column("analysis_id", sa.String(length=64), nullable=False),
        sa.Column("reviewer", sa.String(length=128), nullable=False),
        sa.Column("decision", sa.String(length=32), nullable=False),
        sa.Column("corrected_name", sa.String(length=256), nullable=True),
        sa.Column("corrected_kind", sa.String(length=32), nullable=True),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("machine_snapshot", sa.JSON(), nullable=True),
        sa.CheckConstraint("decision IN ('accept','reject','correct','inconclusive')", name="attribution_review_decision_is_known"),
        sa.ForeignKeyConstraint(["attribution_id"], ["analysis_attributions.id"], name=op.f("fk_attribution_reviews_attribution_id_analysis_attributions"), ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_attribution_reviews")),
    )
    op.create_index("ix_attribution_reviews_attribution", "attribution_reviews", ["attribution_id", "created_at"])
    op.create_index("ix_attribution_reviews_analysis", "attribution_reviews", ["analysis_id", "created_at"])


def downgrade() -> None:
    op.drop_index("ix_attribution_reviews_analysis", table_name="attribution_reviews")
    op.drop_index("ix_attribution_reviews_attribution", table_name="attribution_reviews")
    op.drop_table("attribution_reviews")
    op.drop_index("ix_analysis_attributions_current", table_name="analysis_attributions")
    op.drop_index("ix_analysis_attributions_campaign", table_name="analysis_attributions")
    op.drop_index("ix_analysis_attributions_family", table_name="analysis_attributions")
    op.drop_index("ix_analysis_attributions_analysis", table_name="analysis_attributions")
    op.drop_table("analysis_attributions")
    op.drop_index("ix_campaigns_status", table_name="campaigns")
    op.drop_table("campaigns")
    op.drop_index("ix_malware_families_verified", table_name="malware_families")
    op.drop_table("malware_families")
