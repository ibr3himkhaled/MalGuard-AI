"""cross-analysis IOC observation index

Revision ID: i9j0k1l2m3n4
Revises: e7f3a9c1d2b4
Create Date: 2026-11-27 11:00:00.000000

Why this exists
---------------

Phase 3 adds a cross-analysis IOC pivot and threat graph. To pivot efficiently
from one indicator to every accessible analysis, sample, and case that
references it, the IOC observations produced during analysis (Phase 1 durable
evidence) are projected into a queryable index.

``ioc_observations`` holds one row per (analysis, indicator type, normalized
value):

* ``indicator_type`` / ``normalized_value`` -- the normalized lookup key, so
  the same domain/IP/hash seen across analyses matches exactly.
* ``analysis_id`` -- the public analysis id, ownership-scoped at read time.
* ``evidence_id`` -- reference back to the Phase 1 persistent evidence row
  (no payload duplication).
* ``source_engine``, ``confidence``, ``confidence_basis``, ``provenance``,
  ``first_observed_at``, ``last_observed_at`` -- enough context to pivot
  without re-hydrating the full evidence envelope.

A unique constraint on ``(analysis_id, indicator_type, normalized_value)``
makes indexing idempotent: re-indexing an analysis replaces its observations
without creating duplicates. Indexes on ``(indicator_type, normalized_value)``
and ``analysis_id`` keep pivot and graph queries index-backed and bounded.

Nothing here stores malware binaries or changes Phase 1 retention policy.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "i9j0k1l2m3n4"
down_revision: Union[str, None] = "e7f3a9c1d2b4"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

IOC_TYPES = ("sha256", "sha1", "md5", "ipv4", "ipv6", "domain", "url")


def upgrade() -> None:
    op.create_table(
        "ioc_observations",
        sa.Column("analysis_id", sa.String(length=64), nullable=False),
        sa.Column("indicator_type", sa.String(length=32), nullable=False),
        sa.Column("normalized_value", sa.Text(), nullable=False),
        sa.Column("original_value", sa.Text(), nullable=True),
        sa.Column("evidence_id", sa.String(length=128), nullable=True),
        sa.Column("source_engine", sa.String(length=64), nullable=True),
        sa.Column("confidence", sa.String(length=32), nullable=True),
        sa.Column("confidence_basis", sa.Text(), nullable=True),
        sa.Column("provenance", sa.Text(), nullable=True),
        sa.Column("first_observed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_observed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_ioc_observations")),
        sa.UniqueConstraint(
            "analysis_id",
            "indicator_type",
            "normalized_value",
            name="uq_ioc_observation_analysis_type_value",
        ),
        sa.CheckConstraint(
            "indicator_type IN ('sha256', 'sha1', 'md5', 'ipv4', 'ipv6', 'domain', 'url')",
            name="ioc_type_is_known",
        ),
    )
    with op.batch_alter_table("ioc_observations", schema=None) as batch_op:
        batch_op.create_index(
            "ix_ioc_observations_indicator",
            ["indicator_type", "normalized_value"],
            unique=False,
        )
        batch_op.create_index(
            "ix_ioc_observations_analysis",
            ["analysis_id"],
            unique=False,
        )


def downgrade() -> None:
    op.drop_table("ioc_observations")
