"""sample similarity fingerprints

Revision ID: s3m1l4r1t7y0
Revises: i9j0k1l2m3n4
Create Date: 2026-11-27 12:00:00.000000

Why this exists
---------------

Phase 4 adds cross-analysis sample similarity and clustering. To find
structurally related samples even when their SHA-256 hashes differ, similarity
fingerprints are projected into a queryable table.

``sample_fingerprints`` holds one row per (sample, algorithm):

* ``sample_sha256`` -- references ``file_samples.sha256`` (the content-addressed
  sample row).
* ``analysis_id`` -- the analysis that produced the fingerprint
  (``analyses.external_id``), nullable when backfilled outside a live run.
* ``file_type`` / ``file_subtype`` -- the detected format at fingerprint time,
  so incompatible formats are never compared.
* ``algorithm`` / ``algorithm_version`` -- the fingerprint algorithm
  (``sha256_exact``, ``simhash``, or ``tlsh`` when the optional tlsh package is
  installed).
* ``fingerprint_value`` -- the fingerprint string used for matching.
* ``feature_summary`` -- bounded JSON of salient shared characteristics so the
  UI can explain *why* two samples are similar without re-hydrating the full
  feature vector.
* ``similarity_threshold`` -- the distance/similarity threshold at which this
  fingerprint matches another of the same algorithm.

A unique constraint on ``(sample_sha256, algorithm)`` makes fingerprint
generation idempotent: re-fingerprinting a sample under one algorithm replaces
its row without creating duplicates. Indexes on
``(algorithm, fingerprint_value)`` and ``analysis_id`` keep nearest-neighbour
queries index-backed and bounded.

Nothing here stores malware binaries. Fingerprints are derivable summaries,
never file content. The existing default sample-deletion policy is unchanged:
fingerprints outlive the sample so historical analyses remain comparable.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "s3m1l4r1t7y0"
down_revision: Union[str, None] = "i9j0k1l2m3n4"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

FINGERPRINT_ALGORITHMS = ("sha256_exact", "simhash", "tlsh")


def upgrade() -> None:
    op.create_table(
        "sample_fingerprints",
        sa.Column("sample_sha256", sa.String(length=64), nullable=False),
        sa.Column("analysis_id", sa.String(length=64), nullable=True),
        sa.Column("file_type", sa.String(length=32), nullable=False),
        sa.Column("file_subtype", sa.String(length=32), nullable=True),
        sa.Column("algorithm", sa.String(length=32), nullable=False),
        sa.Column("algorithm_version", sa.String(length=32), nullable=False),
        sa.Column("fingerprint_value", sa.Text(), nullable=False),
        sa.Column("feature_summary", sa.JSON(), nullable=True),
        sa.Column("similarity_threshold", sa.Float(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["sample_sha256"],
            ["file_samples.sha256"],
            name="fk_sample_fingerprints_sample",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_sample_fingerprints")),
        sa.UniqueConstraint(
            "sample_sha256",
            "algorithm",
            name="uq_sample_fingerprint_sample_algo",
        ),
        sa.CheckConstraint(
            "algorithm IN ('sha256_exact', 'simhash', 'tlsh')",
            name="fingerprint_algorithm_is_known",
        ),
    )
    with op.batch_alter_table("sample_fingerprints", schema=None) as batch_op:
        batch_op.create_index(
            "ix_sample_fingerprints_sample_sha256",
            ["sample_sha256"],
            unique=False,
        )
        batch_op.create_index(
            "ix_sample_fingerprints_fingerprint_value",
            ["fingerprint_value"],
            unique=False,
        )
        batch_op.create_index(
            "ix_sample_fingerprints_algorithm_value",
            ["algorithm", "fingerprint_value"],
            unique=False,
        )


def downgrade() -> None:
    op.drop_table("sample_fingerprints")
