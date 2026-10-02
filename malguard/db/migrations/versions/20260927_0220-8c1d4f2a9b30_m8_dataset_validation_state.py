"""m8 dataset validation state, integrity and manifest binding

Revision ID: 8c1d4f2a9b30
Revises: 1ec6034b4791
Create Date: 2026-09-27 02:20:00.000000

Why this exists
---------------

The M7 ``dataset_versions`` table could not tell "this dataset has zero
benign samples" from "nobody has counted the benign samples", and stored
health as a free-text ``health_status`` defaulting to the optimistic
``'unknown'``. Both defeat the point of a dataset registry: a consumer reading
the row cannot distinguish a measured fact from an unmeasured guess.

This revision:

* makes the three counts and ``class_balance`` **nullable**, so an uncounted
  dataset records NULL rather than a fabricated ``0``;
* replaces free-text health with the ``validation_state`` / ``validation_tier``
  vocabulary from :mod:`malguard.datasets.validation`, constrained by CHECK so
  a typo cannot be written;
* adds integrity counters (bytes, duplicates) that carry their own
  ``*_complete`` flag, because a bounded scan that stopped early must never be
  readable as a finished one;
* binds each row to the dataset manifest digest that describes the files it was
  derived from.

``health_status`` is **kept and backfilled, not dropped**: existing rows keep
their data, and the new columns become the source of truth. It is retained only
for backward compatibility with older readers.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "8c1d4f2a9b30"
down_revision: Union[str, None] = "1ec6034b4791"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

TABLE = "dataset_versions"

STATES = (
    "available",
    "missing",
    "validation_pending",
    "validated",
    "validation_failed",
    "unsupported",
)
TIERS = ("none", "probe", "structure", "schema", "labels", "integrity", "full")

#: Legacy M7 ``health_status`` -> M8 ``validation_state``.
#: Anything unrecognised is left NULL (unknown), never coerced to a good state.
LEGACY_MAP = {
    "healthy": "validated",
    "ok": "validated",
    "ready": "validated",
    "degraded": "validation_pending",
    "warning": "validation_pending",
    "pending": "validation_pending",
    "failed": "validation_failed",
    "unhealthy": "validation_failed",
    "error": "validation_failed",
    "missing": "missing",
    "not_found": "missing",
    "unsupported": "unsupported",
    "available": "available",
}


def _state_list() -> str:
    return ", ".join(f"'{s}'" for s in STATES)


def _tier_list() -> str:
    return ", ".join(f"'{t}'" for t in TIERS)


def upgrade() -> None:
    # -- counts: unknown is not zero ------------------------------------------
    # Dropping NOT NULL is not natively supported on SQLite, so this runs in
    # batch mode (table recreate there, plain ALTER elsewhere).
    with op.batch_alter_table(TABLE, schema=None) as batch_op:
        for col in ("file_count", "malware_count", "benign_count"):
            batch_op.alter_column(
                col, existing_type=sa.Integer(), nullable=True, existing_nullable=False
            )
        # health_status is deprecated, not dropped: it still holds M7 data.
        batch_op.alter_column(
            "health_status",
            existing_type=sa.String(length=32),
            nullable=True,
            existing_nullable=False,
        )

    op.add_column(TABLE, sa.Column("num_samples", sa.BigInteger(), nullable=True))
    op.add_column(TABLE, sa.Column("counts_known", sa.Boolean(), nullable=True))

    # -- validation vocabulary ------------------------------------------------
    op.add_column(TABLE, sa.Column("validation_state", sa.String(length=32), nullable=True))
    op.add_column(
        TABLE, sa.Column("validation_tier", sa.String(length=32), nullable=True)
    )
    op.add_column(
        TABLE,
        sa.Column("validation_checked_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(TABLE, sa.Column("validation_complete", sa.Boolean(), nullable=True))
    op.add_column(TABLE, sa.Column("validation_detail", sa.JSON(), nullable=True))

    # -- integrity ------------------------------------------------------------
    op.add_column(TABLE, sa.Column("total_bytes", sa.BigInteger(), nullable=True))
    op.add_column(TABLE, sa.Column("files_hashed", sa.Integer(), nullable=True))
    op.add_column(TABLE, sa.Column("unique_files", sa.Integer(), nullable=True))
    op.add_column(TABLE, sa.Column("duplicate_files", sa.Integer(), nullable=True))
    op.add_column(TABLE, sa.Column("duplicate_bytes", sa.BigInteger(), nullable=True))
    op.add_column(TABLE, sa.Column("integrity_complete", sa.Boolean(), nullable=True))

    # -- schema identity ------------------------------------------------------
    op.add_column(TABLE, sa.Column("schema_id", sa.String(length=128), nullable=True))
    op.add_column(
        TABLE, sa.Column("required_feature_coverage", sa.Float(), nullable=True)
    )
    op.add_column(TABLE, sa.Column("required_features", sa.Integer(), nullable=True))

    # -- manifest binding -----------------------------------------------------
    op.add_column(TABLE, sa.Column("manifest_digest", sa.String(length=64), nullable=True))
    op.add_column(
        TABLE, sa.Column("manifest_generated_at", sa.DateTime(timezone=True), nullable=True)
    )

    # -- backfill from the legacy column --------------------------------------
    cases = " ".join(
        f"WHEN '{legacy}' THEN '{new}'" for legacy, new in LEGACY_MAP.items()
    )
    op.execute(
        sa.text(
            f"UPDATE {TABLE} SET validation_state = CASE health_status {cases} "
            f"ELSE NULL END"
        )
    )
    op.execute(
        sa.text(
            f"UPDATE {TABLE} SET counts_known = "
            f"CASE WHEN file_count IS NOT NULL THEN true ELSE false END"
        )
    )
    # M7 could set is_ready from a free-text status alone. Under M8's stricter
    # definition, a row that did not map to 'validated' is no longer
    # demonstrably ready, so readiness is revoked rather than asserted. This
    # must happen before ck_dataset_versions_ready_requires_validated is added,
    # or the batch recreate would reject those rows.
    op.execute(
        sa.text(
            f"UPDATE {TABLE} SET is_ready = false "
            f"WHERE is_ready = true AND "
            f"(validation_state IS NULL OR validation_state <> 'validated')"
        )
    )

    # -- constraints: the vocabulary is closed ---------------------------------
    with op.batch_alter_table(TABLE, schema=None) as batch_op:
        batch_op.create_check_constraint(
            f"ck_{TABLE}_validation_state_is_known",
            f"validation_state IS NULL OR validation_state IN ({_state_list()})",
        )
        batch_op.create_check_constraint(
            f"ck_{TABLE}_validation_tier_is_known",
            f"validation_tier IS NULL OR validation_tier IN ({_tier_list()})",
        )
        batch_op.create_check_constraint(
            f"ck_{TABLE}_non_negative",
            "(file_count IS NULL OR file_count >= 0) "
            "AND (malware_count IS NULL OR malware_count >= 0) "
            "AND (benign_count IS NULL OR benign_count >= 0) "
            "AND (num_samples IS NULL OR num_samples >= 0) "
            "AND (total_bytes IS NULL OR total_bytes >= 0) "
            "AND (duplicate_bytes IS NULL OR duplicate_bytes >= 0) "
            "AND (files_hashed IS NULL OR files_hashed >= 0) "
            "AND (unique_files IS NULL OR unique_files >= 0) "
            "AND (duplicate_files IS NULL OR duplicate_files >= 0)",
        )
        batch_op.create_check_constraint(
            f"ck_{TABLE}_coverage_is_fraction",
            "required_feature_coverage IS NULL OR "
            "(required_feature_coverage >= 0.0 AND required_feature_coverage <= 1.0)",
        )
        # A row may only claim readiness when it was actually validated.
        # COALESCE is load-bearing: in SQL `NULL = 'validated'` is UNKNOWN, and a
        # CHECK constraint passes when its expression is unknown -- so without
        # the guard a row with an unmeasured state could claim readiness.
        batch_op.create_check_constraint(
            f"ck_{TABLE}_ready_requires_validated",
            "is_ready = false OR COALESCE(validation_state, '') = 'validated'",
        )

    with op.batch_alter_table(TABLE, schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_dataset_versions_validation_state"), ["validation_state"]
        )
        batch_op.create_index(
            batch_op.f("ix_dataset_versions_manifest_digest"), ["manifest_digest"]
        )


def downgrade() -> None:
    with op.batch_alter_table(TABLE, schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_dataset_versions_manifest_digest"))
        batch_op.drop_index(batch_op.f("ix_dataset_versions_validation_state"))
        for name in (
            f"ck_{TABLE}_ready_requires_validated",
            f"ck_{TABLE}_coverage_is_fraction",
            f"ck_{TABLE}_non_negative",
            f"ck_{TABLE}_validation_tier_is_known",
            f"ck_{TABLE}_validation_state_is_known",
        ):
            batch_op.drop_constraint(name, type_="check")

    for col in (
        "manifest_generated_at",
        "manifest_digest",
        "required_features",
        "required_feature_coverage",
        "schema_id",
        "integrity_complete",
        "duplicate_bytes",
        "duplicate_files",
        "unique_files",
        "files_hashed",
        "total_bytes",
        "validation_detail",
        "validation_complete",
        "validation_checked_at",
        "validation_tier",
        "validation_state",
        "counts_known",
        "num_samples",
    ):
        op.drop_column(TABLE, col)

    # A row that was never counted cannot be restored to NOT NULL without a value.
    op.execute(sa.text(f"UPDATE {TABLE} SET file_count = 0 WHERE file_count IS NULL"))
    op.execute(
        sa.text(f"UPDATE {TABLE} SET malware_count = 0 WHERE malware_count IS NULL")
    )
    op.execute(sa.text(f"UPDATE {TABLE} SET benign_count = 0 WHERE benign_count IS NULL"))
    op.execute(
        sa.text(
            f"UPDATE {TABLE} SET health_status = "
            f"COALESCE(health_status, 'unknown') WHERE health_status IS NULL"
        )
    )
    with op.batch_alter_table(TABLE, schema=None) as batch_op:
        for col in ("file_count", "malware_count", "benign_count"):
            batch_op.alter_column(
                col, existing_type=sa.Integer(), nullable=False, existing_nullable=True
            )
        batch_op.alter_column(
            "health_status",
            existing_type=sa.String(length=32),
            nullable=False,
            existing_nullable=True,
        )
