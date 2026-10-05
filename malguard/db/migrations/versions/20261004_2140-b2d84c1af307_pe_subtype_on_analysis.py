"""record the detected PE subtype on the analysis row

Revision ID: b2d84c1af307
Revises: f1a7c93be204
Create Date: 2026-10-04 21:40:00.000000

Why this exists
---------------

Subtype-aware PE routing (:mod:`malguard.ml.pe_routing`) makes the difference
between "this upload is a Win64 binary and no model has been validated on
Win64" and "ML could not run". The dashboard can only tell those apart, and can
only name the subtype, if the analysis row carries it.

The column goes on ``analyses`` and not on ``detection_results`` because the
case that needs it most is the one with **no detection row**: an unsupported
subtype produces no prediction, so a subtype recorded alongside the prediction
would be absent exactly when the UI most needs to say what it was.

NULL means two different things and they are not merged: the upload was not a PE
at all, or it was a PE whose subtype could not be determined from its own
features. There is no default. A default of ``'win32'`` would silently assert a
measurement on every legacy row.

Why one nullable column rather than a capability snapshot
--------------------------------------------------------
The *model's* declared capability (``supported_pe_subtypes``) is not stored here.
It is derived from the model's own sidecar at read time, exactly as routing
derives it. A snapshot would be a second source of truth that a retrain could
make stale while the UI kept quoting it.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "b2d84c1af307"
down_revision: Union[str, None] = "f1a7c93be204"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

TABLE = "analyses"
COLUMN = "pe_subtype"


def upgrade() -> None:
    # Nullable, no server default, no backfill. Every existing row is a
    # pre-subtype-aware analysis: some were PEs whose subtype is unknowable from
    # what was stored, and writing anything else would be an assertion.
    op.add_column(
        TABLE,
        sa.Column(COLUMN, sa.String(length=32), nullable=True),
    )


def downgrade() -> None:
    with op.batch_alter_table(TABLE, schema=None) as batch_op:
        batch_op.drop_column(COLUMN)
