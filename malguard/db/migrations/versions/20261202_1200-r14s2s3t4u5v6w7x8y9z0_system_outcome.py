"""persist the evidence-based system outcome on the analysis row

Revision ID: r14s2s3t4u5v6w7x8y9z0
Revises: q13o1b2s3e4r5v6a7
Create Date: 2026-12-02 12:00:00.000000

Why this exists
---------------

``analyses.verdict`` has a CHECK constraint over four values: malicious,
benign, inconclusive and failed. The corrected detection policy also needs
``suspicious`` and ``low_risk``, which are conclusions but neither a malicious
nor a clean claim. Altering that constraint would require rebuilding the table
on SQLite and would rewrite a column older readers still use.

Instead this adds one nullable column for the exact outcome. ``verdict`` keeps
its historical vocabulary; ``system_outcome`` carries what the current policy
decided. NULL means the row predates the column, so a historical record keeps
the verdict it was stored with rather than being reinterpreted.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "r14s2s3t4u5v6w7x8y9z0"
down_revision: Union[str, None] = "q13o1b2s3e4r5v6a7"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

TABLE = "analyses"
COLUMN = "system_outcome"


def upgrade() -> None:
    # Nullable, no server default, no backfill. An old row has no recorded
    # outcome and must not be given a fabricated one.
    op.add_column(TABLE, sa.Column(COLUMN, sa.String(length=32), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table(TABLE, schema=None) as batch_op:
        batch_op.drop_column(COLUMN)
