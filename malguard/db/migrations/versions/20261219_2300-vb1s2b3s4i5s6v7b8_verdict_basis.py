"""persist the verdict basis on the analysis row

Revision ID: vb1s2b3s4i5s6v7b8
Revises: r14s2s3t4u5v6w7x8y9z0
Create Date: 2026-12-19 23:00:00.000000

Why this exists
---------------

``system_outcome`` says what the verdict is and ``outcome_reason`` says why in
words. Neither says whether the verdict came from a model at all: a script
language this build has no model for is decided from static evidence, and that
fact was only in memory, so a reloaded analysis could show a static-only verdict
as if a model had produced it.

``verdict_basis`` carries that distinction ('static_only' or NULL) so the result
page can mark it after a reload. Nullable, no server default, no backfill: a row
written before this column has no recorded basis and must not be given one.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "vb1s2b3s4i5s6v7b8"
down_revision: Union[str, None] = "r14s2s3t4u5v6w7x8y9z0"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

TABLE = "analyses"
COLUMN = "verdict_basis"


def upgrade() -> None:
    op.add_column(TABLE, sa.Column(COLUMN, sa.String(length=32), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table(TABLE, schema=None) as batch_op:
        batch_op.drop_column(COLUMN)
