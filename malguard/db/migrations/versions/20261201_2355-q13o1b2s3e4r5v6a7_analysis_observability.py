"""persist the observability payload on the analysis row

Revision ID: q13o1b2s3e4r5v6a7
Revises: p12r3s4c5a6n7h8u9n0t
Create Date: 2026-12-01 23:55:00.000000

Why this exists
---------------

Structural validation, extraction provenance, feature diagnostics, the analysis
trace, consistency, deobfuscation and the PE Authenticode record were produced
during analysis but kept only in a process-local ``OrderedDict``. A completed
analysis therefore rendered in full until the backend restarted; afterwards the
same ``analysis_id`` read back as complete with those fields silently ``None``.
Refreshing after a restart showed an analysis that looked like it had never
carried the evidence.

Storing the payload on the row makes retrieval depend only on ``analysis_id``.
It is one nullable JSON column, written in the same transaction as the result.

NULL means the producer recorded nothing. It is never backfilled and never
upgraded into evidence: legacy rows stay exactly as they are, with the same
``None`` the overlay used to return after a restart.

The normalized Security Intelligence evidence keeps its own table; the copy
inside this payload is only what the envelope carried, and reads prefer the
table.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "q13o1b2s3e4r5v6a7"
down_revision: Union[str, None] = "p12r3s4c5a6n7h8u9n0t"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

TABLE = "analyses"
COLUMN = "observability"


def upgrade() -> None:
    # Nullable, no server default, no backfill. There is no honest value for a
    # record whose producer output was never stored.
    op.add_column(TABLE, sa.Column(COLUMN, sa.JSON(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table(TABLE, schema=None) as batch_op:
        batch_op.drop_column(COLUMN)
