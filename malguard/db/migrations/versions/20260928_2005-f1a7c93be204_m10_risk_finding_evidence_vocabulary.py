"""m10 risk-finding evidence vocabulary aligned with the risk engine

Revision ID: f1a7c93be204
Revises: 8c1d4f2a9b30
Create Date: 2026-09-28 20:05:00.000000

Why this exists
---------------

``risk_findings.evidence`` was constrained by M7 to
``('static_indicator', 'model_output')``, but every producer and consumer of a
finding has always spoken a different word: ``EVIDENCE_MODEL_SIGNAL`` is
``"model_signal"``.

* :mod:`malguard.risk.engine` -- the only thing that *creates* model-derived
  findings -- tags them ``evidence=EVIDENCE_MODEL_SIGNAL``.
* :mod:`malguard.report.generator` groups on the same constant.
* ``analysis_detail.html`` labels a finding "model output" when
  ``finding.evidence == 'model_signal'``.

So the value the engine writes was one the database refused. The failure was
silent in the test suite only because no test persisted an engine-produced
breakdown for a malicious prediction; the moment one does, the INSERT raises
``CHECK constraint failed: ck_risk_findings_evidence_is_known``. A model
prediction is exactly the case that produces this finding, so this was on the
path of every analysis of a file the model calls malicious.

The constraint was the outlier, so it is the constraint that moves. Translating
on write instead (``model_signal`` -> ``model_output``) would have meant two
vocabularies in one codebase forever, and the report generator and template
would still have been comparing against a value the store had rewritten.

Existing ``model_output`` rows are rewritten rather than left unreadable: a
deployment that somehow recorded one keeps its data, and the value it becomes is
the one every reader already expects. ``static_indicator`` rows are untouched.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "f1a7c93be204"
down_revision: Union[str, None] = "8c1d4f2a9b30"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

TABLE = "risk_findings"
#: Logical constraint name. The database calls it ``ck_risk_findings_evidence_is_known``:
#: the metadata naming convention expands ``ck_%(table_name)s_%(constraint_name)s``.
#: Passing the already-prefixed string makes the convention expand it a second
#: time, and the drop then reports "No such constraint".
CONSTRAINT = "evidence_is_known"

#: The word the schema used, and the word the codebase means.
OLD_MODEL_VALUE = "model_output"
NEW_MODEL_VALUE = "model_signal"
STATIC_VALUE = "static_indicator"


def _check_sql(*values: str) -> str:
    return "evidence IN ({})".format(", ".join(f"'{v}'" for v in values))


def _replace_check(*values: str) -> None:
    """Swap the CHECK for one permitting exactly ``values``.

    On SQLite this is a table recreate: Alembic builds a new table under the new
    constraint and copies the existing rows into it, so whatever the new CHECK
    allows must be able to hold the rows that are already there. Widen before
    rewriting, narrow after.
    """
    with op.batch_alter_table(TABLE, schema=None) as batch_op:
        batch_op.drop_constraint(CONSTRAINT, type_="check")
        batch_op.create_check_constraint(CONSTRAINT, _check_sql(*values))


def _rewrite(old: str, new: str) -> None:
    op.execute(
        sa.text(f"UPDATE {TABLE} SET evidence = :new WHERE evidence = :old").bindparams(
            new=new, old=old
        )
    )


def upgrade() -> None:
    # Ordering is load-bearing. 'model_signal' is not in the old allowed set, so
    # a rewrite issued while the old CHECK is still active fails with
    # "CHECK constraint failed: ck_risk_findings_evidence_is_known" the moment
    # the table holds even one 'model_output' row. The earlier version of this
    # migration rewrote first and got away with it only because the table was
    # always empty at migration time; on a populated database it aborts.
    #
    # Widen to a transitional vocabulary that accepts both words, rewrite, then
    # narrow. Each table recreate sees only values its own CHECK permits.
    _replace_check(STATIC_VALUE, OLD_MODEL_VALUE, NEW_MODEL_VALUE)
    _rewrite(OLD_MODEL_VALUE, NEW_MODEL_VALUE)
    _replace_check(STATIC_VALUE, NEW_MODEL_VALUE)


def downgrade() -> None:
    # Only safe because a 'model_signal' finding is a model prediction, and the
    # model output is preserved in analyses.model_verdict regardless. The
    # provenance distinction is what is lost, not any measurement. Symmetric
    # with upgrade() for the same reason: 'model_output' is not in the current
    # allowed set, so widen before writing it.
    _replace_check(STATIC_VALUE, NEW_MODEL_VALUE, OLD_MODEL_VALUE)
    _rewrite(NEW_MODEL_VALUE, OLD_MODEL_VALUE)
    _replace_check(STATIC_VALUE, OLD_MODEL_VALUE)
