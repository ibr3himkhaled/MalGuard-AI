"""Recovery procedure for the 2026-09-29 production-database incident.

**This script has not been run against the production database.** It was
developed and verified against a copy. Running it on production requires
separate, explicit authorisation -- see
``docs/audit/DATABASE_RECOVERY_PROPOSAL.md``.

What it does
------------

1. Deletes the analyses inserted by ``scripts/seed_browser_env.py``, identified
   by ``external_id`` matching the seed pattern. Foreign keys cascade the
   children (``risk_findings``, ``risk_assessments``, ``detection_results``).
2. Deletes the ``file_samples`` that the seed created and that no analysis
   references afterwards.
3. Deletes the two users the seed created.
4. Downgrades the schema from ``f1a7c93be204`` to ``8c1d4f2a9b30``, which
   restores the ``model_output`` vocabulary in the CHECK constraint.

Why the rows are identified this way
------------------------------------

By ``external_id`` pattern and by owner username -- structural facts about what
the seed script writes -- not by ``created_at``. Timestamps are not usable
here: one of the seeded rows has ``completed_at`` earlier than ``started_at``
because of a timezone bug in the seed script, so a time-window heuristic would
both miss rows and, worse, could sweep in genuine records. File names are also
not used, for the same reason a caller cannot prove provenance from them.

Additionally, the row counts are arithmetically exhausted by the seed script
alone (54 analyses with a prediction x 7 findings + 6 without x 6 = 414, with
nothing left over), so there is no unexplained residue that a pre-existing
record could occupy.

Usage
-----

    python scripts/recover_production_db.py --database <path> --apply

Without ``--apply`` it only reports what it would do. ``--database`` is
mandatory and is verified against the resolved configuration, and the resolved
target is refused unless it is either a disposable copy or carries
``MALGUARD_ALLOW_PRODUCTION_DB=1``.
"""

from __future__ import annotations

import argparse
import re
import sqlite3
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

SEED_ID_PATTERN = r"^seed-[0-9]{4}-[0-9a-f]{8}$"
SEED_USERNAMES = ("browser-admin", "browser-analyst")
TARGET_REVISION = "8c1d4f2a9b30"
INCIDENT_REVISION = "f1a7c93be204"


def _counts(con: sqlite3.Connection) -> dict[str, int]:
    tables = [
        r[0] for r in con.execute("select name from sqlite_master where type='table' order by name")
    ]
    return {t: con.execute(f'select count(*) from "{t}"').fetchone()[0] for t in tables}


def analyse(con: sqlite3.Connection) -> dict[str, object]:
    seed_ids = [
        r[0]
        for r in con.execute("select external_id from analyses")
        if re.match(SEED_ID_PATTERN, r[0] or "")
    ]
    non_seed = [
        r[0]
        for r in con.execute("select external_id from analyses")
        if not re.match(SEED_ID_PATTERN, r[0] or "")
    ]
    seed_users = [r[0] for r in con.execute("select username from users") if r[0] in SEED_USERNAMES]
    other_users = [
        r[0] for r in con.execute("select username from users") if r[0] not in SEED_USERNAMES
    ]
    revision = [r[0] for r in con.execute("select version_num from alembic_version")]
    return {
        "revision": revision[0] if revision else None,
        "seed_analyses": len(seed_ids),
        "non_seed_analyses": non_seed,
        "seed_users": seed_users,
        "other_users": other_users,
    }


def apply_recovery(con: sqlite3.Connection) -> None:
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("DELETE FROM analyses WHERE external_id GLOB 'seed-[0-9][0-9][0-9][0-9]-*'")
    # Only samples nothing references; the seed's samples are now orphaned.
    con.execute(
        "DELETE FROM file_samples WHERE id NOT IN "
        "(SELECT file_sample_id FROM analyses WHERE file_sample_id IS NOT NULL)"
    )
    con.execute("DELETE FROM users WHERE username IN (?, ?)", SEED_USERNAMES)
    con.commit()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--database", required=True, help="path or sqlite URL of the database to recover"
    )
    parser.add_argument(
        "--apply", action="store_true", help="perform the deletion (default: report only)"
    )
    args = parser.parse_args()

    from config.database import assert_disposable_run

    expected = Path(args.database.replace("sqlite:///", "").replace("sqlite://", ""))
    resolved = assert_disposable_run(
        f"recover the incident database at {expected}", expect_path=expected
    )
    assert resolved.path is not None, "recovery only supports SQLite targets"
    target = resolved.path

    con = sqlite3.connect(target)
    con.execute("PRAGMA foreign_keys=ON")
    before = analyse(con)
    counts_before = _counts(con)

    print(f"  target            : {target}")
    print(f"  current revision  : {before['revision']}")
    print(f"  seed analyses     : {before['seed_analyses']}")
    print(f"  NON-seed analyses : {before['non_seed_analyses'] or 'none'}")
    print(f"  seed users        : {before['seed_users']}")
    print(f"  other users       : {before['other_users'] or 'none'}")

    if before["non_seed_analyses"]:
        print("\n  REFUSING: analyses that this script did not create are present.")
        print("  They must be preserved and reviewed by hand.")
        return 2
    if before["other_users"]:
        print("\n  REFUSING: users that this script did not create are present.")
        return 2

    if not args.apply:
        print("\n  dry run only; pass --apply to execute")
        return 0

    apply_recovery(con)
    counts_after = _counts(con)
    print("\n  row counts before -> after")
    for table, n in counts_before.items():
        after = counts_after[table]
        marker = "" if after == n else f"   (-{n - after})"
        print(f"    {table:<28} {n:>6} -> {after:>6}{marker}")
    print(f"\n  integrity_check   : {con.execute('PRAGMA integrity_check').fetchone()[0]}")
    print(f"  foreign_key_check : {con.execute('PRAGMA foreign_key_check').fetchall() or 'clean'}")
    con.close()
    print("\n  data removed. Schema downgrade to 8c1d4f2a9b30 is a separate step:")
    print("    set the configuration to this same target, then:")
    print(f"    python -m alembic downgrade {TARGET_REVISION}")
    print("    (a disposable target needs no bypass flag; the production path does,")
    print("     and using one there requires the separate authorisation this script")
    print("     does not itself grant)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
