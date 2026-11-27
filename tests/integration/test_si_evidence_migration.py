"""The Security Intelligence evidence migration, applied and reversed.

A migration is only trustworthy if it can build the tables from nothing and
remove them again without touching the rest of the schema. This runs the real
Alembic history against a disposable SQLite file, using the same subprocess
pattern as the other migration tests so the production guard is genuinely in
play.
"""

from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))

PREVIOUS = "b2d84c1af307"
HEAD = "d5a1e7c3b9f2"
PYTHON = sys.executable


def _alembic(db: Path, *args: str) -> None:
    url = f"sqlite:///{db.as_posix()}"
    env = dict(os.environ)
    for key in (
        "MALGUARD_DATA_DIR",
        "MALGUARD_DATABASE_URL",
        "MALGUARD_ALLOW_PRODUCTION_DB",
        "MALGUARD_REQUIRE_DISPOSABLE_DB",
    ):
        env.pop(key, None)
    proc = subprocess.run(
        [PYTHON, "-m", "alembic", "-x", f"url={url}", *args],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=900,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr


def _tables(db: Path) -> set[str]:
    con = sqlite3.connect(db)
    try:
        return {
            row[0] for row in con.execute("select name from sqlite_master where type='table'")
        }
    finally:
        con.close()


def test_upgrade_creates_then_downgrade_removes_the_evidence_tables(tmp_path: Path) -> None:
    db = tmp_path / "si-migration" / "malguard.db"
    db.parent.mkdir()

    _alembic(db, "upgrade", "head")
    assert _tables(db) >= {"security_intelligence_runs", "security_intelligence_evidence"}
    # Proves the ORM metadata and the migration describe the same schema.
    _alembic(db, "check")

    _alembic(db, "downgrade", PREVIOUS)
    remaining = _tables(db)
    assert "security_intelligence_runs" not in remaining
    assert "security_intelligence_evidence" not in remaining
    assert "analyses" in remaining, "downgrade removed an unrelated table"

    _alembic(db, "upgrade", HEAD)
    assert _tables(db) >= {"security_intelligence_runs", "security_intelligence_evidence"}
