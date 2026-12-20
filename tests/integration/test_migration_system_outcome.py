"""The ``system_outcome`` migration preserves history and works on a fresh DB.

Both cases run the real Alembic chain against a temporary SQLite file: the
pre-migration revision, then head. Nothing here depends on the application
database, and no migration is applied to it.
"""

from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
PREVIOUS = "q13o1b2s3e4r5v6a7"


def _head_revision() -> str:
    """Wherever the chain ends now, read rather than written down.

    Naming the newest revision this file was written against turned every later
    migration into a failure of "a fresh database starts at head", which is the
    opposite of what the assertion is for.
    """
    from alembic.script import ScriptDirectory

    from malguard.db.bootstrap import _alembic_config

    head = ScriptDirectory.from_config(_alembic_config()).get_current_head()
    assert head is not None, "the installed revision chain has no head"
    return str(head)


HEAD = _head_revision()

_LEGACY_ROWS = (
    ("legacy-malicious", "malicious", 1, "completed"),
    ("legacy-benign", "benign", 0, "completed"),
    ("legacy-inconclusive", "inconclusive", None, "completed"),
    ("legacy-failed", "failed", None, "failed"),
)


def _url(path: Path) -> str:
    return f"sqlite:///{path.as_posix()}"


def _alembic(url: str, revision: str) -> None:
    env = {
        **os.environ,
        "MALGUARD_DATABASE_URL": url,
        "MALGUARD_REQUIRE_DISPOSABLE_DB": "1",
    }
    result = subprocess.run(
        [sys.executable, "-m", "alembic", "-x", f"url={url}", "upgrade", revision],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr


def _columns(connection: sqlite3.Connection) -> dict[str, sqlite3.Row]:
    return {
        row[1]: row for row in connection.execute("PRAGMA table_info(analyses)")
    }


def _insert_sample(connection: sqlite3.Connection, sample_id: str) -> None:
    connection.execute(
        "INSERT INTO file_samples "
        "(sha256, file_name, file_size, detected_type, quarantined, created_at, "
        "updated_at, id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        ("e" * 64, "historical.bin", 12, "pe", 0, "2026-01-01", "2026-01-01", sample_id),
    )


def _insert_legacy_rows(connection: sqlite3.Connection, sample_id: str) -> None:
    for index, (external_id, verdict, malicious, status) in enumerate(_LEGACY_ROWS):
        connection.execute(
            "INSERT INTO analyses "
            "(external_id, file_sample_id, original_file_name, file_type, status, "
            "verdict, is_malicious, started_at, completed_at, interrupted, "
            "created_at, updated_at, id) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                external_id,
                sample_id,
                "historical.bin",
                "pe",
                status,
                verdict,
                malicious,
                "2026-01-01",
                "2026-01-01",
                0,
                "2026-01-01",
                "2026-01-01",
                f"{index:032x}",
            ),
        )
    connection.commit()


def test_existing_database_upgrade_preserves_historical_rows(tmp_path: Path) -> None:
    database = tmp_path / "pre-migration.db"
    url = _url(database)
    _alembic(url, PREVIOUS)

    with sqlite3.connect(database) as connection:
        _insert_sample(connection, "0" * 32)
        _insert_legacy_rows(connection, "0" * 32)
        before = connection.execute(
            "SELECT external_id, verdict, is_malicious, status FROM analyses "
            "ORDER BY external_id"
        ).fetchall()
        assert "system_outcome" not in _columns(connection)

    _alembic(url, HEAD)

    with sqlite3.connect(database) as connection:
        columns = _columns(connection)
        assert "system_outcome" in columns
        assert columns["system_outcome"][3] == 0  # nullable
        stored = connection.execute(
            "SELECT external_id, verdict, is_malicious, status, system_outcome "
            "FROM analyses ORDER BY external_id"
        ).fetchall()
        assert [row[:4] for row in stored] == before
        assert all(row[4] is None for row in stored)
        assert connection.execute("SELECT version_num FROM alembic_version").fetchone() == (
            HEAD,
        )
        schema = connection.execute(
            "SELECT sql FROM sqlite_master WHERE name = 'analyses'"
        ).fetchone()[0]
        assert "verdict IN ('benign', 'failed', 'inconclusive', 'malicious')" in schema

        try:
            connection.execute(
                "INSERT INTO analyses "
                "(external_id, file_sample_id, file_type, status, verdict, "
                "started_at, interrupted, created_at, updated_at, id) "
                "VALUES ('bad', ?, 'pe', 'completed', 'suspicious', "
                "'2026-01-01', 0, '2026-01-01', '2026-01-01', ?)",
                ("0" * 32, "f" * 32),
            )
        except sqlite3.IntegrityError:
            pass
        else:  # pragma: no cover - the legacy constraint must still reject this
            raise AssertionError("legacy verdict CHECK no longer rejects unknown values")


def test_fresh_database_initializes_at_head_with_system_outcome(tmp_path: Path) -> None:
    database = tmp_path / "fresh.db"
    url = _url(database)
    _alembic(url, "head")

    with sqlite3.connect(database) as connection:
        columns = _columns(connection)
        assert "system_outcome" in columns
        assert columns["system_outcome"][3] == 0  # nullable
        assert connection.execute("SELECT version_num FROM alembic_version").fetchone() == (
            HEAD,
        )
        _insert_sample(connection, "1" * 32)
        for index, outcome in enumerate(("suspicious", "low_risk", "malicious")):
            legacy = "malicious" if outcome == "malicious" else "inconclusive"
            malicious = 1 if outcome == "malicious" else None
            connection.execute(
                "INSERT INTO analyses "
                "(external_id, file_sample_id, file_type, status, verdict, "
                "is_malicious, system_outcome, started_at, completed_at, "
                "interrupted, created_at, updated_at, id) "
                "VALUES (?, ?, 'pe', 'completed', ?, ?, ?, "
                "'2026-01-01', '2026-01-01', 0, '2026-01-01', '2026-01-01', ?)",
                (f"new-{outcome}", "1" * 32, legacy, malicious, outcome, f"{index:032x}"),
            )
        connection.commit()

        stored = dict(
            connection.execute(
                "SELECT system_outcome, verdict FROM analyses ORDER BY external_id"
            ).fetchall()
        )
        assert stored == {
            "low_risk": "inconclusive",
            "malicious": "malicious",
            "suspicious": "inconclusive",
        }
