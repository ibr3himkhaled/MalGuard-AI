"""An older install upgrades itself on the first start of a new release.

The refusal that protects the production database from a stray tool is right for
a tool. It was also stopping the application from upgrading the database it is
about to serve, so an install that had been running for months met a wall on its
first upload instead of a migrated schema. These tests pin the two halves of the
rule that replaces it: a recognisable MalGuard database migrates itself, with a
verified pre-migration backup, and anything else is still refused.
"""

from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))
PYTHON = sys.executable
#: An older revision, so there is a real gap to close.
OLD = "8c1d4f2a9b30"


def _head() -> str:
    from alembic.script import ScriptDirectory

    from malguard.db.bootstrap import _alembic_config

    return str(ScriptDirectory.from_config(_alembic_config()).get_current_head())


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


def _revision(db: Path) -> str | None:
    # A plain connection, not a read-only URI: a backup of a WAL database keeps
    # a WAL header, and a read-only open of it can refuse before recovering.
    con = sqlite3.connect(db)
    try:
        row = con.execute("select version_num from alembic_version").fetchone()
        return row[0] if row else None
    finally:
        con.close()


@pytest.fixture
def old_database(tmp_path: Path) -> Path:
    db = tmp_path / "data" / "malguard.db"
    db.parent.mkdir()
    _alembic(db, "upgrade", OLD)
    assert _revision(db) == OLD
    return db


@pytest.fixture
def as_production_path(old_database: Path, monkeypatch):
    """Make the temporary database the *default* path this process would use."""
    import config.database as database_config
    from malguard.db.session import use_database

    monkeypatch.setenv("MALGUARD_DATABASE_URL", f"sqlite:///{old_database.as_posix()}")
    monkeypatch.setattr(database_config, "PRODUCTION_DB", old_database)
    monkeypatch.delenv(database_config.ALLOW_PRODUCTION_ENV, raising=False)
    use_database(f"sqlite:///{old_database.as_posix()}")
    try:
        yield old_database
    finally:
        from malguard.db.bootstrap import dispose_database

        dispose_database()


def test_the_application_migrates_its_own_database_on_startup(
    as_production_path: Path,
) -> None:
    from malguard.db.bootstrap import upgrade_schema

    head = _head()

    result = upgrade_schema()

    assert result == f"{OLD}->{head}"
    assert _revision(as_production_path) == head


def test_it_writes_the_same_pre_migrate_backup_the_cli_writes(
    as_production_path: Path,
) -> None:
    from malguard.db.bootstrap import upgrade_schema

    upgrade_schema()

    backups = [
        path
        for path in as_production_path.parent.glob(
            f"{as_production_path.name}.pre-migrate.*"
        )
        # The backup is the database file itself; SQLite also leaves -wal/-shm
        # sidecars beside it, and those are not the backup.
        if path.suffix == ".db" and not path.name.endswith(("-wal", "-shm"))
    ]
    assert backups, "no pre-migration backup was written"
    backup = backups[0]
    # The backup must restore the state that was replaced, not a newer one.
    assert _revision(backup) == OLD
    con = sqlite3.connect(f"file:{backup.as_posix()}?mode=ro", uri=True)
    try:
        assert con.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    finally:
        con.close()


def test_it_logs_the_backup_and_the_resulting_revision(
    as_production_path: Path, monkeypatch
) -> None:
    from unittest.mock import patch

    from malguard.db import bootstrap

    with patch.object(bootstrap.logger, "warning") as warning, patch.object(
        bootstrap.logger, "info"
    ) as info:
        bootstrap.upgrade_schema()

    assert warning.called, "an in-place migration of the default database must be announced"
    announced = " ".join(str(part) for part in warning.call_args[0])
    assert "pre-migration backup" in announced
    assert ".pre-migrate." in announced

    assert info.called
    logged = " ".join(str(part) for part in info.call_args[0])
    assert "migrated" in logged


def test_the_permission_does_not_leak_past_the_migration(
    as_production_path: Path,
) -> None:
    from config.database import ALLOW_PRODUCTION_ENV
    from malguard.db.bootstrap import upgrade_schema

    upgrade_schema()

    assert ALLOW_PRODUCTION_ENV not in os.environ


def test_a_database_that_is_not_malguards_is_still_refused(tmp_path: Path, monkeypatch) -> None:
    """The guard that matters: somebody else's file is never stamped."""
    from malguard.db.bootstrap import SchemaTooOld, dispose_database, upgrade_schema
    from malguard.db.session import use_database

    foreign = tmp_path / "other.db"
    con = sqlite3.connect(foreign)
    try:
        con.execute("CREATE TABLE invoices (id INTEGER PRIMARY KEY, total REAL)")
        con.commit()
    finally:
        con.close()

    monkeypatch.setenv("MALGUARD_DATABASE_URL", f"sqlite:///{foreign.as_posix()}")
    use_database(f"sqlite:///{foreign.as_posix()}")
    try:
        with pytest.raises(SchemaTooOld):
            upgrade_schema()
    finally:
        dispose_database()

    con = sqlite3.connect(foreign)
    try:
        tables = {
            row[0]
            for row in con.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
    finally:
        con.close()
    assert "alembic_version" not in tables
    assert "invoices" in tables


def test_the_entrypoint_lets_the_startup_migration_run(
    as_production_path: Path, monkeypatch
) -> None:
    """The path a user actually takes: the launcher, then the startup migration.

    The entrypoint used to force MALGUARD_MIGRATE_ON_STARTUP off for every
    deployment, so this never ran and an upgraded install met a 500 on its first
    upload. Nothing here overrides the flag except the test-run check, which is
    made to answer "not a test" so the deployment path is the one exercised.
    """
    from config.settings import settings
    from malguard.api import server_entry
    from malguard.db.bootstrap import upgrade_schema

    monkeypatch.setattr(settings, "migrate_on_startup", True)
    monkeypatch.setattr(server_entry, "_in_test_environment", lambda: False)

    assert server_entry._apply_startup_migration_policy() is False
    assert settings.migrate_on_startup is True, (
        "the entrypoint overrode the flag, so the startup migration cannot run"
    )

    head = _head()
    assert upgrade_schema() == f"{OLD}->{head}"
    assert _revision(as_production_path) == head


def test_an_upgrade_on_a_scratch_path_takes_a_backup_too(tmp_path: Path, monkeypatch) -> None:
    """The regression: a backup that only happened on the protected path.

    The first version tied the backup to the branch that decides whether a
    database is protected, so an upgrade on any other path ran with no way back.
    A backup is about the upgrade, not about the path.
    """
    from malguard.db.bootstrap import dispose_database, upgrade_schema
    from malguard.db.session import use_database

    db = tmp_path / "scratch" / "malguard.db"
    db.parent.mkdir()
    _alembic(db, "upgrade", OLD)
    monkeypatch.setenv("MALGUARD_DATABASE_URL", f"sqlite:///{db.as_posix()}")
    use_database(f"sqlite:///{db.as_posix()}")
    try:
        result = upgrade_schema()
    finally:
        dispose_database()

    assert result == f"{OLD}->{_head()}"
    backups = [
        path
        for path in db.parent.glob(f"{db.name}.pre-migrate.*")
        if path.suffix == ".db" and not path.name.endswith(("-wal", "-shm"))
    ]
    assert backups, "an upgrade on a non-protected path wrote no backup"
    assert _revision(backups[0]) == OLD
