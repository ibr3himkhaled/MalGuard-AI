"""Starting against a deliberately stale schema, without migrating it.

The recovered production database was intentionally left at ``8c1d4f2a9b30``
rather than migrated to head, so that the upgrade could be reviewed on a copy
instead of being applied to a machine that was about to serve real traffic.
That leaves one awkward requirement: the application has to be able to *start*
against the older schema without either upgrading it or refusing to boot.
Refusing to start would make migrating the only way to serve the database, which
is precisely the behaviour the recovery was meant to avoid.

These tests pin down the three states that matter, all against disposable
databases:

* stale schema + ``migrate_on_startup=False`` -> starts, does not migrate, and
  still reports the drift through ``database_status()``;
* stale schema + ``migrate_on_startup=True`` (the default) -> migrates;
* current schema -> a no-op, regardless of the flag.

The guard from the incident is also asserted here: the production database must
still be refused unless the operator says otherwise. ``migrate_on_startup=False``
is not, and must never be, a way around that guard -- it suppresses a migration,
not a safety check.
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

M8 = "8c1d4f2a9b30"
M10 = "f1a7c93be204"
def _head_revision() -> str:
    """Wherever the chain currently ends, read rather than written down.

    These tests are about the *gap* between a database and head, so naming the
    newest revision they were written against turns every later migration into a
    startup "regression" that is nothing of the sort.
    """
    from alembic.script import ScriptDirectory

    from malguard.db.bootstrap import _alembic_config

    return str(ScriptDirectory.from_config(_alembic_config()).get_current_head())


HEAD = _head_revision()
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


def _revision(db: Path) -> str | None:
    con = sqlite3.connect(db)
    try:
        row = con.execute("select version_num from alembic_version").fetchone()
        return row[0] if row else None
    finally:
        con.close()


@pytest.fixture
def stale_db(tmp_path: Path) -> Path:
    """A disposable database deliberately left at M8, behind head."""
    db = tmp_path / "stale" / "malguard.db"
    db.parent.mkdir()
    _alembic(db, "upgrade", M8)
    assert _revision(db) == M8
    return db


@pytest.fixture
def bound(stale_db: Path):
    from malguard.db.bootstrap import database_status, dispose_database, upgrade_schema
    from malguard.db.session import use_database

    use_database(f"sqlite:///{stale_db.as_posix()}")
    try:
        yield upgrade_schema, database_status, stale_db
    finally:
        dispose_database()


class TestMigrateOnStartupFalse:
    def test_stale_schema_starts_without_being_migrated(
        self, bound, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        upgrade_schema, database_status, db = bound
        from config.settings import settings

        monkeypatch.setattr(settings, "migrate_on_startup", False)

        result = upgrade_schema()

        assert result == f"{M8}->{HEAD} (not applied)"
        assert _revision(db) == M8, "the database was migrated despite the operator opting out"

    def test_the_drift_is_reported_rather_than_hidden(self, bound, monkeypatch) -> None:
        """A process serving a stale schema must say so.

        Starting successfully is only safe if the mismatch is visible. If the
        status reported the schema as current, the operator would have no way to
        tell a served-but-old database from a healthy one.
        """
        upgrade_schema, database_status, _db = bound
        from config.settings import settings

        monkeypatch.setattr(settings, "migrate_on_startup", False)
        upgrade_schema()

        status = database_status()
        assert status.get("schema_current") is False, f"status claimed a current schema: {status}"
        assert status.get("ok") is False, (
            f"a stale schema must not report ok, or a stale deployment looks healthy: {status}"
        )
        assert M8 in str(status), f"status did not name the current revision: {status}"

    def test_a_warning_is_logged(self, bound, monkeypatch) -> None:
        """Asserted on the logger call, not on captured text.

        The project installs its own handlers, so whether a record reaches
        pytest's caplog depends on logging configuration rather than on this
        behaviour. What matters is that the operator is told.
        """
        from unittest.mock import patch

        from config.settings import settings
        from malguard.db import bootstrap

        upgrade_schema, _database_status, _db = bound
        monkeypatch.setattr(settings, "migrate_on_startup", False)

        with patch.object(bootstrap.logger, "warning") as warning:
            upgrade_schema()
        assert warning.called, "silently starting on a stale schema leaves the operator no signal"
        assert "MIGRATE_ON_STARTUP" in warning.call_args[0][0]
        assert M8 in warning.call_args[0] and HEAD in warning.call_args[0], (
            "the warning must name both revisions so the gap is actionable"
        )

    def test_full_bootstrap_defers_recovery_on_a_stale_schema(
        self, bound, monkeypatch
    ) -> None:
        """Startup must not crash on the stale schema recovery would need.

        ``bootstrap_database`` is what the lifespan actually runs, so pinning
        ``upgrade_schema`` alone is not enough: the recovery step that follows
        it queries the current ORM model (``analyses.pe_subtype`` among others),
        which the older schema does not have. Deferring recovery -- and saying
        so -- is how a process serving a stale schema gets to stay up.
        """
        from config.settings import settings
        from malguard.db import bootstrap

        upgrade_schema, database_status, db = bound
        monkeypatch.setattr(settings, "migrate_on_startup", False)

        summary = bootstrap.bootstrap_database()

        assert summary["schema"] == f"{M8}->{HEAD} (not applied)"
        assert summary["recovered"] == [], (
            "recovery must be deferred, not attempted, against the older schema"
        )
        assert _revision(db) == M8, "the database was migrated despite the operator opting out"
        status = database_status()
        assert status.get("schema_current") is False
        assert status.get("ok") is False

    def test_the_recovery_deferral_is_logged(self, bound, monkeypatch) -> None:
        """The operator must know recovery did not run, not just that it did not crash."""
        from unittest.mock import patch

        from config.settings import settings
        from malguard.db import bootstrap

        upgrade_schema, _database_status, _db = bound
        monkeypatch.setattr(settings, "migrate_on_startup", False)

        with patch.object(bootstrap.logger, "warning") as warning:
            bootstrap.bootstrap_database()
        assert warning.called, "deferring recovery silently hides that interrupted jobs stayed open"
        assert "recovery" in warning.call_args[0][0]

    def test_the_setting_defaults_to_true(self) -> None:
        """A new deployment must still migrate itself.

        Defaulting to False would mean a fresh install silently runs against an
        empty schema and every new column is a latent runtime error.
        """
        from config.settings import Settings

        assert Settings().migrate_on_startup is True


class TestMigrateOnStartupTrue:
    def test_stale_schema_is_migrated_by_default(self, bound) -> None:
        upgrade_schema, database_status, db = bound
        from config.settings import settings

        assert settings.migrate_on_startup is True
        result = upgrade_schema()

        assert result == f"{M8}->{HEAD}"
        assert _revision(db) == HEAD
        assert database_status().get("schema_current") is True
        assert database_status().get("ok") is True

    def test_a_current_database_is_a_no_op_even_with_the_flag_off(self, bound, monkeypatch) -> None:
        upgrade_schema, _database_status, db = bound
        from config.settings import settings

        upgrade_schema()  # bring it to head first
        assert _revision(db) == HEAD
        monkeypatch.setattr(settings, "migrate_on_startup", False)
        assert upgrade_schema() is None, (
            "the flag must not fabricate a pending migration for a current database"
        )


class TestTheFlagIsNotAnEscapeHatch:
    @pytest.mark.skipif(
        not (Path(__file__).resolve().parents[2] / "data" / "malguard.db").exists(),
        reason=(
            "no production database in this checkout to refuse. data/ is excluded "
            "by .gitignore, so on a clean checkout and on every CI runner there is "
            "nothing at the protected path."
        ),
    )
    def test_production_is_still_refused_with_the_flag_off(self, monkeypatch) -> None:
        """Suppressing a migration must never suppress the safety guard.

        These two settings are easy to conflate. ``migrate_on_startup=False``
        says "do not change the schema"; it says nothing about whether this
        process is allowed to write, so the production guard must still refuse.
        """
        from config.database import (
            UnsafeDatabaseTargetError,
            require_disposable,
            resolve_database,
        )
        from config.settings import settings

        monkeypatch.setattr(settings, "migrate_on_startup", False)
        resolved = resolve_database(
            environ={"MALGUARD_DATABASE_URL": "sqlite:///./data/malguard.db"}
        )
        with pytest.raises(UnsafeDatabaseTargetError, match="protected production database"):
            require_disposable(
                resolved, purpose="start the app with migrate_on_startup=false", environ={}
            )
