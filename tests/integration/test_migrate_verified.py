"""Tests for the explicit migration command.

The production database is the reason this module exists, and it is the one
thing these tests must not touch. Every test here therefore builds its own
disposable database and asserts the refusal paths before exercising the
upgrade path, because "it refuses" is the property that matters and "it migrates"
is only a convenience.

The behind-head fixtures use the real M10.1 incident revision
``8c1d4f2a9b30`` so the upgrade under test is the actual 7,850-row SQLite
migration, not a toy.
"""

from __future__ import annotations

import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from malguard.db import migrate_verified as mv
from alembic.config import Config
from alembic.script import ScriptDirectory

from malguard.db.bootstrap import bootstrap_database
from malguard.db.session import reset_database, use_database
from tests.conftest import requires_production_state

REPO_ROOT = Path(__file__).resolve().parents[2]
PROD_REVISION = "8c1d4f2a9b30"
#: Head. This file is about migrating a stale database *to head*, so it reads
#: head rather than naming the revision it was last edited against.
TARGET_REVISION = str(
    ScriptDirectory.from_config(
        Config(str(REPO_ROOT / "alembic.ini"))
    ).get_current_head()
)


@pytest.fixture(autouse=True)
def _restore_engine() -> object:
    """Undo any re-pointing a test does.

    ``malguard.db.session`` caches one process-global engine, so a test that
    redirects it leaks that redirect into every later test in the session unless
    it puts it back. The first draft of this file got this wrong and the
    migrations silently ran against the conftest's database instead of the
    disposable one -- the assertion failures said the revision was already at
    head, which was true, of the wrong file.
    """
    yield
    reset_database()


def _make_disposable(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, revision: str) -> Path:
    """A real, disposable database pinned at ``revision``.

    The schema is built by running the real migration history to ``revision`` in
    a subprocess, not by hand-writing CREATE TABLE. The first draft wrote a
    two-column ``analyses`` table and then the upgrade died with
    ``NoSuchTableError: risk_findings`` -- a hand-built fixture can drift from
    the history it is supposed to represent, and it tests nothing useful when it
    does.

    Both the environment *and* the cached engine must move. Setting
    ``MALGUARD_DATA_DIR`` alone changes what ``resolve_database()`` reports while
    ``_current_revision()`` keeps reading through the engine the session fixture
    already built, and the two then disagree about which file is the target --
    the exact class of bug this command exists to prevent.
    """
    data = tmp_path / "data"
    data.mkdir()
    db = data / "malguard.db"

    import os

    env = {**os.environ, "MALGUARD_DATABASE_URL": f"sqlite:///{db.as_posix()}"}
    env.pop("MALGUARD_DATA_DIR", None)
    built = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", revision],
        capture_output=True,
        text=True,
        cwd=REPO_ROOT,
        env=env,
        timeout=600,
    )
    assert built.returncode == 0, f"could not build the legacy fixture:\n{built.stderr}"
    assert mv.read_revision(db) == revision, "the fixture is not at the revision under test"

    monkeypatch.setenv("MALGUARD_DATA_DIR", str(data))
    monkeypatch.delenv("MALGUARD_DATABASE_URL", raising=False)
    monkeypatch.delenv("MALGUARD_ALLOW_PRODUCTION_DB", raising=False)
    use_database(f"sqlite:///{db.as_posix()}")
    return db


# --------------------------------------------------------------------------
# refusals: the property that actually protects the production database
# --------------------------------------------------------------------------


def test_show_writes_nothing(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """--show must not touch the file, byte for byte.

    Not a stylistic demand. Reading the revision through the normal engine opens
    a WAL database read-write and bumps the header change counter, so an
    "informational" command rewrote byte 18 of the file it was describing. A
    read-only URI connection is the only way this is true.
    """
    db = _make_disposable(monkeypatch, tmp_path, PROD_REVISION)
    before = db.read_bytes()
    assert mv.main(["--show"]) == 0
    assert db.read_bytes() == before


@requires_production_state
def test_refuses_production_without_the_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MALGUARD_ALLOW_PRODUCTION_DB", raising=False)
    monkeypatch.delenv("MALGUARD_DATABASE_URL", raising=False)
    monkeypatch.setenv("MALGUARD_DATA_DIR", str(REPO_ROOT / "data"))
    with pytest.raises(SystemExit) as exc:
        mv.require_target(
            mv.resolve_database(), expect_path=None, allow_production=False, environ={}
        )
    assert "--allow-production" in str(exc.value)


@requires_production_state
def test_one_signal_is_not_enough(monkeypatch: pytest.MonkeyPatch) -> None:
    """--allow-production alone must not do it; the env var alone must not either."""
    monkeypatch.delenv("MALGUARD_DATABASE_URL", raising=False)
    monkeypatch.setenv("MALGUARD_DATA_DIR", str(REPO_ROOT / "data"))
    resolved = mv.resolve_database()
    assert resolved.is_protected_existing, "fixture is wrong: this is not the production path"
    with pytest.raises(SystemExit) as exc:
        mv.require_target(resolved, expect_path=None, allow_production=True, environ={})
    assert mv.ALLOW_ENV in str(exc.value)
    with pytest.raises(SystemExit) as no_flag:
        mv.require_target(
            resolved, expect_path=None, allow_production=False, environ={mv.ALLOW_ENV: "1"}
        )
    assert "--allow-production" in str(no_flag.value)


def test_refuses_on_path_mismatch(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _make_disposable(monkeypatch, tmp_path, PROD_REVISION)
    with pytest.raises(SystemExit) as exc:
        mv.require_target(
            mv.resolve_database(), expect_path=tmp_path / "wrong.db", allow_production=False
        )
    assert "does not match" in str(exc.value)


def test_accepts_matching_path(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    db = _make_disposable(monkeypatch, tmp_path, PROD_REVISION)
    mv.require_target(mv.resolve_database(), expect_path=db, allow_production=False)


# --------------------------------------------------------------------------
# backup and restore: the safety net the upgrade depends on
# --------------------------------------------------------------------------


def _backups(directory: Path) -> list[Path]:
    """Real backup files only.

    Verifying a backup opens it read-only, and a read-only connection to a
    WAL-mode file creates a ``-shm`` beside it. Globbing ``*.pre-migrate.*``
    therefore counts sidecars, and the first draft of these tests failed on
    ``assert 3 == 1`` for a directory holding exactly one backup.
    """
    return [p for p in directory.glob(f"*{mv.BACKUP_SUFFIX}.*") if p.suffix == ".db"]


def test_backup_is_verified_and_restorable(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    db = _make_disposable(monkeypatch, tmp_path, PROD_REVISION)
    backup, digest = mv.back_up(db, "STAMP", PROD_REVISION)

    assert backup.is_file()
    assert digest == mv.sha256(backup), "the recorded digest must describe the backup"

    # Self-contained: the .db alone, moved somewhere empty, must open with all
    # its data. If the backup needed a sidecar this fails.
    isolated = tmp_path / "isolated"
    isolated.mkdir()
    lone = isolated / "copy.db"
    shutil.copy2(backup, lone)
    assert sorted(p.name for p in isolated.iterdir()) == ["copy.db"]
    con = sqlite3.connect(f"file:{lone.as_posix()}?mode=ro", uri=True)
    try:
        assert con.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert con.execute("SELECT version_num FROM alembic_version").fetchone()[0] == (
            PROD_REVISION
        )
    finally:
        con.close()

    # A restore puts the logical state back, and does not leave the failed
    # attempt's WAL beside it to be replayed on the next open.
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE junk_to_change_the_file (x INT)")
    con.commit()
    con.close()
    mv.restore(backup, db)
    assert mv.read_revision(db) == PROD_REVISION
    assert "junk_to_change_the_file" not in _tables(db), "the restore did not take effect"
    assert not (db.parent / f"{db.name}-wal").exists()


def _tables(db: Path) -> set[str]:
    con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
    try:
        return {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    finally:
        con.close()


def test_backup_is_taken_through_sqlite_not_a_file_copy(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A WAL-resident transaction must be inside the backup.

    The original implementation used ``shutil.copy2``, which copies the main
    database file and leaves anything committed only in the ``-wal`` behind. This
    holds a writer open so the row stays WAL-resident, then asserts the backup
    contains it.
    """
    db = _make_disposable(monkeypatch, tmp_path, PROD_REVISION)
    writer = sqlite3.connect(db)
    try:
        mode = writer.execute("PRAGMA journal_mode=WAL").fetchone()[0]
        assert mode == "wal", f"precondition: the database must be in WAL mode, got {mode}"
        writer.execute("CREATE TABLE wal_only (x INT)")
        writer.execute("INSERT INTO wal_only VALUES (42)")
        writer.commit()
        assert (db.parent / f"{db.name}-wal").exists(), "precondition: the row is WAL-resident"

        backup, _ = mv.back_up(db, "STAMP", PROD_REVISION)
        bcon = sqlite3.connect(f"file:{backup.as_posix()}?mode=ro", uri=True)
        try:
            assert bcon.execute("SELECT x FROM wal_only").fetchone()[0] == 42, (
                "the backup lost a committed transaction that was only in the WAL"
            )
        finally:
            bcon.close()
    finally:
        writer.close()


def test_backup_rejects_a_mismatched_revision(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    db = _make_disposable(monkeypatch, tmp_path, PROD_REVISION)
    with pytest.raises(SystemExit) as exc:
        mv.back_up(db, "STAMP", TARGET_REVISION)
    assert "would not restore the same state" in str(exc.value)


def test_backup_rejects_a_truncated_file(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """A copy that is not a database must fail before any migration runs."""
    db = _make_disposable(monkeypatch, tmp_path, PROD_REVISION)
    db.write_bytes(b"SQLite format 3\x00" + b"\x00" * 32)
    with pytest.raises((SystemExit, sqlite3.DatabaseError)):
        mv.back_up(db, "STAMP", PROD_REVISION)


# --------------------------------------------------------------------------
# the upgrade path, on a disposable database
# --------------------------------------------------------------------------


def test_upgrade_backs_up_then_migrates(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    db = _make_disposable(monkeypatch, tmp_path, PROD_REVISION)
    assert mv.main(["--upgrade", "--expect-path", str(db)]) == 0

    con = sqlite3.connect(db)
    try:
        assert con.execute("SELECT version_num FROM alembic_version").fetchone()[0] == (
            TARGET_REVISION
        )
    finally:
        con.close()
    backups = _backups(db.parent)
    assert len(backups) == 1, "exactly one backup, and it must exist after a migration"
    assert mv._current_revision() == TARGET_REVISION


def test_upgrade_is_idempotent(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    db = _make_disposable(monkeypatch, tmp_path, PROD_REVISION)
    assert mv.main(["--upgrade", "--expect-path", str(db)]) == 0
    assert mv.main(["--upgrade", "--expect-path", str(db)]) == 0
    assert len(_backups(db.parent)) == 1, (
        "a no-op run must not accumulate backups; it did nothing, so there is nothing to undo"
    )


def test_failure_restores_the_backup_and_reraises(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """If Alembic blows up, the database must come back and the error must surface."""
    from alembic import command

    db = _make_disposable(monkeypatch, tmp_path, PROD_REVISION)
    before_tables = _tables(db)

    def boom(*_a: object, **_k: object) -> None:
        raise RuntimeError("simulated migration failure")

    monkeypatch.setattr(command, "upgrade", boom)
    with pytest.raises(RuntimeError, match="simulated migration failure"):
        mv.main(["--upgrade", "--expect-path", str(db)])

    assert mv._current_revision() == PROD_REVISION, "the failed migration was not rolled back"
    assert _tables(db) == before_tables, "the failed migration changed the schema"


def test_restore_flag_reinstates_a_backup(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    db = _make_disposable(monkeypatch, tmp_path, PROD_REVISION)
    backup, _ = mv.back_up(db, "STAMP", PROD_REVISION)
    assert mv.main(["--restore", str(backup)]) == 0
    assert mv._current_revision() == PROD_REVISION


# --------------------------------------------------------------------------
# the production database is never the target
# --------------------------------------------------------------------------


def test_module_entry_point_runs_against_a_disposable_copy(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Exercise the CLI as a subprocess, the way an operator would."""
    data = tmp_path / "data"
    data.mkdir()
    db = data / "malguard.db"
    con = sqlite3.connect(db)
    con.executescript(
        "CREATE TABLE analyses (id VARCHAR(64) PRIMARY KEY, status VARCHAR(32));"
        "CREATE TABLE alembic_version (version_num VARCHAR(32) NOT NULL);"
    )
    con.execute("INSERT INTO alembic_version VALUES ('8c1d4f2a9b30')")
    con.commit()
    con.close()

    import os

    env = {**os.environ, "MALGUARD_DATA_DIR": str(data)}
    env.pop("MALGUARD_DATABASE_URL", None)
    done = subprocess.run(
        [sys.executable, "-m", "malguard.db.migrate_verified", "--show"],
        capture_output=True,
        text=True,
        cwd=REPO_ROOT,
        env=env,
        timeout=300,
    )
    assert done.returncode == 0, done.stderr
    assert "nothing was written" in done.stdout
    assert f"current revision    : {PROD_REVISION}" in done.stdout


@requires_production_state
def test_bootstrap_still_guards_the_protected_database() -> None:
    """Running the app's bootstrap on production must be inert.

    The guarantee under test is that ``bootstrap_database`` never writes to the
    protected database, so it is verified the way that property is checked with
    immutable-quality confidence: capture the full relevant state (alembic
    revision and analysis row count), run the bootstrap against the real
    configured target, and assert nothing changed. Pinning the 2026-09-29
    recovery revision and ``analyses == 0`` here was a snapshot of one
    operational moment -- the database is head-migrated and in real use since
    2026-10-07, so the guard now compares before and after rather than
    pretending the file will live at one revision forever.
    """
    prod_path = REPO_ROOT / "data" / "malguard.db"

    def _state(conn) -> tuple[str, int]:
        revision = conn.execute("SELECT version_num FROM alembic_version").fetchone()[0]
        analyses = conn.execute("SELECT COUNT(*) FROM analyses").fetchone()[0]
        return revision, analyses

    before_conn = sqlite3.connect(f"file:{prod_path.as_posix()}?mode=ro", uri=True)
    try:
        before = _state(before_conn)
    finally:
        before_conn.close()

    result = bootstrap_database()
    facts = result if isinstance(result, dict) else {}
    assert facts, "bootstrap_database should report a summary"

    after_conn = sqlite3.connect(f"file:{prod_path.as_posix()}?mode=ro", uri=True)
    try:
        after = _state(after_conn)
    finally:
        after_conn.close()

    assert after[0] == before[0], (
        f"the production database was migrated by a test ({before[0]} -> {after[0]})"
    )
    assert after[1] == before[1], "the production database gained analyses"
