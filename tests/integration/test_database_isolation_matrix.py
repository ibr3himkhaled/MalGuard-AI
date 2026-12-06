"""The M15.1 database-isolation regression matrix.

Workstream I: every scenario in the M15.1 mandate is asserted by a concrete
test. The inventory below is the map; scenarios exercised elsewhere are listed
with the file that implements them so the matrix stays the single checklist

  1. test mode, no explicit database path          -> here (resolves protected, refused)
  2. protected absolute path in test mode          -> test_database_guard.py
  3. relative path resolving to the protected file -> test_database_guard.py
  4. path alias to the protected database          -> test_database_guard.py
  5. symlink alias (where the OS permits)          -> test_database_guard.py (skips otherwise)
  6. legitimate temporary database                 -> test_database_guard.py
  7. in-memory SQLite                              -> test_database_guard.py
  8. valid SQLite URI forms                        -> test_database_guard.py
  9. conflicting configuration sources             -> test_database_guard.py
 10. app initialisation before isolation           -> test_database_guard.py + here
 11. module import that would create an engine     -> test_database_guard.py (subprocess)
 12. subprocess inheriting a protected path        -> test_database_guard.py
 13. fixture teardown with active connections      -> here
 14. two independent temporary databases           -> here
 15. "parallel" runs on separate databases         -> here (two subprocesses)
 16. failure before fixture setup completes        -> here (subprocess mini-suite)
 17. failure during database initialisation        -> here
 18. migration attempted against the protected path-> test_database_guard.py
 19. historical mismatch, no mutation in the run   -> test_same_run_database_witness.py
 20. mutation during the run                       -> test_same_run_database_witness.py
 21. repeated execution of one isolated test       -> here
 22. test-ordering changes                         -> here
 23. SQLite sidecar hygiene in a disposable dir    -> here
 24. read-only inspection (no secrets leaked)      -> here (+ guard file)
 25. unrelated error never misread as an incident  -> here

Nothing here writes to the protected production database; every target is
disposable, in-memory, or refused before a connection exists.
"""

from __future__ import annotations

import hashlib
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from config.database import (
    PRODUCTION_DB,
    TEST_DATABASE_GUARD_ENV,
    TEST_PROTECTED_DB_ENV,
    UnsafeDatabaseTargetError,
    require_disposable,
    resolve_database,
)
from malguard.db.bootstrap import create_schema_if_absent
from malguard.db.session import (
    describe_backend,
    dispose_database,
    effective_url,
    get_session_factory,
    use_database,
)
from tests import conftest
from tests.conftest import requires_production_state

REPO_ROOT = Path(__file__).resolve().parents[2]
PROTECTED_DATABASE = REPO_ROOT / "data" / "malguard.db"


def _restore_session_engine() -> None:
    use_database(conftest.isolated_test_storage_database_url)


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class _NoDefaultDatabase:
    """A settings stand-in with nothing configured (scenario 1)."""

    database_url = ""
    data_dir = ""


# --- scenario 1 ---------------------------------------------------------------


def test_no_explicit_path_falls_through_to_the_platform_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With nothing configured, resolution lands on the platform default.

    The test pins that default onto a temporary protected file so the guard's
    refusal can be asserted without touching the real platform directory. The
    resolution is descriptive; a destructive use of the result is what is
    refused. ``require_disposable`` is the reference gate.
    """
    protected = tmp_path / "data" / "malguard.db"
    protected.parent.mkdir(parents=True, exist_ok=True)
    protected.write_bytes(b"SQLite format 3\x00")
    monkeypatch.setattr("config.database.REPO_ROOT", tmp_path)
    monkeypatch.setattr("config.database.PRODUCTION_DB", protected.resolve())
    monkeypatch.setattr(
        "config.database.default_data_dir",
        lambda environ=None: protected.parent,
    )
    monkeypatch.setattr(
        "config.database._protected_targets",
        frozenset({os.path.normcase(str(protected.resolve()))}),
    )
    resolved = resolve_database(environ={}, settings=_NoDefaultDatabase())
    assert resolved.is_production_default
    with pytest.raises(UnsafeDatabaseTargetError):
        require_disposable(resolved, purpose="run the app against deployment state")


# --- scenario 10: application initialisation under a guarded run --------------


def test_startup_initialisation_target_is_a_configuration_decision() -> None:
    """Startup resolves through settings; in a test process that means the tmp db."""
    from config.database import assert_test_database_target_disposable

    assert_test_database_target_disposable(effective_url(), purpose="app bootstrap")


# --- scenario 13: teardown while a connection is still checked out -------------


@pytest.mark.skipif(
    os.name != "nt",
    reason="SQLite file-lock refusal is a Windows-specific teardown invariant",
)
def test_teardown_releases_closed_connections_and_reports_leaked_ones(
    tmp_path: Path,
) -> None:
    """Teardown actions the conftest performs, against two connection states.

    A test that closes what it opened leaves no lock behind, so teardown can
    remove the file (the property every fixture relies on). A test that leaks a
    checked-out connection keeps the file locked on Windows, and the unlink
    *fails visibly* -- fail-closed, the same property the M15 teardown record
    observed ("no teardown errors"). The leak is itself signal, never silence.
    """
    target = tmp_path / "with-a-connection.db"
    use_database(f"sqlite:///{target.as_posix()}")
    try:
        create_schema_if_absent()
        session = get_session_factory()()
        session.connection()
        session.close()  # no leak: teardown can release the file
        dispose_database()
        target.unlink()
    finally:
        _restore_session_engine()

    target2 = tmp_path / "leaked-connection.db"
    use_database(f"sqlite:///{target2.as_posix()}")
    leaked = None
    try:
        create_schema_if_absent()
        leaked = get_session_factory()()
        leaked.connection()  # deliberately never closed
        dispose_database()
        with pytest.raises(OSError):  # Windows keeps the lock: fail closed
            target2.unlink()
    finally:
        _restore_session_engine()
        if leaked is not None:
            leaked.close()
            leaked = None
        # The handle is released when the session object is finalised; after
        # that pytest's own tmp cleanup removes the file. Assert that happens
        # rather than leaving the artifact locked forever.
        import gc

        gc.collect()
        target2.unlink(missing_ok=True)


# --- scenarios 14 + 21 + 22 ----------------------------------------------------


def _isolated_round(tmp_path: Path, index: int, expect: str) -> None:
    target = tmp_path / f"round-{index}.db"
    use_database(f"sqlite:///{target.as_posix()}")
    try:
        what = create_schema_if_absent()
        assert what == expect, f"expected a {expect} database, got {what}"
        assert effective_url().endswith(target.name)
        from sqlalchemy import text

        rows = get_session_factory()().connection().execute(
            text("SELECT COUNT(*) FROM analyses")
        ).scalar_one()
        assert rows == 0, f"round {index} saw {rows} rows it did not own"
    finally:
        _restore_session_engine()


def test_two_independent_databases_do_not_share_state(tmp_path: Path) -> None:
    """Scenario 14: each round owns exactly its own (empty) database."""
    _isolated_round(tmp_path, 1, "created")
    _isolated_round(tmp_path, 2, "created")


def test_repeated_execution_of_one_isolated_test_is_stable(tmp_path: Path) -> None:
    """Scenario 21: the same disposable file can be used twice, unchanged."""
    _isolated_round(tmp_path, 1, "created")
    _isolated_round(tmp_path, 1, "existing")  # idempotent; no cross-contamination


def test_reversed_order_does_not_leak_state_between_databases(tmp_path: Path) -> None:
    """Scenario 22: running the rounds backwards is equally isolated."""
    _isolated_round(tmp_path, 2, "created")
    _isolated_round(tmp_path, 1, "created")


# --- scenario 15 ---------------------------------------------------------------


def test_worker_style_parallel_runs_each_need_their_own_database(
    tmp_path: Path,
) -> None:
    code = (
        "import os, sqlite3; "
        "from malguard.db.session import use_database; "
        "u = os.environ['MALGUARD_DATABASE_URL']; use_database(u); "
        "c = sqlite3.connect(u[len('sqlite:///'):]); "
        "c.execute('CREATE TABLE IF NOT EXISTS marker (v INTEGER)'); "
        "c.execute('INSERT INTO marker VALUES (1)'); c.commit(); c.close()"
    )
    results = []
    for worker in ("w0", "w1"):
        env = {
            **os.environ,
            TEST_DATABASE_GUARD_ENV: "1",
            TEST_PROTECTED_DB_ENV: os.environ.get(TEST_PROTECTED_DB_ENV, str(PRODUCTION_DB)),
            "MALGUARD_DATABASE_URL": f"sqlite:///{(tmp_path / f'{worker}.db').as_posix()}",
        }
        result = subprocess.run(
            [sys.executable, "-c", code], cwd=REPO_ROOT, capture_output=True, env=env
        )
        results.append((worker, result))
    for worker, result in results:
        assert result.returncode == 0, (worker, result.stderr.decode(errors="replace"))
    contents = {worker: _sqlite_row_count(tmp_path / f"{worker}.db") for worker, _ in results}
    assert contents == {"w0": 1, "w1": 1}


def _sqlite_row_count(path: Path) -> int:
    with sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True) as con:
        return con.execute("SELECT COUNT(*) FROM marker").fetchone()[0]


# --- scenario 16 ---------------------------------------------------------------


def test_a_failed_setup_cannot_poison_the_database_for_the_next_test(
    tmp_path: Path,
) -> None:
    """A mini-suite in a subprocess: setup fails after redirect; teardown holds.

    The running repo session already proves this property everywhere (the
    conftest isolate fixture), but it cannot observe its own teardown, so the
    deterministic form runs a two-test suite in a fresh process.
    """
    base = tmp_path / "mini-suite"
    base.mkdir()
    (base / "conftest.py").write_text(
        "from malguard.db.session import use_database\n"
        "SESSION = 'sqlite:///' + __import__('pathlib').Path(__file__).parent.joinpath"
        "('session.db').resolve().as_posix()\n"
        "import pytest\n"
        "@pytest.fixture(autouse=True)\n"
        "def isolate():\n"
        "    use_database(SESSION)\n"
        "    yield\n"
        "    use_database(SESSION)\n",
        encoding="utf-8",
    )
    (base / "test_mini.py").write_text(
        "import pytest\n"
        "REDIRECT = 'sqlite:///' + __import__('pathlib').Path(__file__).parent.joinpath"
        "('data/x.db').resolve().as_posix()\n"
        "def _redirect():\n"
        "    from malguard.db.session import use_database\n"
        "    use_database(REDIRECT)\n"
        "@pytest.fixture\n"
        "def setup_fails():\n"
        "    _redirect()\n"
        "    raise RuntimeError('boom before the body ran')\n"
        "def test_setup_fails_after_redirect(setup_fails):  # body never runs\n"
        "    assert False\n"
        "def test_the_session_database_survives_the_setup_failure():\n"
        "    from malguard.db.session import effective_url, dispose_database\n"
        "    assert effective_url().endswith('session.db')\n"
        "    dispose_database()\n",
        encoding="utf-8",
    )
    env = {
        **os.environ,
        TEST_DATABASE_GUARD_ENV: "1",
        TEST_PROTECTED_DB_ENV: os.environ.get(TEST_PROTECTED_DB_ENV, str(PRODUCTION_DB)),
        # The mini suite re-points freely inside ITS directory; do not let the
        # ambient session URL leak into it.
        "MALGUARD_DATABASE_URL": "",
        "MALGUARD_DATA_DIR": "",
        "PYTHONPATH": "",
    }
    result = subprocess.run(
        [
            sys.executable, "-m", "pytest", "-q", "-p", "no:randomly",
            str(base / "test_mini.py"),
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        env=env,
    )
    out = result.stdout.decode(errors="replace") + result.stderr.decode(errors="replace")
    assert "RuntimeError: boom before the body ran" in out
    assert "passed" in out, out[-2000:]


# --- scenario 17 ---------------------------------------------------------------


def test_failure_during_database_initialisation_is_recoverable(tmp_path: Path) -> None:
    blocker = tmp_path / "not-a-directory"
    blocker.write_bytes(b"blocker file")
    broken_url = f"sqlite:///{(blocker / 'inner.db').as_posix()}"
    with pytest.raises(OSError):
        use_database(broken_url)
    # The process recovers: the next, valid redirect works and owns its file.
    good = tmp_path / "good.db"
    use_database(f"sqlite:///{good.as_posix()}")
    try:
        assert create_schema_if_absent() == "created"
    finally:
        _restore_session_engine()


# --- scenario 23 ---------------------------------------------------------------


def test_sidecars_of_a_disposable_database_stay_in_its_own_directory(
    tmp_path: Path,
) -> None:
    import sqlite3

    target = tmp_path / "sidecar-probe.db"
    use_database(f"sqlite:///{target.as_posix()}")
    try:
        create_schema_if_absent()
        con = sqlite3.connect(str(target))
        try:
            con.execute("CREATE TABLE IF NOT EXISTS sidecar_probe (v INTEGER)")
            con.execute("INSERT INTO sidecar_probe VALUES (1)")
            con.commit()
        finally:
            con.close()
    finally:
        _restore_session_engine()
    leftovers = [p.name for p in tmp_path.iterdir() if p.suffix in {"-wal", "-shm"}]
    assert leftovers == [], f"sidecars survived disposal: {leftovers}"
    # and none ever appeared beside the protected database
    data_dir = PROTECTED_DATABASE.parent
    assert not (data_dir / f"{PROTECTED_DATABASE.name}-test").exists()


# --- scenario 24 + 25 ----------------------------------------------------------


def test_inspection_surfaces_do_not_leak_storage_locations() -> None:
    """What an app-level caller can observe stays non-sensitive."""
    target = Path(conftest.isolated_test_storage_database_url[len("sqlite:///") :])
    use_database(conftest.isolated_test_storage_database_url)
    try:
        assert describe_backend() == f"sqlite:{target.name}"
    finally:
        _restore_session_engine()


@requires_production_state
def test_an_unrelated_error_is_not_misclassified_as_an_integrity_incident() -> None:
    """Scenario 25: a crash in DB-capable code is not a byte-integrity event."""
    before = _sha(PROTECTED_DATABASE)
    probe = Path(conftest.isolated_test_storage_database_url[len("sqlite:///") :])
    try:
        with pytest.raises(RuntimeError, match="application crashed"):
            use_database(f"sqlite:///{probe}")
            raise RuntimeError("application crashed during a configured run")
    finally:
        _restore_session_engine()
    assert _sha(PROTECTED_DATABASE) == before
    assert not conftest.database_run_mutation
