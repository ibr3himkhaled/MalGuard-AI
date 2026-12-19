"""The engine boundary must fail closed against the protected database.

M15.1, Workstream E. ``config.require_disposable`` already guards the paths
that declare themselves destructive (Alembic's ``env.py`` and the migration and
seed scripts). What it did not cover is :mod:`malguard.db.session` -- the
process-wide engine that every repository write and every fixture goes
through. A test that resolved to the protected file by any route other than
the conftest session fixture connected silently. During M15.1's investigation
of the 2026-10-23 07:41 byte event, a WAL-mode connection that checked its
pages into the main file and closed was the verified write signature (the
change counter did not move while the bytes did), so the guard fires *before*
an engine exists: no connection, no WAL sidecar, no write.

Each test here asserts one scenario from the M15.1 isolation matrix; the
protected production file is never opened by any of them -- refusal happens at
URL construction. Allowed targets are disposable or in-memory SQLite, except
for external DSNs that a test operator explicitly attests are disposable.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from config.database import (
    ALLOW_PRODUCTION_ENV,
    PRODUCTION_DB,
    TEST_DATABASE_GUARD_ENV,
    TEST_ALLOW_NON_SQLITE_ENV,
    UnsafeDatabaseTargetError,
    assert_test_database_target_disposable,
    protected_database_targets,
)
from malguard.db.session import current_url, dispose_database, use_database

REPO_ROOT = Path(__file__).resolve().parents[2]
PROD_URL = f"sqlite:///{PRODUCTION_DB.as_posix()}"


# --- scenarios 1-4: production fallback, absolute, relative and alias paths ---


def test_refuses_the_in_process_fallback_to_the_protected_file() -> None:
    """Scenario 1+2: an engine built from the protected file must be refused."""
    with pytest.raises(UnsafeDatabaseTargetError) as excinfo:
        use_database(PROD_URL)
    assert str(PRODUCTION_DB) in str(excinfo.value)
    assert "disposable" in str(excinfo.value)
    # The refusal happened before any engine was rebuilt: the override the
    # session fixture installed is still the live one.
    assert current_url() is not None


def test_refuses_a_relative_url_that_resolves_to_the_protected_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Scenario 3: ``./data/malguard.db`` is production, not ``D:/data``.

    The naive split behind ``url.split("://")`` turned the relative form into a
    drive-rooted path once (see ``config.database._from_url``), which would have
    made the guard compare against the wrong file. The engine boundary shares
    the canonical resolver, so it inherits that correction.
    """
    protected = tmp_path / "data" / "malguard.db"
    protected.parent.mkdir(parents=True, exist_ok=True)
    protected.write_bytes(b"SQLite format 3\x00")
    monkeypatch.setattr("config.database.REPO_ROOT", tmp_path)
    monkeypatch.setattr("config.database.PRODUCTION_DB", protected.resolve())
    monkeypatch.setattr(
        "config.database._protected_targets",
        frozenset({os.path.normcase(str(protected.resolve()))}),
    )
    with pytest.raises(UnsafeDatabaseTargetError):
        assert_test_database_target_disposable(
            "sqlite:///./data/malguard.db", purpose="re-point the engine"
        )


@pytest.mark.skipif(
    os.name != "nt",
    reason="case-insensitive path and backslash aliases are Windows-specific",
)
def test_refuses_a_case_and_backslash_alias_of_the_protected_file() -> None:
    """Scenario 4: Windows case-insensitivity and separator variants."""
    for spelling in (
        "sqlite:///./DATA/MALGUARD.DB",
        "sqlite:///" + PRODUCTION_DB.as_posix().replace("data", "DATA").replace(
            "malguard.db", "MALGUARD.DB"
        ),
        f"sqlite:///{str(PRODUCTION_DB).replace(chr(92), chr(47))}",
    ):
        with pytest.raises(UnsafeDatabaseTargetError):
            assert_test_database_target_disposable(spelling, purpose="re-point the engine")


def test_protected_targets_are_canonical_and_case_normalised() -> None:
    """Aliases point at the same file, so the guard must compare them so."""
    targets = protected_database_targets()
    assert os.path.normcase(str(PRODUCTION_DB)) in targets


# --- scenario 5: symlink alias (Windows may refuse to create one; skip then) ---


def test_symlink_alias_of_the_production_directory_is_refused(tmp_path: Path) -> None:
    """Scenario 5: a different directory spelling must still be recognised."""
    alias = tmp_path / "alias"
    try:
        alias.symlink_to(REPO_ROOT / "data", target_is_directory=True)
    except OSError as exc:  # pragma: no cover - depends on the host's policy
        pytest.skip(f"this host does not permit creating symlinks: {exc}")
    resolved = f"sqlite:///{(alias / 'malguard.db').as_posix()}"
    with pytest.raises(UnsafeDatabaseTargetError):
        assert_test_database_target_disposable(resolved, purpose="re-point the engine")


# --- scenarios 6-9: legitimate targets stay allowed ---


def test_allows_a_disposable_file(tmp_path: Path) -> None:
    """Scenario 6: the ordinary fixture pattern must keep working."""
    target = tmp_path / "disposable.db"
    use_database(f"sqlite:///{target.as_posix()}")
    try:
        from malguard.db.session import get_engine  # boundary check

        assert get_engine() is not None
    finally:
        _restore_session_engine()


def test_allows_in_memory_and_sqlite_uri_forms(tmp_path: Path) -> None:
    """Scenarios 7+8: in-memory databases and valid URI forms are not rejected."""
    for url in (
        "sqlite://",
        "sqlite:///:memory:",
        f"sqlite:///{(tmp_path / 'uri-form.db').as_posix()}",
    ):
        use_database(url)
        _restore_session_engine()


def test_refuses_a_non_sqlite_target_without_explicit_opt_in(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Remote DSNs are ambiguous and fail closed under the test guard."""
    monkeypatch.delenv(TEST_ALLOW_NON_SQLITE_ENV, raising=False)
    monkeypatch.delenv(ALLOW_PRODUCTION_ENV, raising=False)
    with pytest.raises(UnsafeDatabaseTargetError) as excinfo:
        assert_test_database_target_disposable(
            "postgresql://app:do-not-print@db.example/prod",
            purpose="build the engine",
        )
    message = str(excinfo.value)
    assert TEST_ALLOW_NON_SQLITE_ENV in message
    assert "do-not-print" not in message
    assert "db.example" not in message


def test_allows_a_non_sqlite_target_only_with_explicit_disposable_opt_in(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The operator must explicitly attest that the external test DB is disposable."""
    monkeypatch.delenv(ALLOW_PRODUCTION_ENV, raising=False)
    monkeypatch.setenv(TEST_ALLOW_NON_SQLITE_ENV, "1")
    assert_test_database_target_disposable(
        "postgresql://app:disposable-only@localhost/malguard_test",
        purpose="build the engine",
    )


def test_the_explicit_escape_hatch_still_authorises_the_operator() -> None:
    """The same one the Alembic guard honours, and nothing weaker."""
    engine_url = current_url()
    assert engine_url is not None
    monkeypatched = pytest.MonkeyPatch()
    try:
        monkeypatched.setenv(ALLOW_PRODUCTION_ENV, "1")
        # Guard-level check only: no engine is built, so the protected file is
        # never opened even with the escape hatch armed.
        assert_test_database_target_disposable(PROD_URL, purpose="explicit operator run")
        monkeypatched.delenv(ALLOW_PRODUCTION_ENV)
        with pytest.raises(UnsafeDatabaseTargetError):
            assert_test_database_target_disposable(PROD_URL, purpose="explicit operator run")
    finally:
        monkeypatched.undo()
    assert current_url() == engine_url


def test_a_secret_in_the_url_never_reaches_the_refusal_message() -> None:
    """The error explains the configuration problem without echoing secrets."""
    with pytest.raises(UnsafeDatabaseTargetError) as excinfo:
        assert_test_database_target_disposable(
            f"sqlite://uploader:s3cret@/{PRODUCTION_DB.as_posix()}", purpose="re-point the engine"
        )
    message = str(excinfo.value)
    assert "s3cret" not in message
    assert "sqlite://uploader" not in message


def _restore_session_engine() -> None:
    """Point the engine back at the conftest session database."""
    from tests import conftest

    use_database(conftest.isolated_test_storage_database_url)


# --- scenario 9: conflicting configuration sources ---


def test_environment_beats_settings_and_the_guard_sees_the_result(
    tmp_path: Path,
) -> None:
    """A run's explicit URL wins the precedence, and is judged on its own merits."""
    from config.database import resolve_database

    probe = tmp_path / "from-env.db"
    resolved = resolve_database(environ={"MALGUARD_DATABASE_URL": f"sqlite:///{probe.as_posix()}"})
    assert resolved.source.startswith("MALGUARD_DATABASE_URL (process environment)")
    assert resolved.path == probe.resolve()
    assert os.path.normcase(str(resolved.path)) not in protected_database_targets()


def test_a_conflicting_production_environment_url_is_refused(tmp_path: Path) -> None:
    """Settings say disposable, the environment says production: refuse."""
    from config.database import resolve_database

    # The settings singleton points at the session database during a test run;
    # only the environment would route to the protected file, and that is caught.
    resolved = resolve_database(environ={"MALGUARD_DATABASE_URL": PROD_URL})
    with pytest.raises(UnsafeDatabaseTargetError):
        assert_test_database_target_disposable(resolved.url, purpose="re-point the engine")


# --- scenario 18: migration-capable path against the protected file ---


def test_migration_run_against_the_protected_file_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``assert_disposable_run`` is Alembic's gate; the engine guard agrees."""
    from config.database import assert_disposable_run, resolve_database

    protected = tmp_path / "data" / "malguard.db"
    protected.parent.mkdir(parents=True, exist_ok=True)
    protected.write_bytes(b"SQLite format 3\x00")
    monkeypatch.setattr("config.database.REPO_ROOT", tmp_path)
    monkeypatch.setattr("config.database.PRODUCTION_DB", protected.resolve())
    monkeypatch.setattr(
        "config.database._protected_targets",
        frozenset({os.path.normcase(str(protected.resolve()))}),
    )
    with pytest.raises(UnsafeDatabaseTargetError) as excinfo:
        assert_disposable_run(
            "run alembic migrations",
            resolved=resolve_database(
                environ={"MALGUARD_DATABASE_URL": f"sqlite:///{protected.as_posix()}"}
            ),
        )
    assert "protected production database" in str(excinfo.value)


# --- scenarios 10-12: lifecycle -- import-time, startup, subprocess ---


def test_importing_the_session_module_does_not_create_an_engine() -> None:
    """Scenario 11: no import-time side effect on the engine module."""
    code = (
        "import malguard.db.session as session; "
        "raise SystemExit(0 if session.current_url() is None else 1)"
    )
    result = subprocess.run([sys.executable, "-c", code], cwd=REPO_ROOT, capture_output=True)
    assert result.returncode == 0, result.stderr.decode(errors="replace")


def test_worker_subprocess_inheriting_the_protected_url_is_refused() -> None:
    """Scenario 12: the engagement marker reaches subprocesses via the env."""
    code = (
        "import os; from malguard.db.session import use_database; "
        "use_database(os.environ['MALGUARD_DATABASE_URL'])"
    )
    env = {
        **os.environ,
        TEST_DATABASE_GUARD_ENV: "1",
        "MALGUARD_DATABASE_URL": PROD_URL,
    }
    result = subprocess.run(
        [sys.executable, "-c", code], cwd=REPO_ROOT, capture_output=True, env=env
    )
    joined = result.stdout.decode(errors="replace") + result.stderr.decode(errors="replace")
    assert result.returncode != 0, joined
    assert "protected production database" in joined


def test_worker_subprocess_inheriting_a_disposable_url_is_allowed(tmp_path: Path) -> None:
    """The guard must not make the worker fleet unusable."""
    code = (
        "import os; from malguard.db.session import use_database; "
        "u = os.environ['MALGUARD_DATABASE_URL']; use_database(u); "
        "raise SystemExit(0)"
    )
    env = {
        **os.environ,
        TEST_DATABASE_GUARD_ENV: "1",
        "MALGUARD_DATABASE_URL": f"sqlite:///{(tmp_path / 'worker.db').as_posix()}",
    }
    result = subprocess.run(
        [sys.executable, "-c", code], cwd=REPO_ROOT, capture_output=True, env=env
    )
    assert result.returncode == 0, result.stderr.decode(errors="replace")


def test_bootstrap_style_initialization_goes_where_the_fixture_points(
    tmp_path: Path,
) -> None:
    """Scenario 10: app initialization during a test run targets the redirect."""
    from malguard.db.bootstrap import create_schema_if_absent

    target = tmp_path / "bootstrap-probe.db"
    use_database(f"sqlite:///{target.as_posix()}")
    try:
        assert create_schema_if_absent() == "created"
        import sqlite3

        with sqlite3.connect(f"file:{target.as_posix()}?mode=ro", uri=True) as con:
            row = con.execute("SELECT version_num FROM alembic_version").fetchone()
        assert row is not None
    finally:
        _restore_session_engine()


def test_guard_engagement_is_reported_honestly() -> None:
    """The guard is armed inside this session (the invariant the rest relies on)."""
    from config.database import test_database_guard_engaged

    assert test_database_guard_engaged()


def test_unused_engine_machinery_does_not_hide_a_production_target() -> None:
    """Scenario 25's corollary: closing an engine leaves no protected target."""
    dispose_database()
    # Rebuild against the session database: the guard's refusal list is not the
    # live target, so this succeeds even though the engine was dropped.
    _restore_session_engine()
    assert current_url() is not None


# --- fresh install on the protected path -------------------------------------
#
# A first run at the default data location has no database file. The bootstrap
# creates one and stamps it, and the stamp is guarded -- so by then the file
# exists and, on the default path, it *is* the protected database. Judging the
# guard on the state after creation made every clean install refuse to start on
# the database it had just made itself. Protection is about destroying what is
# already there, so the bootstrap reports the state from before it created the
# file. These two tests pin both halves of that rule.


def _protect(monkeypatch: pytest.MonkeyPatch, target: Path) -> Path:
    """Make ``target`` the protected production database for this test.

    The real protected file is never involved: the property reads the module
    global at call time, so pointing it at a temporary path exercises the same
    branch with nothing at stake. The session's engine-target guard keeps its
    own cached set, computed before this ran, so the temporary path is still a
    legal engine target.
    """
    import config.database as database

    resolved = target.resolve()
    monkeypatch.setattr(database, "PRODUCTION_DB", resolved)
    # A normal first run is not a declared destructive run: MALGUARD_REQUIRE_
    # DISPOSABLE_DB is what the test session sets, and it refuses the protected
    # path on its own. The scenario under test is the plain application start.
    monkeypatch.delenv("MALGUARD_REQUIRE_DISPOSABLE_DB", raising=False)
    monkeypatch.delenv(ALLOW_PRODUCTION_ENV, raising=False)
    return resolved


def test_fresh_bootstrap_creates_and_stamps_a_database_on_the_protected_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A clean install on the default path must start, not refuse its own file."""
    from malguard.db.bootstrap import create_schema_if_absent

    data_dir = tmp_path / "data"
    data_dir.mkdir()
    target = data_dir / "malguard.db"
    assert not target.exists()
    protected = _protect(monkeypatch, target)

    use_database(f"sqlite:///{target.as_posix()}")
    try:
        assert create_schema_if_absent() == "created"
        assert target.exists(), "the bootstrap created the database"
        import sqlite3

        with sqlite3.connect(f"file:{target.as_posix()}?mode=ro", uri=True) as con:
            row = con.execute("SELECT version_num FROM alembic_version").fetchone()
        assert row is not None, "the new database is stamped at head"
        assert protected.exists()
    finally:
        _restore_session_engine()


def test_a_database_that_already_existed_on_the_protected_path_is_still_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The pre-state rule must not become a way in to an existing production file."""
    from malguard.db.bootstrap import create_schema_if_absent

    data_dir = tmp_path / "data"
    data_dir.mkdir()
    target = data_dir / "malguard.db"
    # An empty SQLite file: the bootstrap would create the schema in it, and it
    # is the case where "existed before" is the only thing separating it from a
    # clean install. An empty file at the production path is still the
    # production database's path.
    target.write_bytes(b"")
    assert target.exists()
    _protect(monkeypatch, target)

    use_database(f"sqlite:///{target.as_posix()}")
    try:
        with pytest.raises(UnsafeDatabaseTargetError) as excinfo:
            create_schema_if_absent()
        assert "protected production database" in str(excinfo.value)
        assert "exists" in str(excinfo.value)
    finally:
        _restore_session_engine()
