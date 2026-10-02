"""The seeded fixture timestamps must be internally consistent.

``scripts/seed_browser_env.py`` backdates its rows so a browser-verification
environment shows a plausible spread of history rather than sixty jobs that all
finished in the same second. Backdating is the part that can quietly go wrong:
``analysis_store.create`` pins ``started_at`` to the instant the row was created
and only fills it when it is ``None``, so passing a backdated value through
``create`` has no effect, while ``save`` always writes ``completed_at`` from the
result. Handing ``save`` a backdated ``completed_at`` therefore produces rows
whose completion precedes their own start.

The reason that stayed hidden is worth stating, because it is the kind of bug
that hides again: ``save`` clamps ``duration_ms`` at zero, so an impossible
interval surfaces as a tidy ``0 ms`` rather than as an error. Nothing raised, the
data looked plausible, and the chart rendered.

So these tests assert the invariants directly on a real seeded database rather
than trusting the fixture: ordered timestamps, a positive duration, a spread of
distinct creation times, and -- because the store only fills ``started_at`` when
it is ``None`` -- that the explicit retime in the seed is what makes it true.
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


DB_ENV_KEYS = (
    "MALGUARD_DATA_DIR",
    "MALGUARD_DATABASE_URL",
    "MALGUARD_ALLOW_PRODUCTION_DB",
    "MALGUARD_REQUIRE_DISPOSABLE_DB",
)


def _clean_env(**extra: str) -> dict[str, str]:
    env = dict(os.environ)
    for key in DB_ENV_KEYS:
        env.pop(key, None)
    env.update(extra)
    return env


def _alembic(db: Path, *args: str) -> None:
    proc = subprocess.run(
        [PYTHON, "-m", "alembic", "-x", f"url=sqlite:///{db.as_posix()}", *args],
        cwd=REPO_ROOT,
        env=_clean_env(),
        capture_output=True,
        text=True,
        timeout=900,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr


@pytest.fixture(scope="module")
def seeded(tmp_path_factory) -> Path:
    """A disposable database, migrated to head and then seeded."""
    db = tmp_path_factory.mktemp("seeded") / "malguard.db"
    _alembic(db, "upgrade", "head")
    url = f"sqlite:///{db.as_posix()}"
    # The seed requires --database *and* a configuration that resolves to the
    # same file. Naming one while the process points somewhere else is exactly
    # the mismatch the guard exists to catch, so both are set here.
    #
    # MALGUARD_DATA_DIR is set as well, and for a different reason: users.json
    # follows data_dir, not the database target, so a run that redirected only
    # the database would still create production users.
    proc = subprocess.run(
        [PYTHON, "scripts/seed_browser_env.py", "--database", url],
        cwd=REPO_ROOT,
        env=_clean_env(MALGUARD_DATABASE_URL=url, MALGUARD_DATA_DIR=str(db.parent)),
        capture_output=True,
        text=True,
        timeout=900,
    )
    assert proc.returncode == 0, proc.stdout[-3000:] + proc.stderr[-3000:]
    return db


def _rows(db: Path, sql: str) -> list[tuple]:
    con = sqlite3.connect(db)
    try:
        return con.execute(sql).fetchall()
    finally:
        con.close()


class TestSeededTimestamps:
    def test_the_fixture_actually_produced_rows(self, seeded: Path) -> None:
        assert _rows(seeded, "select count(*) from analyses")[0][0] == 60, (
            "the invariants below are vacuous without the rows"
        )

    def test_no_row_completes_before_it_starts(self, seeded: Path) -> None:
        bad = _rows(
            seeded,
            "select external_id, started_at, completed_at from analyses "
            "where completed_at is not null and completed_at < started_at",
        )
        assert bad == [], f"{len(bad)} seeded row(s) complete before they start, e.g. {bad[:3]}"

    def test_no_row_waits_zero_time(self, seeded: Path) -> None:
        """The exact shape the clamp used to hide.

        ``save`` pins a negative ``duration_ms`` to 0, so a broken interval
        looks like a fast analysis rather than an error. Asserting the absence
        of 0 ms is what would have caught this the first time.
        """
        bad = _rows(
            seeded,
            "select external_id, duration_ms from analyses "
            "where duration_ms is not null and duration_ms <= 0",
        )
        assert bad == [], f"{len(bad)} seeded row(s) report a non-positive duration, e.g. {bad[:3]}"

    def test_creation_times_are_spread_not_stamped_together(self, seeded: Path) -> None:
        total, distinct = _rows(
            seeded, "select count(*), count(distinct created_at) from analyses"
        )[0]
        assert distinct > 1, (
            "every seeded row shares one created_at, so the history view shows no spread"
        )
        assert distinct >= total // 2, (
            f"only {distinct} distinct created_at values across {total} rows; "
            "the backdating is not taking effect"
        )

    def test_created_at_never_follows_completion(self, seeded: Path) -> None:
        bad = _rows(
            seeded,
            "select external_id, created_at, completed_at from analyses "
            "where completed_at is not null and created_at > completed_at",
        )
        assert bad == [], f"{len(bad)} seeded row(s) were created after completing, e.g. {bad[:3]}"

    def test_durations_agree_with_the_stored_interval(self, seeded: Path) -> None:
        """duration_ms is redundant with the interval; they must not disagree."""
        bad = _rows(
            seeded,
            "select external_id, started_at, completed_at, duration_ms from analyses "
            "where completed_at is not null and duration_ms is not null and "
            "abs((julianday(completed_at) - julianday(started_at)) * 86400000.0 "
            "- duration_ms) > 1000",
        )
        assert bad == [], f"{len(bad)} seeded row(s) have a duration that contradicts the interval"


class TestCredentialStoresAreRedirected:
    """A disposable database is not enough; the users file follows data_dir.

    On 2026-09-29 a benchmark pointed at a temporary SQLite database still
    created ``data/users.json`` holding an admin account whose password is a
    constant in the seed script. The database guard passed, because the file it
    was protecting is not a database. These tests pin the follow-on guard.
    """

    @pytest.mark.skipif(
        not (REPO_ROOT / "data").is_dir(),
        reason=(
            "no production data/ directory in this checkout to refuse. data/ is "
            "excluded by .gitignore, so on a clean checkout and on every CI runner "
            "the redirect-away-from-production case has no subject."
        ),
    )
    def test_a_disposable_target_with_a_production_data_dir_is_refused(
        self, tmp_path: Path
    ) -> None:
        db = tmp_path / "isolated.db"
        _alembic(db, "upgrade", "head")
        url = f"sqlite:///{db.as_posix()}"
        # Database redirected, credential stores not: the exact gap.
        proc = subprocess.run(
            [PYTHON, "scripts/seed_browser_env.py", "--database", url],
            cwd=REPO_ROOT,
            env=_clean_env(
                MALGUARD_DATABASE_URL=url,
                MALGUARD_DATA_DIR=str(REPO_ROOT / "data"),
                MALGUARD_REQUIRE_DISPOSABLE_STORES="1",
            ),
            capture_output=True,
            text=True,
            timeout=300,
        )
        assert proc.returncode != 0
        combined = proc.stdout + proc.stderr
        assert "credential stores must be redirected" in combined, combined[-2000:]

    def test_the_store_guard_names_the_json_files_it_cannot_see(self) -> None:
        from types import SimpleNamespace

        from config.database import (
            CREDENTIAL_STORES,
            UnsafeDatabaseTargetError,
            require_disposable_stores,
        )

        # An explicit stub rather than the settings singleton: this test is
        # about the guard's behaviour, not about whatever data directory the
        # surrounding suite happens to be isolated into.
        production = SimpleNamespace(data_dir=str(REPO_ROOT / "data"))
        with pytest.raises(UnsafeDatabaseTargetError) as excinfo:
            require_disposable_stores(
                purpose="seed the browser-verification fixture data",
                settings=production,
                environ={"MALGUARD_REQUIRE_DISPOSABLE_STORES": "1"},
            )
        message = str(excinfo.value)
        for name in CREDENTIAL_STORES:
            assert name in message, f"the refusal must name {name} so the fix is obvious"

    def test_a_redirected_data_dir_is_accepted(self, tmp_path: Path) -> None:
        from types import SimpleNamespace

        from config.database import require_disposable_stores

        redirected = SimpleNamespace(data_dir=str(tmp_path / "elsewhere"))
        paths = require_disposable_stores(
            purpose="seed the browser-verification fixture data",
            settings=redirected,
            environ={"MALGUARD_REQUIRE_DISPOSABLE_STORES": "1"},
        )
        expected_dir = (tmp_path / "elsewhere").resolve()
        assert all(p.parent == expected_dir for p in paths), paths

    def test_production_has_no_seeded_accounts(self) -> None:
        """The end state the recovery was aiming for.

        The database reports zero users, so a first-run administrator is
        expected. The credential store is a separate file and had drifted out of
        step; if it does again, this fails before the account is used.
        """
        import json

        users_file = REPO_ROOT / "data" / "users.json"
        if not users_file.exists():
            return
        payload = json.loads(users_file.read_text(encoding="utf-8"))
        names = {u.get("username") for u in payload.get("users", [])}
        assert not names & {"browser-admin", "browser-analyst"}, (
            f"seeded verification accounts are present in production: {sorted(names)}"
        )


class TestSeedTargetGuard:
    def test_the_seed_refuses_an_unset_target(self) -> None:
        """--database is required; inferring it is how production was written to."""
        proc = subprocess.run(
            [PYTHON, "scripts/seed_browser_env.py"],
            cwd=REPO_ROOT,
            env=_clean_env(),
            capture_output=True,
            text=True,
            timeout=300,
        )
        assert proc.returncode != 0
        assert "--database" in proc.stderr

    def test_a_target_that_disagrees_with_the_configuration_is_refused(
        self, tmp_path: Path
    ) -> None:
        """Naming a disposable file while the process points at production.

        This is the precise shape of the incident: the script believed it had
        been redirected, the configuration said otherwise, and nothing noticed
        until the rows were already written.
        """
        elsewhere = tmp_path / "elsewhere.db"
        proc = subprocess.run(
            [
                PYTHON,
                "scripts/seed_browser_env.py",
                "--database",
                f"sqlite:///{elsewhere.as_posix()}",
            ],
            cwd=REPO_ROOT,
            env=_clean_env(MALGUARD_DATA_DIR=str(REPO_ROOT / "data")),
            capture_output=True,
            text=True,
            timeout=300,
        )
        assert proc.returncode != 0
        combined = proc.stdout + proc.stderr
        assert "the caller asked for" in combined, combined[-2000:]
        assert not elsewhere.exists(), "a refused seed must not create the file it named"

    @pytest.mark.skipif(
        not (REPO_ROOT / "data" / "malguard.db").exists(),
        reason=(
            "no production database in this checkout to refuse. data/ is excluded "
            "by .gitignore, so the refusal has nothing to refuse on a clean "
            "checkout or a CI runner."
        ),
    )
    def test_the_seed_refuses_production(self) -> None:
        """Both agreeing on the production path is still a refusal."""
        url = f"sqlite:///{(REPO_ROOT / 'data' / 'malguard.db').as_posix()}"
        proc = subprocess.run(
            [PYTHON, "scripts/seed_browser_env.py", "--database", url],
            cwd=REPO_ROOT,
            env=_clean_env(MALGUARD_DATABASE_URL=url),
            capture_output=True,
            text=True,
            timeout=300,
        )
        assert proc.returncode != 0
        combined = proc.stdout + proc.stderr
        assert "protected production database" in combined, combined[-2000:]
