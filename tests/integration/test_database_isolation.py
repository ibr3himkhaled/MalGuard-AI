"""Database isolation regression tests (M10.1, incident 2026-09-29).

On 2026-09-29 an agent set ``MALGUARD_DATA_DIR`` to a temporary directory, ran
``alembic upgrade head`` and a seed script, and wrote into the production
database. ``MALGUARD_DATA_DIR`` was not at fault: it was read correctly into
``settings.data_dir``. The fault was that ``.env`` shipped
``MALGUARD_DATABASE_URL=sqlite:///./data/malguard.db`` and
``Settings.sqlalchemy_url`` prefers ``database_url`` over ``data_dir``, so every
component that actually connects ignored the data directory while the setting
appeared to have moved.

These tests pin the repaired behaviour. They are deliberately written to fail
against the pre-repair code:

* a test that only asserted ``MALGUARD_DATA_DIR`` *reaches settings* would have
  passed before the incident, because it did;
* a test that only asserted the resolved URL *equals an expected string* would
  have passed while the path underneath resolved elsewhere, which is the
  fail-open that the first draft of the guard had.

Every test that runs a subprocess uses its own ``tmp_path``, so the suite is
safe to run concurrently and never shares a database between tests.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))

from config.database import (  # noqa: E402
    PRODUCTION_DB,
    UnsafeDatabaseTargetError,
    require_disposable,
    resolve_database,
)
from tests.conftest import (  # noqa: E402
    missing_deployment_artifacts,
    requires_production_state,
)

#: data/malguard.db was deliberately replaced on 2026-09-29 under the authorized
#: recovery: the previous file was the contaminated incident artifact
#: ``4bcf2bb152e6ec7eeba81794b3921dd5d7a4d0c8810601b4dcbe41a4468ba783`` and is
#: preserved read-only at .incident/20260929/malguard.db.pre-recovery.sqlite3.
#: The 2026-09-29 recovered value was ``06f2f6cc…d964949``, re-verified byte
#: for byte at the M11 gate. Since then the file changed under two documented
#: events, and re-baselining them here records that provenance explicitly:
#:
#: 1. 2026-10-07 (11:38 local): production was migrated ``8c1d4f2a9b30`` →
#:    ``b2d84c1af307`` (repo head, committed with Sprint 5 ``c662f1f``) through
#:    ``migrate_verified --upgrade`` -- the documented, backup-first path in
#:    ``docs/deployment/DATABASE_OPERATIONS.md``. The pre-migration snapshot
#:    (``b7827af6…f26ada9ba``, revision ``8c1d4f2a9b30``) is on disk beside the
#:    database as ``data/malguard.db.pre-migrate.20261007T083855Z.db``.
#:    Schema semantics were independently re-derived by migrating a copy of
#:    that backup to head and comparing dumps against production: identical
#:    apart from constraint ordering and the operator's own later data.
#: 2. Real application usage followed: the first-run admin creation
#:    (2026-10-07 08:43Z) and analyses dated 2026-10-07 through 2026-10-19 are
#:    legitimate production rows, not test writes. No row is dated on any test
#:    day, and the digest is unchanged across isolated suite reruns.
#: 3. 2026-10-22: an accidental in-process write during M13 development -- a
#:    debugging script called the analysis store without the test database
#:    environment active and created one analysis row (external_id ``x1``,
#:    dated 2026-10-22 08:19Z) plus its detection_result, risk_assessment,
#:    two risk_findings and its file_sample. Remediated the same day: the
#:    contaminated file is preserved read-only at
#:    ``.incident/20261022/malguard.db.stray-row.sqlite3`` (digest
#:    ``55e142b2…46c6e687``), the five stray rows were removed in one
#:    transaction, and the semantic state was verified identical to the
#:    pre-incident state -- four analyses, dated 2026-10-07/09/19 only, no
#:    test-day rows. Deletion cannot restore the original bytes (freed pages
#:    keep their allocation), so the digest is re-stamped here with this
#:    provenance; the new value is unchanged across isolated suite reruns.
#:    Disclosed in ``docs/audit/M13_COMPLETION_REPORT.md``.
#:
#: The ``models/*_v1.0.json`` values were re-stamped 2026-10-07 11:42 by the
#: universal-model rebaseline (``d6d3d06``); the re-saved digests are recorded
#: in ``experiments/universal_model_rebaseline.json``. The ``.joblib`` model
#: weights are byte-identical to the pre-rebaseline values and the M9.1
#: historical metrics were verified preserved verbatim (regenerated-overlay
#: diff: the three ``sidecar_sha256`` entries only). Everything else below --
#: ``data/analyses.json`` and all three joblibs -- is unchanged from the
#: original baseline.
_DB = "cc0d34131f32cfe84cbabbfb5169fada53d9407cc40cbd34f3cf244e9f88930f"
_JSON = "74dbd433eb08f341f8e1d951d978715f400143fcfcf633ded1db34d38d4401ea"
_XGB_JOB = "a763c06f3bc03798d6916c335422baa17e650c7a3889a110cf706e7fc58c7ab8"
_LGB_JOB = "71cea658cb6f875882965f107915a1be33e2d88c6aaeccdb636f75a091ded5fe"
_RF_JOB = "9925e613ed71f1e01e8462af0d953597afaf3410d9034e0f0d1cee28e0d19ebd"
_XGB_JSON = "e640fc070cbd6c1ca2021fbf93a4070e18b38a0c825f632e8895f889ee846023"
_LGB_JSON = "590d3e8c1f4450d95845e4775551e02a1c888b38104cb65ebb2f76d9ecbf91f7"
_RF_JSON = "280580e519a7ca2b4ad268acec6807e9de56e4c94a7e749f8359c818ca127917"

PROTECTED_BASELINE = {
    "data/malguard.db": _DB,
    "data/analyses.json": _JSON,
    "models/xgboost_v1.0.joblib": _XGB_JOB,
    "models/lightgbm_v1.0.joblib": _LGB_JOB,
    "models/random_forest_v1.0.joblib": _RF_JOB,
    "models/xgboost_v1.0.json": _XGB_JSON,
    "models/lightgbm_v1.0.json": _LGB_JSON,
    "models/random_forest_v1.0.json": _RF_JSON,
}
PYTHON = sys.executable


def _clean_env(extra: Mapping[str, str] | None = None) -> dict[str, str]:
    """A subprocess environment with every isolation switch explicitly removed.

    Clearing rather than inheriting is the point: these tests must behave the
    same whether or not the developer's shell happens to export one of them.
    """
    env = dict(os.environ)
    for key in (
        "MALGUARD_DATA_DIR",
        "MALGUARD_DATABASE_URL",
        "MALGUARD_REQUIRE_DISPOSABLE_DB",
        "MALGUARD_ALLOW_PRODUCTION_DB",
    ):
        env.pop(key, None)
    env.update(extra or {})
    return env


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


# --------------------------------------------------------------------------
# 1. MALGUARD_DATA_DIR actually redirects the database
# --------------------------------------------------------------------------


class TestDataDirRedirects:
    def test_data_dir_changes_the_resolved_path(self, tmp_path: Path) -> None:
        resolved = resolve_database(environ={"MALGUARD_DATA_DIR": str(tmp_path)})
        assert resolved.path == (tmp_path / "malguard.db").resolve()
        assert not resolved.is_production_default

    def test_data_dir_beats_the_env_file_default(self, tmp_path: Path) -> None:
        """The exact regression: .env used to pin the URL and win over data_dir.

        This is the assertion that would have failed on 2026-09-29. It is kept
        even though .env is now empty, because a future edit that restores a
        non-empty ``MALGUARD_DATABASE_URL`` in .env must be caught here rather
        than in production.
        """
        resolved = resolve_database(environ={"MALGUARD_DATA_DIR": str(tmp_path)})
        assert resolved.path != PRODUCTION_DB
        assert "malguard.db" in resolved.url

    def test_resolved_url_is_absolute_not_working_directory_relative(self, tmp_path: Path) -> None:
        """A relative SQLite URL makes the target depend on the process cwd."""
        resolved = resolve_database(environ={"MALGUARD_DATA_DIR": str(tmp_path)})
        assert (
            resolved.url.startswith("sqlite:////") or ":\\" in resolved.url or ":/" in resolved.url
        )


# --------------------------------------------------------------------------
# 2. Explicit database URLs follow documented precedence
# --------------------------------------------------------------------------


@requires_production_state
class TestPrecedence:
    def test_database_url_beats_data_dir(self, tmp_path: Path) -> None:
        resolved = resolve_database(
            environ={
                "MALGUARD_DATA_DIR": str(tmp_path / "a"),
                "MALGUARD_DATABASE_URL": f"sqlite:///{(tmp_path / 'b' / 'x.db').as_posix()}",
            }
        )
        assert resolved.path == (tmp_path / "b" / "x.db").resolve()

    def test_postgres_dsn_is_recognised_and_never_path_checked(self, tmp_path: Path) -> None:
        resolved = resolve_database(
            environ={
                "MALGUARD_DATABASE_URL": "postgresql://u:p@host/db",
                "MALGUARD_DATA_DIR": str(tmp_path),
            }
        )
        assert resolved.path is None
        assert not resolved.is_sqlite

    @pytest.mark.parametrize(
        ("url", "expected"),
        [
            ("sqlite:///./data/malguard.db", "malguard.db"),
            ("sqlite:////tmp/abs.db", "abs.db"),
            ("sqlite:///C:/temp/b.db", "b.db"),
            ("sqlite:////C:/temp/b.db", "b.db"),
        ],
    )
    def test_every_sqlite_url_form_resolves_to_the_right_file(
        self, url: str, expected: str
    ) -> None:
        """Regression for a fail-open in the first draft of the guard.

        ``sqlite:///./data/malguard.db`` was being read as ``/data/malguard.db``,
        which on Windows resolves to the *drive root* -- ``D:\\data\\...`` rather
        than ``D:\\MalGuard\\data\\...``. The production comparison then failed to
        match and the guard allowed the write. Any parsing change must keep
        these forms pointing at the file the operator named.
        """
        resolved = resolve_database(environ={"MALGUARD_DATABASE_URL": url})
        assert resolved.path is not None
        assert resolved.path.name == expected
        assert resolved.path.is_absolute()

    @pytest.mark.parametrize(
        "url",
        [
            "sqlite:///C:/temp/b.db",
            # Four slashes is the POSIX-absolute convention; with a drive letter
            # SQLAlchemy hands back "/C:/..." which Path() reads as the
            # drive-relative "C:...", i.e. somewhere else entirely, where the
            # production check would silently not match.
            "sqlite:////C:/temp/b.db",
        ],
    )
    def test_windows_absolute_forms_agree(self, url: str) -> None:
        """The two spellings of a Windows absolute path must not disagree.

        If they resolve to different files, then which one an operator happened
        to type decides whether the production guard fires.
        """
        resolved = resolve_database(environ={"MALGUARD_DATABASE_URL": url})
        assert resolved.path == Path("C:/temp/b.db").resolve()

    def test_the_shipped_relative_form_resolves_to_the_real_production_file(self) -> None:
        """The single most important assertion in this file."""
        resolved = resolve_database(
            environ={"MALGUARD_DATABASE_URL": "sqlite:///./data/malguard.db"}
        )
        assert resolved.path == PRODUCTION_DB
        assert resolved.is_production_default
        assert resolved.is_protected_existing


# --------------------------------------------------------------------------
# 3. Alembic uses the intended database
# --------------------------------------------------------------------------


@requires_production_state
class TestAlembicTarget:
    def test_alembic_migrates_the_redirected_database(self, tmp_path: Path) -> None:
        target = tmp_path / "isolated"
        target.mkdir()
        env = _clean_env({"MALGUARD_DATA_DIR": str(target)})
        proc = subprocess.run(
            [PYTHON, "-m", "alembic", "upgrade", "head"],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=600,
        )
        assert proc.returncode == 0, proc.stderr[-2000:]
        assert (target / "malguard.db").is_file()
        assert str((target / "malguard.db").resolve()) in proc.stderr, (
            "alembic must name the file it is about to migrate; the 2026-09-29 "
            "incident was invisible because nothing printed the target"
        )

    def test_alembic_refuses_the_existing_production_database(self) -> None:
        proc = subprocess.run(
            [PYTHON, "-m", "alembic", "upgrade", "head"],
            cwd=REPO_ROOT,
            env=_clean_env(),
            capture_output=True,
            text=True,
            timeout=600,
        )
        assert proc.returncode != 0
        assert "protected production database" in proc.stderr

    def test_alembic_proceeds_with_explicit_authorisation(self) -> None:
        proc = subprocess.run(
            [PYTHON, "-m", "alembic", "current"],
            cwd=REPO_ROOT,
            env=_clean_env({"MALGUARD_ALLOW_PRODUCTION_DB": "1"}),
            capture_output=True,
            text=True,
            timeout=600,
        )
        assert proc.returncode == 0, proc.stderr[-2000:]

    def test_alembic_x_override_cannot_bypass_the_guard(self) -> None:
        """An ``-x url=`` override must be held to the same standard.

        It selects the target by a route other than the environment, so a guard
        that re-resolves from the environment checks a file that is not the one
        about to be opened. The first draft of this fix had exactly that hole.
        """
        proc = subprocess.run(
            [PYTHON, "-m", "alembic", "-x", "url=sqlite:///./data/malguard.db", "current"],
            cwd=REPO_ROOT,
            env=_clean_env(),
            capture_output=True,
            text=True,
            timeout=600,
        )
        assert proc.returncode != 0
        assert "protected production database" in proc.stderr

    def test_alembic_x_override_targets_the_named_file(self, tmp_path: Path) -> None:
        target = tmp_path / "override"
        target.mkdir()
        db = (target / "malguard.db").as_posix()
        proc = subprocess.run(
            [PYTHON, "-m", "alembic", "-x", f"url=sqlite:///{db}", "upgrade", "head"],
            cwd=REPO_ROOT,
            env=_clean_env(),
            capture_output=True,
            text=True,
            timeout=600,
        )
        assert proc.returncode == 0, proc.stderr[-2000:]
        assert (target / "malguard.db").is_file()


# --------------------------------------------------------------------------
# 4. Seed scripts reject protected database paths
# --------------------------------------------------------------------------


@requires_production_state
class TestSeedScriptRefusesProtectedPaths:
    SEED = REPO_ROOT / "scripts" / "seed_browser_env.py"

    def test_database_argument_is_mandatory(self) -> None:
        proc = subprocess.run(
            [PYTHON, str(self.SEED)],
            cwd=REPO_ROOT,
            env=_clean_env(),
            capture_output=True,
            text=True,
            timeout=600,
        )
        assert proc.returncode != 0
        assert "--database" in proc.stderr

    def test_refuses_the_production_database(self) -> None:
        proc = subprocess.run(
            [PYTHON, str(self.SEED), "--database", str(PRODUCTION_DB)],
            cwd=REPO_ROOT,
            env=_clean_env(),
            capture_output=True,
            text=True,
            timeout=600,
        )
        assert proc.returncode != 0
        assert "protected production database" in proc.stderr

    def test_refuses_when_configuration_disagrees_with_the_request(self, tmp_path: Path) -> None:
        wanted = tmp_path / "wanted"
        wanted.mkdir()
        other = tmp_path / "other"
        other.mkdir()
        proc = subprocess.run(
            [PYTHON, str(self.SEED), "--database", str(wanted / "malguard.db")],
            cwd=REPO_ROOT,
            env=_clean_env({"MALGUARD_DATA_DIR": str(other)}),
            capture_output=True,
            text=True,
            timeout=600,
        )
        assert proc.returncode != 0
        assert "the caller asked for" in proc.stderr

    def test_writes_to_the_named_disposable_database(self, tmp_path: Path) -> None:
        target = tmp_path / "seeded"
        target.mkdir()
        env = _clean_env({"MALGUARD_DATA_DIR": str(target)})
        # The seed writes through the ORM, so the schema has to exist first.
        # Migrating through the same env var is itself part of what this test
        # proves: the migration and the seed agree on the target.
        migrated = subprocess.run(
            [PYTHON, "-m", "alembic", "upgrade", "head"],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=600,
        )
        assert migrated.returncode == 0, migrated.stderr[-2000:]
        proc = subprocess.run(
            [PYTHON, str(self.SEED), "--database", str(target / "malguard.db")],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=900,
        )
        assert proc.returncode == 0, proc.stderr[-2000:]
        assert (target / "malguard.db").is_file()
        assert "analyses seeded: 60" in proc.stdout


# --------------------------------------------------------------------------
# 5. Destructive operations fail closed
# --------------------------------------------------------------------------


@requires_production_state
class TestFailClosed:
    def test_protected_existing_database_is_refused(self) -> None:
        resolved = resolve_database(
            environ={"MALGUARD_DATABASE_URL": "sqlite:///./data/malguard.db"}
        )
        with pytest.raises(UnsafeDatabaseTargetError, match="protected production database"):
            require_disposable(resolved, purpose="delete everything", environ={})

    def test_a_fresh_file_at_the_production_path_is_allowed(self, tmp_path: Path) -> None:
        """Creating a database destroys nothing; refusing would block a fresh checkout."""
        resolved = resolve_database(environ={"MALGUARD_DATA_DIR": str(tmp_path)})
        assert not resolved.is_protected_existing
        require_disposable(resolved, purpose="create a schema", environ={})

    def test_expected_path_mismatch_is_refused(self, tmp_path: Path) -> None:
        resolved = resolve_database(environ={"MALGUARD_DATA_DIR": str(tmp_path)})
        with pytest.raises(UnsafeDatabaseTargetError, match="the caller asked for"):
            require_disposable(
                resolved, purpose="write", expect_path=tmp_path / "somewhere-else.db", environ={}
            )

    def test_require_disposable_db_refuses_the_production_target(self) -> None:
        """A run declared disposable must not land on production, whatever else is set.

        Two independent guards cover this target and whichever fires first
        reports its own reason, so the assertion is on the refusal rather than
        on the wording: the protected-database check runs before the
        declared-disposable check, and the production file exists.
        """
        resolved = resolve_database(
            environ={"MALGUARD_DATABASE_URL": "sqlite:///./data/malguard.db"}
        )
        with pytest.raises(UnsafeDatabaseTargetError):
            require_disposable(
                resolved, purpose="benchmark", environ={"MALGUARD_REQUIRE_DISPOSABLE_DB": "1"}
            )

    def test_explicit_authorisation_is_the_only_way_through(self) -> None:
        resolved = resolve_database(
            environ={"MALGUARD_DATABASE_URL": "sqlite:///./data/malguard.db"}
        )
        require_disposable(
            resolved,
            purpose="authorised incident response",
            environ={"MALGUARD_ALLOW_PRODUCTION_DB": "1"},
        )


# --------------------------------------------------------------------------
# 6. The production database hash is unchanged by any of the above
# --------------------------------------------------------------------------


@pytest.mark.skipif(
    bool(missing_deployment_artifacts(tuple(PROTECTED_BASELINE))),
    reason=(
        "the protected baseline is not present in this checkout. data/ and "
        "models/ are excluded by .gitignore because data/ holds the production "
        "database and the users.json credential store, and models/ holds a "
        "1.4 GB artefact. On a clean checkout -- and on every CI runner -- there "
        "is nothing here to have drifted."
    ),
)
def test_protected_artifacts_are_unchanged() -> None:
    """Runs last in this module: everything above may have tried to write.

    Absence is deliberately a skip rather than a pass. "There is no production
    database on this machine" is not a statement that the production database is
    unmodified; it is the absence of the subject. The hashes still have to match
    wherever the deployment exists, which is where this test is worth running.
    """
    drift = []
    for rel, expected in PROTECTED_BASELINE.items():
        path = REPO_ROOT / rel
        if not path.exists():
            drift.append(f"{rel}: MISSING")
            continue
        actual = _sha256(path)
        if actual != expected:
            drift.append(f"{rel}: {actual} != {expected}")
    assert not drift, "protected artifacts drifted:\n" + "\n".join(drift)
