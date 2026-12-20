"""Migration matrix: fresh, populated, upgrade, downgrade, round trip.

Every case runs against its own disposable database, created with an explicit
path and verified with the production guard. Nothing here reads or writes
``data/malguard.db``; a migration test that can reach production is a migration
test that will eventually migrate it, which is what happened on 2026-09-29.

The populated case is the one that matters. ``f1a7c93be204`` re-creates
``risk_findings`` to rename the ``model_output`` evidence vocabulary to
``model_signal``. A migration that rebuilds a CHECK constraint can silently
*drop the rows it rejects* on some paths, so this test:

* writes genuine ``model_output`` rows at the old revision, and
* asserts after upgrading that they survived, were rewritten to
  ``model_signal``, are still attached to their analyses, and that their
  factor, contribution and severity are unchanged.

A migration that "passes" because it deleted the offending rows fails the row
count assertion here, which is the point of counting.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

from tests.conftest import requires_production_state

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))

from config.database import (  # noqa: E402
    UnsafeDatabaseTargetError,
    require_disposable,
    resolve_database,
)

PYTHON = sys.executable
BASE = "1ec6034b4791"
M8 = "8c1d4f2a9b30"
M10 = "f1a7c93be204"
#: ``M10`` was head when this file was written and is no longer. Anything that
#: means "wherever the chain currently ends" has to name HEAD, not the newest
#: revision this test happened to be written against -- otherwise every future
#: migration breaks four assertions here instead of adding to the chain. So
#: HEAD is read from the installed revision chain instead of written down.
def _head_revision() -> str:
    from alembic.script import ScriptDirectory

    from malguard.db.bootstrap import _alembic_config

    head = ScriptDirectory.from_config(_alembic_config()).get_current_head()
    assert head is not None, "the installed revision chain has no head"
    return str(head)


HEAD = _head_revision()

NOW = "2026-09-01 10:00:00"


def _env(**extra: str) -> dict[str, str]:
    env = dict(os.environ)
    for key in (
        "MALGUARD_DATA_DIR",
        "MALGUARD_DATABASE_URL",
        "MALGUARD_ALLOW_PRODUCTION_DB",
        "MALGUARD_REQUIRE_DISPOSABLE_DB",
    ):
        env.pop(key, None)
    env.update(extra)
    return env


def _alembic(db: Path, *args: str, expect_ok: bool = True) -> subprocess.CompletedProcess:
    """Run alembic against ``db`` and prove it went to ``db``.

    The announced canonical path is asserted against the requested path. That
    assertion is the whole point of this helper: the incident was a caller
    believing it had redirected to a disposable database while the process
    configuration selected a different one. ``-x url=`` fixes that, but only a
    test that checks the announcement would notice a regression.
    """
    url = f"sqlite:///{db.as_posix()}"
    proc = subprocess.run(
        [PYTHON, "-m", "alembic", "-x", f"url={url}", *args],
        cwd=REPO_ROOT,
        env=_env(),
        capture_output=True,
        text=True,
        timeout=900,
    )
    out = proc.stdout + proc.stderr
    announced = re.search(r"canonical path\s*:\s*(\S+)", out)
    assert announced is not None, f"no target announcement in alembic output:\n{out[-2000:]}"
    from config.database import _canonical

    assert announced.group(1).strip() == str(_canonical(db)), (
        f"alembic announced {announced.group(1)} but this test asked for {_canonical(db)}"
    )
    assert str(_canonical(db)) in out, "the requested path was not the one alembic opened"
    if expect_ok:
        assert proc.returncode == 0, f"alembic {args} failed:\n{out[-3000:]}"
    else:
        assert proc.returncode != 0, f"alembic {args} unexpectedly succeeded"
    return proc


def _sqlite(db: Path):
    import sqlite3

    con = sqlite3.connect(db)
    con.execute("PRAGMA foreign_keys=ON")
    return con


def _revision(db: Path) -> str | None:
    con = _sqlite(db)
    try:
        row = con.execute("select version_num from alembic_version").fetchone()
        return row[0] if row else None
    finally:
        con.close()


def _insert(con, table: str, **cols: object) -> str:
    """Insert one row, filling the surrogate key and audit timestamps."""
    row_id = uuid.uuid4().hex
    values = {"id": row_id, "created_at": NOW, "updated_at": NOW, **cols}
    names = ", ".join(values)
    marks = ", ".join("?" for _ in values)
    con.execute(f"INSERT INTO {table} ({names}) VALUES ({marks})", list(values.values()))
    return row_id


def _user(con, username: str = "legacy-user") -> str:
    return _insert(
        con,
        "users",
        external_id=username,
        username=username,
        role="analyst",
        disabled=False,
    )


def _sample(con, name: str = "legacy.exe") -> str:
    return _insert(
        con,
        "file_samples",
        sha256=uuid.uuid4().hex + uuid.uuid4().hex,
        md5=uuid.uuid4().hex + uuid.uuid4().hex[:0],
        file_name=name,
        file_size=1024,
        mime_type="application/x-dosexec",
        detected_type="pe",
        quarantined=False,
    )


def _analysis(con, sample_id: str, owner_id: str, external_id: str) -> str:
    return _insert(
        con,
        "analyses",
        external_id=external_id,
        file_sample_id=sample_id,
        original_file_name=external_id + ".exe",
        owner_id=owner_id,
        owner_username="legacy-user",
        file_type="pe",
        status="completed",
        verdict="malicious",
        is_malicious=True,
        explanation="legacy fixture",
        started_at=NOW,
        completed_at=NOW,
        duration_ms=1234,
        interrupted=False,
    )


def _finding(con, analysis_id: str, factor: str, contribution: float) -> str:
    return _insert(
        con,
        "risk_findings",
        analysis_id=analysis_id,
        factor_name=factor,
        contribution=contribution,
        description=f"{factor} detected",
        severity="high",
        category="structure",
        evidence="model_output",
    )


class TestFreshMigration:
    """An empty database, created from nothing, to head."""

    def test_empty_directory_upgrades_to_head(self, tmp_path: Path) -> None:
        db = tmp_path / "fresh" / "malguard.db"
        db.parent.mkdir()
        _alembic(db, "upgrade", "head")
        assert _revision(db) == HEAD

    def test_fresh_database_has_every_table_and_is_consistent(self, tmp_path: Path) -> None:
        db = tmp_path / "fresh2" / "malguard.db"
        db.parent.mkdir()
        _alembic(db, "upgrade", "head")
        con = _sqlite(db)
        try:
            names = {r[0] for r in con.execute("select name from sqlite_master where type='table'")}
            integrity = con.execute("PRAGMA integrity_check").fetchone()[0]
            fk = con.execute("PRAGMA foreign_key_check").fetchall()
        finally:
            con.close()
        assert integrity == "ok"
        assert fk == []
        for table in (
            "analyses",
            "risk_findings",
            "risk_assessments",
            "detection_results",
            "users",
        ):
            assert table in names, f"{table} missing from a freshly migrated database"

    def test_upgrading_an_already_current_database_is_a_no_op(self, tmp_path: Path) -> None:
        db = tmp_path / "fresh3" / "malguard.db"
        db.parent.mkdir()
        _alembic(db, "upgrade", "head")
        _alembic(db, "upgrade", "head")
        assert _revision(db) == HEAD


class TestStepwiseUpgrade:
    def test_each_revision_is_reachable_in_order(self, tmp_path: Path) -> None:
        db = tmp_path / "steps" / "malguard.db"
        db.parent.mkdir()
        _alembic(db, "upgrade", BASE)
        assert _revision(db) == BASE
        _alembic(db, "upgrade", M8)
        assert _revision(db) == M8
        _alembic(db, "upgrade", M10)
        assert _revision(db) == M10


class TestPopulatedUpgrade:
    """The case that matters: real rows, rewritten by a CHECK rebuild."""

    FACTORS = ("Packed sections", "Suspicious import", "Entropy")

    def _seed_legacy(self, db: Path) -> tuple[int, int]:
        """Populate at M8 with genuine ``model_output`` risk findings."""
        con = _sqlite(db)
        try:
            owner_id = _user(con)
            sample_id = _sample(con)
            for i in range(4):
                analysis_id = _analysis(con, sample_id, owner_id, f"legacy-{i:04d}")
                for j, factor in enumerate(self.FACTORS):
                    _finding(con, analysis_id, factor, round(10.0 + j, 2))
            con.commit()
            analyses = con.execute("select count(*) from analyses").fetchone()[0]
            findings = con.execute("select count(*) from risk_findings").fetchone()[0]
            return analyses, findings
        finally:
            con.close()

    def test_legacy_model_output_rows_survive_and_are_rewritten(self, tmp_path: Path) -> None:
        db = tmp_path / "populated" / "malguard.db"
        db.parent.mkdir()
        _alembic(db, "upgrade", M8)
        n_analyses, n_findings = self._seed_legacy(db)
        assert n_analyses == 4 and n_findings == 12

        con = _sqlite(db)
        try:
            assert (
                con.execute(
                    "select count(*) from risk_findings where evidence='model_output'"
                ).fetchone()[0]
                == 12
            ), "fixture must start with the old vocabulary"
        finally:
            con.close()

        _alembic(db, "upgrade", "head")
        assert _revision(db) == HEAD

        con = _sqlite(db)
        try:
            total = con.execute("select count(*) from risk_findings").fetchone()[0]
            rewritten = con.execute(
                "select count(*) from risk_findings where evidence='model_signal'"
            ).fetchone()[0]
            stale = con.execute(
                "select count(*) from risk_findings where evidence='model_output'"
            ).fetchone()[0]
            analyses = con.execute("select count(*) from analyses").fetchone()[0]
            orphans = con.execute(
                "select count(*) from risk_findings f left join analyses a "
                "on a.id=f.analysis_id where a.id is null"
            ).fetchone()[0]
            factors = con.execute(
                "select count(distinct factor_name) from risk_findings"
            ).fetchone()[0]
            severities = con.execute(
                "select count(*) from risk_findings where severity='high'"
            ).fetchone()[0]
            integrity = con.execute("PRAGMA integrity_check").fetchone()[0]
        finally:
            con.close()

        assert integrity == "ok"
        assert total == n_findings, "the migration dropped rows"
        assert rewritten == n_findings, "not every row was rewritten to the new vocabulary"
        assert stale == 0, "rows were left holding the retired vocabulary"
        assert analyses == n_analyses
        assert orphans == 0, "the migration detached findings from their analyses"
        assert factors == len(self.FACTORS)
        assert severities == n_findings

    def test_the_new_check_constraint_rejects_the_old_vocabulary(self, tmp_path: Path) -> None:
        """The rebuilt CHECK must be as strict as before, not merely different."""
        db = tmp_path / "strict" / "malguard.db"
        db.parent.mkdir()
        _alembic(db, "upgrade", "head")
        con = _sqlite(db)
        try:
            owner_id = _user(con, "u")
            sample_id = _sample(con, "f.exe")
            analysis_id = _analysis(con, sample_id, owner_id, "a1")
            with pytest.raises(Exception, match="CHECK"):
                _finding(con, analysis_id, "retired-vocabulary", 1.0)
        finally:
            con.close()


class TestDowngrade:
    def test_head_downgrades_to_base_and_back(self, tmp_path: Path) -> None:
        db = tmp_path / "down" / "malguard.db"
        db.parent.mkdir()
        _alembic(db, "upgrade", "head")
        _alembic(db, "downgrade", BASE)
        assert _revision(db) == BASE
        con = _sqlite(db)
        try:
            assert con.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            assert con.execute("PRAGMA foreign_key_check").fetchall() == []
        finally:
            con.close()
        _alembic(db, "upgrade", "head")
        assert _revision(db) == HEAD

    def test_downgrade_restores_the_original_vocabulary(self, tmp_path: Path) -> None:
        db = tmp_path / "down2" / "malguard.db"
        db.parent.mkdir()
        _alembic(db, "upgrade", "head")
        _alembic(db, "downgrade", M8)
        con = _sqlite(db)
        try:
            sql = con.execute(
                "select sql from sqlite_master where name='risk_findings'"
            ).fetchone()[0]
        finally:
            con.close()
        assert "'static_indicator', 'model_output'" in sql, (
            "downgrade did not restore the pre-M10 evidence vocabulary"
        )

    def test_populated_downgrade_preserves_rows_and_rewrites_vocabulary(
        self, tmp_path: Path
    ) -> None:
        """A populated downgrade is the dangerous direction.

        Going back to the ``model_output`` vocabulary means rows now holding
        ``model_signal`` no longer satisfy the target CHECK. The old migration
        crashed here; a plausible "fix" would be to drop the offending rows,
        which is worse. So this asserts the row survives, comes back holding the
        retired word, and survives the return trip -- lossless in both
        directions.
        """
        db = tmp_path / "down3" / "malguard.db"
        db.parent.mkdir()
        _alembic(db, "upgrade", M8)
        con = _sqlite(db)
        try:
            owner_id = _user(con, "u")
            sample_id = _sample(con, "f.exe")
            analysis_id = _analysis(con, sample_id, owner_id, "a1")
            _finding(con, analysis_id, "Packed sections", 7.5)
            con.commit()
        finally:
            con.close()

        _alembic(db, "upgrade", "head")
        _alembic(db, "downgrade", M8)
        assert _revision(db) == M8

        con = _sqlite(db)
        try:
            total = con.execute("select count(*) from risk_findings").fetchone()[0]
            old_word = con.execute(
                "select count(*) from risk_findings where evidence='model_output'"
            ).fetchone()[0]
            new_word = con.execute(
                "select count(*) from risk_findings where evidence='model_signal'"
            ).fetchone()[0]
            kept = con.execute(
                "select count(*) from risk_findings where factor_name='Packed sections' "
                "and contribution=7.5 and severity='high'"
            ).fetchone()[0]
            orphans = con.execute(
                "select count(*) from risk_findings f left join analyses a "
                "on a.id=f.analysis_id where a.id is null"
            ).fetchone()[0]
        finally:
            con.close()

        assert total == 1, "the downgrade dropped the finding"
        assert old_word == 1, "the finding did not come back holding the retired vocabulary"
        assert new_word == 0
        assert kept == 1, "the finding lost its factor, contribution or severity"
        assert orphans == 0

    def test_populated_round_trip_is_idempotent(self, tmp_path: Path) -> None:
        """Up, down, up again over real rows must not drift or lose anything."""
        db = tmp_path / "roundtrip" / "malguard.db"
        db.parent.mkdir()
        _alembic(db, "upgrade", M8)
        con = _sqlite(db)
        try:
            owner_id = _user(con, "rt")
            sample_id = _sample(con, "rt.exe")
            for i in range(3):
                analysis_id = _analysis(con, sample_id, owner_id, f"rt-{i}")
                _finding(con, analysis_id, "Packed sections", round(1.0 + i, 2))
                _finding(con, analysis_id, "Entropy", 2.5)
            con.commit()
        finally:
            con.close()

        _alembic(db, "upgrade", "head")
        _alembic(db, "downgrade", M8)
        _alembic(db, "upgrade", "head")

        con = _sqlite(db)
        try:
            total = con.execute("select count(*) from risk_findings").fetchone()[0]
            new_word = con.execute(
                "select count(*) from risk_findings where evidence='model_signal'"
            ).fetchone()[0]
            old_word = con.execute(
                "select count(*) from risk_findings where evidence='model_output'"
            ).fetchone()[0]
            static = con.execute(
                "select count(*) from risk_findings where evidence='static_indicator'"
            ).fetchone()[0]
            integrity = con.execute("PRAGMA integrity_check").fetchone()[0]
        finally:
            con.close()

        assert total == 6, "the round trip changed the row count"
        assert new_word == 6
        assert old_word == 0
        assert static == 0
        assert integrity == "ok"


@requires_production_state
class TestGuardStillHolds:
    """The incident guard must apply to migrations run by these tests."""

    def test_the_matrix_cannot_target_production(self) -> None:
        resolved = resolve_database(
            environ={"MALGUARD_DATABASE_URL": "sqlite:///./data/malguard.db"}
        )
        with pytest.raises(UnsafeDatabaseTargetError, match="protected production database"):
            require_disposable(resolved, purpose="run the migration matrix", environ={})

    def test_a_mismatched_explicit_target_is_refused(self, tmp_path: Path) -> None:
        resolved = resolve_database(
            environ={"MALGUARD_DATABASE_URL": f"sqlite:///{(tmp_path / 'a.db').as_posix()}"}
        )
        with pytest.raises(UnsafeDatabaseTargetError, match="the caller asked for"):
            require_disposable(
                resolved,
                purpose="run the migration matrix",
                expect_path=tmp_path / "b.db",
                environ={},
            )
