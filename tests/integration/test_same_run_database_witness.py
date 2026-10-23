"""The historical byte witness and the within-run witness are different claims.

M15.1, Workstream F. The five digest-witness failures are *historical*
invariants: ``data/malguard.db`` no longer matches the protected baseline
``54ae7ae1...`` that was recorded with full provenance in
``test_database_isolation.py``. That mismatch is a fact about the deployment
and must keep failing (it is deliberately not fixed).

A test run's own behaviour is a different invariant: did THIS run change the
database compared with the state it observed at the start? The conftest
teardown guard and the M15.1 per-test ``protected_database_witness`` answer
that one. This file pins the *separation* of the two claims on disposable
copies, so nobody can ever quietly rebase one onto the other:

- a historically mismatched database can be perfectly stable within a run
  (the within-run witness passes; the historical witness keeps failing);
- a database that matched its baseline can still be mutated by a test (the
  within-run witness fails even though no historical comparison is involved);
- neither witness mutates the artifact it inspects (pure byte reads).
"""

from __future__ import annotations

import hashlib
import os
import sqlite3
from pathlib import Path

import pytest

from config.database import _canonical, protected_database_targets
from tests import conftest
from tests.conftest import requires_production_state

REPO_ROOT = Path(__file__).resolve().parents[2]
PROTECTED_DATABASE = REPO_ROOT / "data" / "malguard.db"

#: The protected baseline, mirror of ``test_database_isolation.py`` (the
#: authority). Used here ONLY to demonstrate that the historical witness
#: still fails on the live deployment; never to re-baseline anything.
PROTECTED_HISTORICAL_BASELINE = (
    "54ae7ae1558a8710e066dffb488fdf704722a859f80af1cf7ca83a746a0a00f2"
)


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _historical_witness(path: Path, baseline: str) -> None:
    """The historical byte-integrity claim (the shape of the real witness)."""
    assert _sha(path) == baseline, (
        f"{path.name} no longer matches its protected historical baseline"
    )


def _within_run_witness(path: Path, run_start: str) -> None:
    """The same-run immutability claim (what the conftest guards assert)."""
    assert _sha(path) == run_start, f"{path.name} changed during this test run"


def _make_protected_shape(tmp_path: Path, name: str) -> Path:
    db = tmp_path / name
    conn = sqlite3.connect(str(db))
    try:
        conn.execute("CREATE TABLE t (v TEXT)")
        conn.commit()
    finally:
        conn.close()
    return db


# --- the two witnesses behave as their names say (disposable copies) ---------


def test_historical_witness_fails_when_bytes_differ_from_the_baseline(
    tmp_path: Path,
) -> None:
    db = _make_protected_shape(tmp_path, "witnessed.db")
    baseline = _sha(db)
    conn = sqlite3.connect(str(db))
    try:
        conn.execute("INSERT INTO t VALUES ('drift')")
        conn.commit()
    finally:
        conn.close()
    with pytest.raises(AssertionError, match="historical baseline"):
        _historical_witness(db, baseline)


def test_historical_witness_passes_only_on_the_recorded_bytes(tmp_path: Path) -> None:
    db = _make_protected_shape(tmp_path, "pristine.db")
    baseline = _sha(db)
    _historical_witness(db, baseline)  # unchanged copy: the witness holds


def test_within_run_witness_ignores_a_historical_mismatch(tmp_path: Path) -> None:
    """Stable-but-mismatched: the within-run claim is about THIS run only."""
    db = _make_protected_shape(tmp_path, "mismatched-but-stable.db")
    run_start = _sha(db)
    invented_baseline = "0" * 64  # nothing like the file's real digest
    _within_run_witness(db, run_start)  # within-run: PASS
    with pytest.raises(AssertionError, match="historical baseline"):
        _historical_witness(db, invented_baseline)  # historical: FAIL, unaffected


def test_within_run_witness_fails_on_a_mid_run_mutation(tmp_path: Path) -> None:
    db = _make_protected_shape(tmp_path, "mutated.db")
    run_start = _sha(db)
    conn = sqlite3.connect(str(db))
    try:
        conn.execute("INSERT INTO t VALUES ('written mid-run')")
        conn.commit()
    finally:
        conn.close()
    with pytest.raises(AssertionError, match="changed during this test run"):
        _within_run_witness(db, run_start)


# --- the real deployment ------------------------------------------------------


@requires_production_state
def test_this_run_has_not_changed_the_protected_database() -> None:
    """The separate honest result for this milestone run.

    The historical witness still fails (the 2026-10-23 07:41 event is not
    undone); THIS assertion can only pass if the run so far has left the
    protected database byte-stable relative to the digest the session recorded
    at its start. A green result here does NOT clear the historical mismatch:
    the two claims are reported separately, on purpose.
    """
    run_start = conftest.database_run_initial_digest
    assert run_start is not None, "the session fixture must record a start digest"
    now = _sha(PROTECTED_DATABASE)
    assert now == run_start, (
        f"the test run changed the protected database after all: "
        f"{run_start} -> {now} (integrity incident: preserve, do not restore)"
    )


@requires_production_state
def test_witness_runs_do_not_mutate_the_protected_database() -> None:
    """Inspection is a pure byte read: the witnesses leave no trace."""
    before = _sha(PROTECTED_DATABASE)
    run_start = conftest.database_run_initial_digest or before
    _within_run_witness(PROTECTED_DATABASE, run_start)
    with pytest.raises(AssertionError):
        # The real database sits at cc0d3413..., not the protected baseline;
        # the historical witness is expected to fail and must fail *without*
        # having touched anything.
        _historical_witness(PROTECTED_DATABASE, PROTECTED_HISTORICAL_BASELINE)
    assert _sha(PROTECTED_DATABASE) == before


@requires_production_state
def test_the_live_deployment_still_misses_the_historical_baseline() -> None:
    """Pin the historical failure itself, without touching the fixtures above.

    This is the historical witness restated for clarity; it keeps failing by
    design until an authorized, evidence-backed re-baseline decision, documented
    separately, changes the baseline recorded in test_database_isolation.py.
    """
    with pytest.raises(AssertionError, match="historical baseline"):
        _historical_witness(PROTECTED_DATABASE, PROTECTED_HISTORICAL_BASELINE)
    assert _sha(PROTECTED_DATABASE) != PROTECTED_HISTORICAL_BASELINE


def test_an_isolated_database_is_not_confused_with_production(tmp_path: Path) -> None:
    """A disposable database must never enter the protected target set."""
    isolated = tmp_path / "isolated.db"
    isolated.write_bytes(b"isolated")
    assert os.path.normcase(str(_canonical(isolated))) not in protected_database_targets()
