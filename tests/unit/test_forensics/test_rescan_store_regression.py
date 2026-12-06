"""Regression tests for rescan eligibility bounds.

The per-schedule ``max_samples_per_run`` was accepted and stored but never
applied at run time, so a schedule configured to rescan a handful of samples
still resolved up to the server-wide maximum. A malformed date range also
raised ``ValueError`` straight out of the store, turning a bad query into a
500 (and a dead scheduler tick for a stored schedule).
"""

from __future__ import annotations

import types
from datetime import datetime, timedelta, timezone

from malguard.forensics import rescan_store as rs

OWNER = types.SimpleNamespace(username="alice", is_admin=False)


class _Result:
    def __init__(self, rows=None, one=None) -> None:
        self._rows = list(rows or [])
        self._one = one

    def all(self):
        return self._rows

    def scalars(self):
        return self

    def scalar_one_or_none(self):
        return self._one


class _Db:
    """Return analysis rows first, then one retained row per lookup."""

    def __init__(self, rows, retained) -> None:
        self._rows = rows
        self._retained = list(retained)
        self.calls = 0

    def execute(self, _stmt):
        self.calls += 1
        if self.calls == 1:
            return _Result(rows=self._rows)
        return _Result(one=self._retained.pop(0))


def _row(index: int):
    analysis = types.SimpleNamespace(external_id=f"an-{index}", file_type="pe")
    sample = types.SimpleNamespace(sha256=f"{index:064x}", file_name=f"f{index}.exe")
    retained = types.SimpleNamespace(
        id=f"retained-{index}",
        status="retained",
        expires_at=datetime.now(timezone.utc) + timedelta(days=1),
    )
    return analysis, sample, retained


def _db(count: int) -> _Db:
    rows, retained = [], []
    for index in range(count):
        analysis, sample, row = _row(index)
        rows.append((analysis, sample))
        retained.append(row)
    return _Db(rows, retained)


def test_schedule_cap_narrows_the_resolved_sample_set() -> None:
    db = _db(5)

    eligible, _ = rs.rescan_store._resolve(
        db, "all_eligible_retained", {}, OWNER, False, max_samples=2
    )

    assert len(eligible) == 2


def test_cap_never_exceeds_the_server_bound_and_never_drops_below_one() -> None:
    db = _db(5)

    eligible, _ = rs.rescan_store._resolve(
        db, "all_eligible_retained", {}, OWNER, False, max_samples=0
    )

    assert len(eligible) == 1


def test_malformed_date_range_is_reported_not_raised() -> None:
    db = _db(0)

    eligible, unavailable = rs.rescan_store._resolve(
        db, "date_range", {"start": "not-a-date"}, OWNER, False
    )

    assert eligible == []
    assert unavailable == [{"reason": "invalid_date_range"}]
    assert db.calls == 0


def test_due_schedule_passes_its_own_cap_to_the_job(monkeypatch) -> None:
    schedule = types.SimpleNamespace(
        id="s1",
        status="enabled",
        criteria_type="all_eligible_retained",
        criteria={},
        interval_minutes=60,
        max_samples_per_run=7,
        last_job_id=None,
        last_run_at=None,
        next_run_at=datetime.now(timezone.utc),
        owner_username="alice",
    )

    class _Session:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def execute(self, _stmt):
            return _Result(rows=[schedule])

        def get(self, _model, _key):
            return schedule

    captured: dict = {}
    monkeypatch.setattr(rs, "session_scope", lambda: _Session())
    monkeypatch.setattr(rs.settings, "scheduler_enabled", True)
    monkeypatch.setattr(rs.rescan_store, "_owner_principal", lambda _name: OWNER)
    monkeypatch.setattr(
        rs.rescan_store,
        "create_job",
        lambda **kwargs: captured.update(kwargs) or {"id": "job-1"},
    )

    assert rs.rescan_store.run_due_schedules() == ["job-1"]
    assert captured["max_samples"] == 7


def test_job_run_caps_the_eligible_set_to_its_schedule_limit(monkeypatch) -> None:
    job = types.SimpleNamespace(
        id="00000000-0000-0000-0000-000000000001",
        status="queued",
        cancel_requested=False,
        criteria_type="all_eligible_retained",
        criteria={},
        config_snapshot={},
        owner_username=None,
        schedule_id="00000000-0000-0000-0000-000000000002",
        total_eligible=0,
        processed_count=0,
        succeeded_count=0,
        failed_count=0,
        skipped_count=0,
        started_at=None,
        last_heartbeat_at=None,
        completed_at=None,
        error_summary=None,
    )
    schedule = types.SimpleNamespace(max_samples_per_run=3)

    class _Session:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def get(self, model, _key):
            return schedule if model is rs.RescanSchedule else job

    captured: dict = {}

    def fake_resolve(_self, _db, _ct, _criteria, _owner, _include_all, max_samples=None):
        captured["max_samples"] = max_samples
        return [], []

    monkeypatch.setattr(rs, "session_scope", lambda: _Session())
    monkeypatch.setattr(rs.RescanStore, "_resolve", fake_resolve)
    monkeypatch.setattr(rs.rescan_store, "_owner_principal", lambda _name: OWNER)

    rs.rescan_store._run_job("00000000-0000-0000-0000-000000000001")

    assert captured["max_samples"] == 3


def test_rescan_store_reports_idle_when_no_jobs_or_scheduler_are_active() -> None:
    store = rs.RescanStore()
    assert store.active_jobs == 0
    assert store.wait_idle(timeout=0.1) is True


def test_rescan_stop_waits_until_queued_job_finishes(monkeypatch) -> None:
    store = rs.RescanStore()
    import threading
    import time

    store._running.add("pending")
    outcome: list[bool] = []
    waiter = threading.Thread(target=lambda: outcome.append(store.wait_idle(timeout=2)))
    waiter.start()
    time.sleep(0.05)
    with store._idle:
        store._running.discard("pending")
        store._idle.notify_all()
    waiter.join(timeout=1)
    assert outcome == [True]
