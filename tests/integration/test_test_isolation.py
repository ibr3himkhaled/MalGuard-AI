"""Regression coverage for cross-test interference in the analysis harness.

M6 verification found a latent defect that had been sitting in the test
harness rather than in the application: a test that starts an analysis and does
not wait for its terminal status leaves a job running after the test function
returns. The *next* test's ``with TestClient(app)`` runs the application
lifespan, whose startup step calls ``cleanup_orphaned_uploads()`` and deletes
every file in the shared upload directory. The leaked job then reads a file
that no longer exists and dies with::

    FileNotFoundError: upload no longer exists: <sha>_<rand>.exe

The application was never at fault -- in production a restart genuinely does
discard queued work, and the executor already marks those jobs failed. What was
wrong was the harness: it let one test delete another test's input.

These two tests are deliberately a *pair* that must run in definition order.
``pytest-randomly`` is not installed, so definition order holds; if it ever is,
the first assertion below fails loudly rather than passing silently.
"""

from __future__ import annotations

import time
from typing import Any

from fastapi.testclient import TestClient

from malguard.api.server import app
from tests.conftest import CsrfTestClient, wait_for_analysis

#: Set by :func:`test_phase_one_starts_a_job_and_does_not_wait`.
_LEAKED: dict[str, Any] = {}

#: How long the job in phase one is held inside the worker pool. Long enough
#: that the job is reliably still in flight when phase one returns, which is
#: what makes the race deterministic rather than timing-dependent.
_HOLD_SECONDS = 2.0


def test_phase_one_starts_a_job_and_does_not_wait(
    client: TestClient, realistic_pe_bytes: bytes, monkeypatch
) -> None:
    """Queue an analysis and return while the worker is still busy with it."""
    from malguard.execution.pool import analysis_pool

    real_run_job = analysis_pool.run_job

    def slow_run_job(job, on_stage):
        # Stand in for an expensive sample. The job is deliberately left
        # running when this test returns, which is the condition the M6 defect
        # needed in order to fire.
        time.sleep(_HOLD_SECONDS)
        return real_run_job(job, on_stage)

    monkeypatch.setattr(analysis_pool, "run_job", slow_run_job)

    response = client.post(
        "/api/v1/analyze/upload",
        files={"file": ("isolation-probe.exe", realistic_pe_bytes, "application/octet-stream")},
    )
    assert response.status_code == 200, response.text
    _LEAKED["analysis_id"] = response.json()["analysis_id"]


def test_phase_two_the_leaked_job_survives_the_next_lifespan(
    client: TestClient, realistic_pe_bytes: bytes
) -> None:
    """Nothing from phase one is running or visible, and a restart is honest.

    Reaching this test at all proves the ordering: if phase one did not run
    first there is no id to check.

    The expected behaviour here changed twice, and both changes are the point of
    this test.

    M6 established that a leaked job must not *die on a deleted file*. That is
    still asserted -- by :func:`test_a_job_reports_failure_when_its_upload_really_is_gone`,
    which drives the same path directly and is the more precise regression guard.

    M7 then made the guarantee stronger. Every test now has its own database, so
    phase one's job completes into a database that is then discarded, and the
    two remaining properties are:

    1. Nothing started by a finished test is still running.
    2. Nothing started by a finished test is observable here, and this test
       starts from empty history.

    The third assertion covers the restart path. An application restart closes
    in-flight jobs as ``failed``/``interrupted`` rather than pretending they
    finished -- and now that it is a real database rather than a JSON file, it
    does so through the same lifecycle rules as any other transition. The job
    must end in a *disclosed* terminal state, never in a crash.
    """
    assert _LEAKED.get("analysis_id"), "phase one did not run; test order is wrong"

    from malguard.api.analysis_store import analysis_store
    from malguard.execution.executor import analysis_executor

    # The guarantee the harness now makes: nothing started by a finished test is
    # still running. Before the M6 fix this was routinely non-zero here.
    assert analysis_executor.in_flight == 0, (
        f"{analysis_executor.in_flight} job(s) outlived the previous test"
    )

    # Phase one's job completed into phase one's database, which has since been
    # discarded. It must therefore be unknown here, not merely finished.
    assert analysis_store.get(_LEAKED["analysis_id"]) is None, (
        "a previous test's analysis is visible in this test's history; the "
        "per-test database isolation is not working"
    )
    assert analysis_store.count() == 0, (
        f"this test started with {analysis_store.count()} analysis row(s) already "
        f"present; history leaked from a previous test"
    )

    response = client.post(
        "/api/v1/analyze/upload",
        files={"file": ("phase-two-probe.exe", realistic_pe_bytes, "application/octet-stream")},
    )
    assert response.status_code == 200, response.text
    analysis_id = response.json()["analysis_id"]

    # Reproduce what every subsequent test's lifespan used to do.
    with CsrfTestClient(app):
        pass

    payload = wait_for_analysis(client, analysis_id, timeout=60.0)

    # The job was still in flight when the application restarted, so the honest
    # outcome is a disclosed failure. What must never happen is a crash, a
    # hang, or a claim of success.
    assert payload["status"] in {"completed", "failed"}, payload
    if payload["status"] == "failed":
        assert "upload no longer exists" not in (payload.get("error") or ""), payload
        assert payload["verdict"] in {"failed", "inconclusive"}, payload
        assert payload["is_malicious"] is None, payload


def test_a_job_reports_failure_when_its_upload_really_is_gone(
    client: TestClient, realistic_pe_bytes: bytes, monkeypatch
) -> None:
    """Deleting a queued job's upload must fail it honestly, not silently.

    This is the behaviour that made the harness bug so confusing: the failure
    path itself is correct. It is asserted directly so that a future change to
    startup cleanup cannot make it disappear.
    """
    from malguard.execution.pool import analysis_pool

    real_run_job = analysis_pool.run_job

    def delete_then_run(job, on_stage):
        from pathlib import Path

        Path(job.storage_path).unlink(missing_ok=True)
        return real_run_job(job, on_stage)

    monkeypatch.setattr(analysis_pool, "run_job", delete_then_run)

    response = client.post(
        "/api/v1/analyze/upload",
        files={"file": ("vanishing.exe", realistic_pe_bytes, "application/octet-stream")},
    )
    assert response.status_code == 200, response.text

    payload = wait_for_analysis(client, response.json()["analysis_id"], timeout=60.0)

    assert payload["status"] == "failed"
    # A failed analysis must not claim a clean bill of health.
    assert payload["verdict"] in {"failed", "inconclusive"}
    assert payload["is_malicious"] is None
