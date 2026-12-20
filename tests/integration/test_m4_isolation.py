"""Milestone M4: execution isolation, resource limits and API responsiveness.

Regression coverage for audit defect C6 (analysis ran on the FastAPI event
loop) plus the bounded-queue, timeout, forced-termination and cleanup
guarantees that Gate G4 is graded on.

Every worker used here is a *real* OS process. ``hanging_worker``,
``crashing_worker``, ``memory_hog_worker`` and ``broken_worker`` speak the real
frame protocol so the supervisor is exercised against genuine misbehaviour
rather than against a mock. No live malware is involved anywhere -- fixtures
are harmless synthetic byte strings.
"""

from __future__ import annotations

import os
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from config.settings import settings
from malguard.execution.contracts import AnalysisJob, limits_from_settings
from malguard.execution.executor import analysis_executor
from malguard.execution.pool import WorkerPool, _rss_bytes, analysis_pool
from tests.conftest import requires_model_artifacts, requires_models

WORKERS_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "workers"
HANGING = WORKERS_DIR / "hanging_worker.py"
CRASHING = WORKERS_DIR / "crashing_worker.py"
MEMORY_HOG = WORKERS_DIR / "memory_hog_worker.py"
BROKEN = WORKERS_DIR / "broken_worker.py"
NOISY = WORKERS_DIR / "noisy_worker.py"

#: Anything slower than this while workers are busy means C6 is back.
RESPONSIVENESS_BUDGET_SECONDS = 0.2


def _command(script: Path) -> list[str]:
    return [sys.executable, "-u", str(script)]


def _wait_idle(timeout: float = 20.0) -> int:
    deadline = time.monotonic() + timeout
    while analysis_executor.in_flight > 0 and time.monotonic() < deadline:
        time.sleep(0.02)
    return analysis_executor.in_flight


def _upload(client: TestClient, name: str = "sample.ps1", payload: bytes | None = None):
    return client.post(
        "/api/v1/analyze/upload",
        files={"file": (name, payload if payload is not None else b'Write-Host "hi"',
                        "text/plain")},
    )


def _upload_snapshot() -> set[str]:
    directory = settings.upload_path
    if not directory.is_dir():
        return set()
    return {p.name for p in directory.iterdir() if p.is_file()}


def _job(storage: Path, file_type: str = "script", name: str | None = None) -> AnalysisJob:
    return AnalysisJob(
        analysis_id="unit-job",
        storage_path=str(storage),
        file_name=name or storage.name,
        file_type=file_type,
        sha256="0" * 64,
        file_size=storage.stat().st_size if storage.exists() else 0,
        limits=limits_from_settings(settings),
    )


@pytest.fixture
def pool_swap():
    """Point the executor at a controllable pool, then put it back."""
    previous = analysis_executor._pool
    created: list[WorkerPool] = []

    def install(command: Path = HANGING, **kwargs) -> WorkerPool:
        pool = WorkerPool(command=_command(command), **kwargs)
        pool.start()
        created.append(pool)
        analysis_executor._pool = pool
        return pool

    def restore() -> None:
        analysis_executor._pool = previous

    try:
        yield SimpleNamespace(install=install, restore=restore, previous=previous)
    finally:
        restore()
        for pool in created:
            pool.shutdown(timeout=1.0)
        _wait_idle(timeout=20.0)


class TestEventLoopResponsiveness:
    """C6: nothing CPU-heavy may run on the event loop."""

    def test_post_returns_before_the_analysis_finishes(
        self, client: TestClient, pool_swap, monkeypatch
    ) -> None:
        monkeypatch.setattr(settings, "max_concurrent_analyses", 1)
        pool_swap.install(HANGING, max_workers=1, timeout_seconds=5.0)

        response = _upload(client, "still-running.ps1")
        assert response.status_code == 200
        body = response.json()
        assert body["status"] == "queued"

        detail = client.get(f"/api/v1/analyze/{body['analysis_id']}").json()
        assert detail["status"] in ("queued", "processing")

    def test_unrelated_endpoints_respond_while_workers_are_busy(
        self, client: TestClient, pool_swap, monkeypatch
    ) -> None:
        monkeypatch.setattr(settings, "max_concurrent_analyses", 2)
        monkeypatch.setattr(settings, "max_queued_analyses", 8)
        pool = pool_swap.install(HANGING, max_workers=2, timeout_seconds=4.0)

        ids = []
        for index in range(4):
            response = _upload(client, f"busy{index}.ps1")
            assert response.status_code == 200
            ids.append(response.json()["analysis_id"])

        time.sleep(0.4)
        busy = pool.stats()
        assert busy["busy"] >= 1, "expected worker processes to be mid-analysis"

        # Warm the registry caches so the sample measures blocking only: the
        # first models request loads every sidecar, and counting that one-off
        # load as event-loop blocking is a false positive (C6 is about
        # per-request work on the loop).
        probes = (
            ("analysis_detail", lambda: client.get(f"/api/v1/analyze/{ids[0]}")),
            ("model_inventory", lambda: client.get("/api/v1/models/")),
            ("console_history", lambda: client.get("/dashboard/analyses")),
        )
        for _name, probe in probes:
            assert probe().status_code in (200, 503)
        assert client.get("/api/v1/health").status_code in (200, 503)

        # The endpoint under test may perform legitimate I/O of its own. What
        # must remain responsive is an unrelated lightweight request while
        # that work is in flight; measuring the slow endpoint's own duration
        # would confuse query/render cost with event-loop blocking.
        for name, probe in probes:
            with ThreadPoolExecutor(max_workers=1) as executor:
                request_started = threading.Event()

                def run_probe():
                    request_started.set()
                    return probe()

                future = executor.submit(run_probe)
                assert request_started.wait(timeout=2.0)
                time.sleep(0.02)
                started = time.perf_counter()
                # ``/health/live`` answers straight from the event loop: it
                # touches no file, no database and no thread pool. That makes
                # its latency a measurement of *loop* blocking, which is what C6
                # is about. The detailed ``/health`` route is deliberately not
                # the probe: it builds its payload in a worker thread, so its
                # wall time also carries thread-pool queueing -- a saturated
                # executor on a two-core runner reads as loop blocking when the
                # loop was never blocked.
                health = client.get("/api/v1/health/live")
                health_latency = time.perf_counter() - started
                response = future.result(timeout=10.0)

            assert response.status_code in (200, 503), name
            assert health.status_code == 200
            assert health_latency < RESPONSIVENESS_BUDGET_SECONDS, (
                f"/api/v1/health/live was blocked for {health_latency * 1000:.1f} ms "
                f"while {name} was running; the event loop is blocking again (C6)"
            )


class TestBoundedConcurrency:
    def test_running_workers_never_exceed_the_configured_limit(
        self, client: TestClient, pool_swap, monkeypatch
    ) -> None:
        monkeypatch.setattr(settings, "max_concurrent_analyses", 2)
        monkeypatch.setattr(settings, "max_queued_analyses", 6)
        pool = pool_swap.install(HANGING, max_workers=2, timeout_seconds=4.0)

        for index in range(5):
            assert _upload(client, f"c{index}.ps1").status_code == 200

        time.sleep(0.6)
        stats = pool.stats()
        assert stats["workers"] <= 2
        assert stats["busy"] <= 2
        assert stats["jobs_started"] <= 2, stats
        assert stats["jobs_completed"] == 0

    def test_a_full_queue_is_refused_with_429_and_leaves_no_file(
        self, client: TestClient, pool_swap, monkeypatch
    ) -> None:
        monkeypatch.setattr(settings, "max_concurrent_analyses", 1)
        monkeypatch.setattr(settings, "max_queued_analyses", 0)
        assert _wait_idle() == 0
        pool_swap.install(HANGING, max_workers=1, timeout_seconds=4.0)

        assert _upload(client, "first.ps1").status_code == 200
        before = _upload_snapshot()

        refused = _upload(client, "second.ps1")
        assert refused.status_code == 429
        assert "queue is full" in refused.json()["detail"].lower()
        assert _upload_snapshot() == before

    def test_capacity_is_released_after_a_successful_analysis(
        self, client: TestClient
    ) -> None:
        from tests.conftest import wait_for_analysis

        assert _wait_idle() == 0
        response = _upload(client, "release-ok.ps1")
        assert response.status_code == 200

        payload = wait_for_analysis(client, response.json()["analysis_id"])
        assert payload["status"] == "completed"
        assert _wait_idle() == 0

    def test_capacity_is_released_when_the_worker_fails(
        self, client: TestClient, pool_swap
    ) -> None:
        pool_swap.install(CRASHING, max_workers=1, timeout_seconds=5.0)
        response = _upload(client, "release-crash.ps1")
        assert response.status_code == 200

        from tests.conftest import wait_for_analysis

        payload = wait_for_analysis(client, response.json()["analysis_id"], timeout=30)
        assert payload["status"] == "failed"
        assert _wait_idle() == 0


class TestTimeoutsAndForcedTermination:
    def test_timeout_terminates_the_worker_and_fails_the_analysis(
        self, client: TestClient, pool_swap
    ) -> None:
        from tests.conftest import wait_for_analysis

        pool = pool_swap.install(HANGING, max_workers=1, timeout_seconds=1.5)
        before = _upload_snapshot()

        response = _upload(client, "hang.ps1")
        assert response.status_code == 200
        analysis_id = response.json()["analysis_id"]

        payload = wait_for_analysis(client, analysis_id, timeout=30)
        assert payload["status"] == "failed"
        assert "timed out" in (payload["error"] or "").lower()

        assert pool.stats()["terminations"] >= 1
        assert pool.stats()["workers"] == 0, pool.stats()

        assert _wait_idle() == 0
        assert _upload_snapshot() == before, "timed-out upload was not cleaned up"

    def test_timeout_budget_is_read_from_settings(
        self, client: TestClient, pool_swap, monkeypatch
    ) -> None:
        from tests.conftest import wait_for_analysis

        monkeypatch.setattr(settings, "analysis_timeout_seconds", 1)
        pool = pool_swap.install(HANGING, max_workers=1)

        response = _upload(client, "settings-timeout.ps1")
        started = time.monotonic()
        payload = wait_for_analysis(client, response.json()["analysis_id"], timeout=30)
        elapsed = time.monotonic() - started

        assert payload["status"] == "failed"
        assert elapsed < 20, elapsed
        assert pool.stats()["terminations"] >= 1
        assert analysis_pool.timeout_seconds == settings.analysis_timeout_seconds

    def test_terminating_one_worker_leaves_the_api_and_other_jobs_running(
        self, client: TestClient, pool_swap
    ) -> None:
        from tests.conftest import wait_for_analysis

        pool = pool_swap.install(HANGING, max_workers=1, timeout_seconds=1.0)
        response = _upload(client, "victim.ps1")
        time.sleep(0.4)
        assert pool._workers, "expected the hanging worker to be tracked"
        victim = pool._workers[0]

        payload = wait_for_analysis(client, response.json()["analysis_id"], timeout=30)
        assert payload["status"] == "failed"
        assert victim.proc.poll() is not None, "surviving worker was not terminated"

        # The API process and a healthy peer job must be untouched.
        pool_swap.restore()
        healthy = _upload(client, "peer.ps1")
        peer = wait_for_analysis(client, healthy.json()["analysis_id"], timeout=30)
        assert peer["status"] == "completed"
        assert client.get("/api/v1/health").status_code in (200, 503)
        assert victim.proc.pid != os.getpid()


class TestWorkerFailures:
    def test_crashed_worker_is_replaced_and_service_recovers(
        self, client: TestClient, pool_swap
    ) -> None:
        from tests.conftest import wait_for_analysis

        pool = pool_swap.install(CRASHING, max_workers=1, timeout_seconds=10.0)

        first = _upload(client, "crash1.ps1")
        assert wait_for_analysis(
            client, first.json()["analysis_id"], timeout=30
        )["status"] == "failed"
        assert pool.stats()["terminations"] >= 1

        second = _upload(client, "crash2.ps1")
        assert wait_for_analysis(
            client, second.json()["analysis_id"], timeout=30
        )["status"] == "failed"
        assert pool.stats()["spawns"] >= 2, "dead worker was not replaced"

        pool_swap.restore()
        third = _upload(client, "recovered.ps1")
        payload = wait_for_analysis(client, third.json()["analysis_id"], timeout=30)
        assert payload["status"] == "completed"

    def test_worker_that_never_reports_ready_fails_fast(
        self, tmp_path: Path
    ) -> None:
        sample = tmp_path / "never.ps1"
        sample.write_bytes(b'Write-Host "hi"')

        pool = WorkerPool(
            max_workers=1,
            timeout_seconds=5.0,
            startup_timeout_seconds=5.0,
            command=_command(BROKEN),
        )
        pool.start()
        try:
            outcome = pool.run_job(_job(sample))
            assert not outcome.ok
            assert outcome.error_kind == "unavailable"
            assert outcome.error
        finally:
            pool.shutdown(timeout=2.0)

    def test_a_missing_upload_is_reported_as_a_failed_job(self, tmp_path: Path) -> None:
        pool = WorkerPool(max_workers=1, timeout_seconds=10.0)
        pool.start()
        try:
            outcome = pool.run_job(_job(tmp_path / "gone.ps1"))
            assert not outcome.ok
            # M11 WS-D: the worker classifies failures instead of collapsing
            # all analyzer paths into the generic "analysis" kind. A vanished
            # upload is a real, nameable case.
            assert outcome.error_kind == "missing_upload"
            assert "FileNotFoundError" in (outcome.error or "")
        finally:
            pool.shutdown(timeout=5.0)


class TestLifecycleAndHistory:
    def test_status_moves_queued_completed_with_ordered_events(
        self, client: TestClient, monkeypatch
    ) -> None:
        import malguard.api.routes.analyze as analyze_module
        from tests.conftest import wait_for_analysis

        events: list[dict] = []

        async def capture(topic: str, data: dict) -> None:
            events.append(data)

        monkeypatch.setattr(analyze_module.event_bus, "publish", capture)

        response = _upload(client, "lifecycle.ps1")
        assert response.status_code == 200
        analysis_id = response.json()["analysis_id"]
        payload = wait_for_analysis(client, analysis_id, timeout=30)
        assert payload["status"] == "completed"

        deadline = time.monotonic() + 5.0
        while "done" not in [e.get("event") for e in events] and time.monotonic() < deadline:
            time.sleep(0.01)

        names = [e["event"] for e in events]
        assert names[0] == "queued", names
        assert names.index("queued") < names.index("started") < names.index("done")

        stages = [e["stage"] for e in events if e["event"] == "stage"]
        assert stages[0] == "feature_extraction", stages
        assert "ml_prediction" in stages
        assert "risk_assessment" in stages
        for event in events:
            assert "progress" not in event
            assert "percent" not in event

    def test_upload_is_removed_after_a_successful_analysis(
        self, client: TestClient
    ) -> None:
        from tests.conftest import wait_for_analysis

        before = _upload_snapshot()
        response = _upload(client, "cleanup-ok.ps1")
        assert response.status_code == 200
        wait_for_analysis(client, response.json()["analysis_id"], timeout=30)
        assert _wait_idle() == 0
        assert _upload_snapshot() == before

    def test_malformed_binary_does_not_crash_the_api(
        self, client: TestClient
    ) -> None:
        from tests.conftest import wait_for_analysis

        response = client.post(
            "/api/v1/analyze/upload",
            files={"file": ("malformed.exe", b"MZ" + b"\xff" * 512,
                            "application/x-msdownload")},
        )
        assert response.status_code == 200
        payload = wait_for_analysis(client, response.json()["analysis_id"], timeout=30)
        assert payload["status"] in ("completed", "failed")

        assert client.get("/api/v1/health").status_code in (200, 503)
        recovery = _upload(client, "after-malformed.ps1")
        assert wait_for_analysis(
            client, recovery.json()["analysis_id"], timeout=30
        )["status"] == "completed"


class TestUploadLimits:
    def test_oversized_upload_is_refused_before_persisting(
        self, client: TestClient, monkeypatch
    ) -> None:
        monkeypatch.setattr(settings, "max_upload_size_mb", 1)
        before = _upload_snapshot()

        response = client.post(
            "/api/v1/analyze/upload",
            files={"file": ("huge.exe", b"MZ" + b"\x00" * (2 * 1024 * 1024),
                            "application/x-msdownload")},
        )
        assert response.status_code == 413
        assert response.json()["error"] == "file_too_large"
        assert _upload_snapshot() == before

    def test_original_filename_is_never_used_as_a_path(self, client: TestClient) -> None:
        response = client.post(
            "/api/v1/analyze/upload",
            files={"file": ("..\\..\\evil.ps1", b'Write-Host "hi"', "text/plain")},
        )
        assert response.status_code == 422
        assert response.json()["error"] == "path_traversal_detected"


class TestSafetySafeguardsSurviveIsolation:
    @requires_model_artifacts
    def test_script_scored_across_the_process_boundary(
        self, client: TestClient
    ) -> None:
        from tests.conftest import wait_for_analysis

        response = _upload(client, "safeguard.ps1", b'Invoke-Expression $x; Start-Process calc')
        payload = wait_for_analysis(client, response.json()["analysis_id"], timeout=30)

        assert payload["status"] == "completed"
        # The deployed script candidate scores it; the verdict follows that
        # prediction and the static findings still survive worker isolation.
        assert payload["ml_prediction"] in (0, 1)
        assert payload["ml_confidence"] is not None
        assert payload["ml_error"] is None
        assert payload["verdict"] == (
            "malicious" if payload["ml_prediction"] == 1 else "benign"
        )
        factors = [f["factor_name"] for f in payload["breakdown"]]
        assert "Invoke-Expression (IEX)" in factors, (
            "static risk findings must survive worker isolation"
        )

    @requires_models
    def test_feature_schema_contract_is_untouched_by_isolation(
        self, client: TestClient, realistic_pe_bytes: bytes
    ) -> None:
        from malguard.ml.pe_schema import PE_SCHEMA
        from malguard.ml.universal_schema import UNIVERSAL_SCHEMA
        from tests.conftest import wait_for_analysis

        by_id = {UNIVERSAL_SCHEMA.schema_id: UNIVERSAL_SCHEMA,
                 PE_SCHEMA.schema_id: PE_SCHEMA}

        response = client.post(
            "/api/v1/analyze/upload",
            files={"file": ("contract.exe", realistic_pe_bytes, "application/x-msdownload")},
        )
        assert response.status_code == 200
        payload = wait_for_analysis(client, response.json()["analysis_id"], timeout=30)

        assert payload["status"] == "completed"
        assert payload["pe_subtype"] == "win32"
        if payload["ml_confidence"] is not None:
            # An explicitly active PE-capable model answered across the worker
            # boundary. The subject is that worker isolation does not disturb the
            # contract the prediction was made under, so the assertion is that the
            # reported ids belong to *one* registered schema. Pinning the universal
            # schema made the old version blind to subtype-aware PE routing.
            assert payload["ml_error"] is None
            contract = by_id.get(payload["schema_id"])
            assert contract is not None, f"unknown schema_id {payload['schema_id']!r}"
            assert payload["feature_schema_id"] == contract.names_id
        else:
            # In the shipped deployment every PE-capable model is experimental and
            # inactive, so the deployment gate withholds ML. Isolation must not
            # bypass that gate either: no probability from an unactivated
            # experiment, and an explicit explanation instead of silence.
            assert payload["ml_prediction"] is None
            assert payload["model_name"] is None
            assert payload["ml_error"] is not None
            assert "withheld" in payload["ml_error"]


class TestWorkerProcessStartup:
    @pytest.mark.skipif(
        os.name != "nt",
        reason="this assertion covers the Windows spawn launch path",
    )
    def test_workers_are_spawned_as_subprocesses_not_forked(self) -> None:
        assert os.name == "nt", "this suite documents Windows process startup"
        assert not hasattr(os, "fork"), "Windows has no fork(2)"

        pool = WorkerPool()
        command = pool.worker_command
        assert command[0] == sys.executable
        assert "-m" in command
        assert command[-1] == "malguard.execution.worker"

        pool.start()
        try:
            worker = pool._spawn()
            assert worker.pid != os.getpid()
            assert worker.proc.poll() is None
        finally:
            pool.shutdown(timeout=5.0)

    def test_stray_stdout_from_a_worker_cannot_corrupt_the_protocol(
        self, tmp_path: Path
    ) -> None:
        sample = tmp_path / "noisy.ps1"
        sample.write_bytes(b'Write-Host "hello"')

        pool = WorkerPool(
            max_workers=1, timeout_seconds=30.0, command=_command(NOISY)
        )
        pool.start()
        try:
            outcome = pool.run_job(_job(sample))
        finally:
            pool.shutdown(timeout=5.0)

        assert outcome.ok, outcome.error
        assert "feature_extraction" in outcome.stages
        assert isinstance(outcome.features, dict)
        assert outcome.features, "script features must cross the frame protocol intact"

    def test_memory_ceiling_is_enforced_by_supervision(self, tmp_path: Path) -> None:
        sample = tmp_path / "hog.ps1"
        sample.write_bytes(b'Write-Host "hi"')

        pool = WorkerPool(
            max_workers=1,
            timeout_seconds=30.0,
            memory_limit_bytes=64 * 1024 * 1024,
            command=_command(MEMORY_HOG),
        )
        pool.start()
        try:
            outcome = pool.run_job(_job(sample))
        finally:
            pool.shutdown(timeout=5.0)

        assert not outcome.ok
        assert outcome.error_kind == "memory"
        assert "memory limit" in (outcome.error or "")

    def test_supervision_accounts_for_the_whole_process_tree(
        self, tmp_path: Path
    ) -> None:
        """On Windows the venv launcher re-execs the real interpreter as a
        child, so RSS of the spawned handle alone is ~3 MB and would never
        trip the ceiling. The supervisor must sum the tree."""
        sample = tmp_path / "tree.ps1"
        sample.write_bytes(b'Write-Host "hi"')

        pool = WorkerPool(
            max_workers=1,
            timeout_seconds=30.0,
            memory_limit_bytes=4 * 1024 * 1024 * 1024,
            command=_command(MEMORY_HOG),
        )
        pool.start()
        outcome: dict = {}
        try:
            worker_thread = threading.Thread(
                target=lambda: outcome.update(run=pool.run_job(_job(sample)))
            )
            worker_thread.start()
            time.sleep(1.5)
            with pool._cond:
                assert pool._workers, "worker should still be alive"
                pid = pool._workers[0].pid
            rss = _rss_bytes(pid)
            worker_thread.join(timeout=40)
        finally:
            pool.shutdown(timeout=5.0)

        assert rss is not None, "psutil must be able to size the tree"
        assert rss > 64 * 1024 * 1024, (
            f"tree RSS {rss} should include the allocated blocks"
        )

    def test_terminating_a_worker_leaves_no_orphan_process_behind(
        self, tmp_path: Path
    ) -> None:
        import psutil

        def matching(marker: str) -> list[int]:
            hits = []
            for proc in psutil.process_iter(["pid", "cmdline"]):
                try:
                    if marker in " ".join(proc.info.get("cmdline") or []):
                        hits.append(proc.info["pid"])
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
            return hits

        sample = tmp_path / "hang.ps1"
        sample.write_bytes(b'Write-Host "hi"')

        pool = WorkerPool(max_workers=1, timeout_seconds=1.5, command=_command(HANGING))
        pool.start()
        try:
            outcome = pool.run_job(_job(sample))
        finally:
            pool.shutdown(timeout=5.0)

        assert not outcome.ok
        assert outcome.error_kind == "timeout"
        assert matching("hanging_worker.py") == [], (
            "a timed-out worker must not leave a process tree behind"
        )
