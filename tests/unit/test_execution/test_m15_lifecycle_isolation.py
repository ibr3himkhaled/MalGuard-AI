"""WS-F (M15): retry, failure and concurrency isolation, end to end.

Each case drives the production ``AnalysisExecutor`` path (stubbed pool for
deterministic worker outcomes, stubbed inference -- no model artifacts and no
real samples) against the isolated per-test database:

* the sequential lifecycle shapes, from "succeed then succeed" to "fails
  during persistence";
* retry semantics: a new attempt is a new identity; read-only retrieval is
  no execution;
* concurrency: same-identity collision refused, different ids isolated under
  deterministic (barrier-synchronized) overlaps, one failure next to one
  success, and no trace/envelope/overlay record of either execution ever
  readable through the other's key;
* the pool-level identity binding is per-job, not per-process.

Identity invariants asserted everywhere: the surviving record's trace,
envelope and durable row all name the same execution, and the checker's
identity findings stay silent on honest runs. Only the code path
under the actual executor is exercised -- helper-level guarantees are not
counted as coverage here.
"""

from __future__ import annotations

import json
import queue as queue_module
import threading
from datetime import datetime, timezone
from pathlib import Path

import pytest

from malguard.api.analysis_store import analysis_store
from malguard.common.constants import AnalysisStatus
from malguard.common.types import MLResult
from malguard.evidence.consistency import check_consistency
from malguard.evidence.identity import VALID, execution_identity_state
from malguard.evidence.trace import DecisionTrace
from malguard.execution.contracts import AnalysisJob, WorkerOutcome
from malguard.execution.executor import AnalysisExecutor, JobContext
from malguard.execution.pool import WorkerPool, _Worker

# ---------------------------------------------------------------------------
# doubles (self-contained on purpose: each M15 file proves the shapes it uses)
# ---------------------------------------------------------------------------


class _ScriptedPool:
    """A pool that returns a different outcome per call, in order."""

    def __init__(self, outcomes: list[WorkerOutcome]) -> None:
        self.outcomes = list(outcomes)
        self.calls = 0

    def run_job(self, job, on_stage=None):
        outcome = self.outcomes[min(self.calls, len(self.outcomes) - 1)]
        self.calls += 1
        if on_stage is not None and outcome.ok:
            on_stage("feature_extraction")
        return outcome


class _BarrierPool:
    """A routing pool that synchronizes concurrent jobs at a barrier, so a
    true overlap is deterministic rather than timing-dependent."""

    def __init__(
        self, outcomes_by_id: dict[str, WorkerOutcome], barrier_parties: int
    ) -> None:
        self.outcomes = outcomes_by_id
        self.barrier = threading.Barrier(barrier_parties)
        self.reached: list[str] = []

    def run_job(self, job, on_stage=None):
        self.reached.append(job.analysis_id)
        self.barrier.wait(timeout=5.0)
        outcome = self.outcomes[job.analysis_id]
        if on_stage is not None and outcome.ok:
            on_stage("feature_extraction")
        return outcome


@pytest.fixture()
def stored_row():
    """Create one durable row per analysis id (submission-time contract)."""

    def make(analysis_id: str) -> AnalysisJob:
        analysis_store.create(
            analysis_id,
            file_name=f"{analysis_id}.pdf",
            file_type="pdf",
            sha256="c" * 64,
            file_size=1024,
        )
        return AnalysisJob(
            analysis_id=analysis_id,
            storage_path=f"/nonexistent/{analysis_id}.pdf",
            file_name=f"{analysis_id}.pdf",
            file_type="pdf",
            sha256="c" * 64,
            file_size=1024,
        )

    return make


@pytest.fixture()
def stubbed_ml(monkeypatch: pytest.MonkeyPatch):
    import malguard.execution.executor as executor_module

    def _predict(*args, **kwargs):
        return MLResult(
            prediction=0,
            confidence=0.6,
            model_name="universal_rf",
            model_version="1",
            feature_importance={},
            feature_importance_kind="none",
            feature_importance_scope="global",
            feature_schema_id="test-schema",
            schema_id="test-contract",
        )

    monkeypatch.setattr(executor_module.InferenceService, "predict", _predict)
    # The pdf routing branch bypasses InferenceService.predict; the stub must
    # cover it too so these executor-level fixtures stay model-free.
    monkeypatch.setattr(
        executor_module.AnalysisExecutor,
        "_predict_pdf",
        staticmethod(lambda features, file_name: (_predict(features), None, "predicted")),
    )
    return _predict


def _context(analysis_id: str) -> JobContext:
    return JobContext(
        safe_name=f"{analysis_id}.pdf",
        file_hash="c" * 64,
        size=1024,
        started_at=datetime.now(timezone.utc),
    )


def _queue() -> queue_module.SimpleQueue:
    return queue_module.SimpleQueue()


def _ok_outcome(features: dict[str, float], extraction: dict | None = None) -> WorkerOutcome:
    return WorkerOutcome(
        ok=True,
        features=features,
        stages=["feature_extraction"],
        error=None,
        error_kind=None,
        elapsed_seconds=0.1,
        worker_pid=42,
        structural={
            "contract_version": "1.0.0",
            "file_type": "pdf",
            "status": "indeterminate",
            "complete": False,
            "checks": [],
        },
        extraction=extraction
        or {
            "envelope_version": "1",
            "analyzer": "pdf",
            "status": "complete",
            "observed_names": sorted(features),
            "observed_count": len(features),
            "defaulted_names": [],
            "unavailable_names": [],
            "extra_names": [],
            "default_value_names": [],
            "default_value_count": 0,
            "contract_default_value_names": [],
            "contract_default_value_count": 0,
            "extraction_error": None,
            "validation_ref": None,
            "contract_id": "universal-v1",
            "contract_version": "1.0.0",
        },
    )


def _failed_outcome(error_kind: str = "analyzer_error") -> WorkerOutcome:
    return WorkerOutcome(
        ok=False,
        features=None,
        stages=[],
        error=f"analysis {error_kind}",
        error_kind=error_kind,
        elapsed_seconds=0.1,
        worker_pid=42,
        structural=None,
        extraction=None,
    )


def _identity_violations(result) -> set[str]:
    """Record-level identity findings for a result, checked without a stored
    reference (pure sibling/shape checks -- the durable row's id is verified
    separately by the trace/envelope assertions)."""
    report = check_consistency(result, None)
    identity_codes = {
        "execution_identity_mismatch",
        "invalid_execution_identity",
        "missing_required_execution_identity",
    }
    return {f.code for f in report.findings} & identity_codes


# ---------------------------------------------------------------- sequential


def test_success_then_success_under_the_same_id(stored_row, stubbed_ml) -> None:
    """Second execution replaces the first wholesale: observability lands on
    the latest attempt, and both executions are the same durable identity."""
    analysis_id = "m15-succ-succ"
    job = stored_row(analysis_id)
    executor = AnalysisExecutor(
        pool=_ScriptedPool([_ok_outcome({"a": 1.0}), _ok_outcome({"b": 2.0})])
    )
    first = executor._execute(job, _context(analysis_id), _queue())
    second = executor._execute(job, _context(analysis_id), _queue())
    assert first["status"] == "completed" and second["status"] == "completed"
    saved = analysis_store.get(analysis_id)
    assert saved is not None
    assert saved.extraction_provenance["observed_names"] == ["b"]
    assert saved.analysis_evidence["analysis_id"] == analysis_id
    assert (
        execution_identity_state(saved.analysis_trace["analysis_id"]).state == VALID
    )
    assert _identity_violations(saved) == set()


def test_fail_then_new_execution_succeeds_under_its_new_identity(
    stored_row, stubbed_ml
) -> None:
    """A failed execution A followed by execution B: B is its own identity
    and its own evidence; A's failure record stays exactly as A left it."""
    id_a, id_b = "m15-fail-a", "m15-run-b"
    job_a = stored_row(id_a)
    job_b = stored_row(id_b)
    executor = AnalysisExecutor(
        pool=_ScriptedPool([_failed_outcome("timeout"), _ok_outcome({"ok-b": 1.0})])
    )
    executor._execute(job_a, _context(id_a), _queue())
    executor._execute(job_b, _context(id_b), _queue())
    failed = analysis_store.get(id_a)
    succeeded = analysis_store.get(id_b)
    assert failed is not None and succeeded is not None
    assert failed.status == AnalysisStatus.FAILED.value
    assert failed.analysis_trace["analysis_id"] == id_a
    assert failed.extraction_provenance is None
    assert succeeded.analysis_trace["analysis_id"] == id_b
    assert succeeded.analysis_evidence["analysis_id"] == id_b
    assert succeeded.extraction_provenance["observed_names"] == ["ok-b"]
    assert _identity_violations(succeeded) == set()


def test_later_failed_attempt_cannot_rewrite_a_completed_execution(
    stored_row, stubbed_ml
) -> None:
    """Execution A completes; a second attempt under the same durable id
    fails at the pool stage. The store's terminal immutability refuses to
    overwrite A's record: the payload honestly reports the failure, while
    the surviving evidence stays bound to -- and shaped by -- the execution
    that actually completed."""
    analysis_id = "m15-succ-fail"
    job = stored_row(analysis_id)
    executor = AnalysisExecutor(
        pool=_ScriptedPool([_ok_outcome({"a": 1.0}), _failed_outcome("timeout")])
    )
    executor._execute(job, _context(analysis_id), _queue())
    payload = executor._execute(job, _context(analysis_id), _queue())
    assert payload["status"] == AnalysisStatus.FAILED.value
    saved = analysis_store.get(analysis_id)
    assert saved is not None
    # The completed record survived the later failed attempt untouched.
    assert saved.status == AnalysisStatus.COMPLETED.value
    assert saved.extraction_provenance["observed_names"] == ["a"]
    assert saved.analysis_evidence["analysis_id"] == analysis_id
    assert _identity_violations(saved) == set()


def test_partial_evidence_then_success_is_wholesale_replaced(
    stored_row, stubbed_ml
) -> None:
    """A partially-extracted execution followed by a complete one: the
    replacement is wholesale, so the last attempt's shape is what the record
    reports (attributable to the same durable identity)."""
    analysis_id = "m15-partial-succ"
    job = stored_row(analysis_id)
    partial = _ok_outcome(
        {"a": 1.0},
        extraction={
            "envelope_version": "1",
            "status": "partial",
            "observed_names": ["a"],
            "observed_count": 1,
            "defaulted_names": [],
            "unavailable_names": [],
            "default_value_names": ["a"],
            "default_value_count": 1,
            "contract_default_value_names": [],
            "contract_default_value_count": 0,
        },
    )
    executor = AnalysisExecutor(pool=_ScriptedPool([partial, _ok_outcome({"z": 9.0})]))
    executor._execute(job, _context(analysis_id), _queue())
    executor._execute(job, _context(analysis_id), _queue())
    saved = analysis_store.get(analysis_id)
    assert saved is not None
    assert saved.extraction_provenance["status"] == "complete"
    assert saved.extraction_provenance["default_value_names"] == []


def test_fails_after_extraction_before_inference(
    stored_row, stubbed_ml, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failure between feature extraction and inference (stage recording
    raises): the failed record keeps the failure's identity and no evidence
    sections are attached."""
    analysis_id = "m15-fail-mid"
    job = stored_row(analysis_id)

    def _explode(*a, **kw):
        raise RuntimeError("recorder exploded")

    monkeypatch.setattr(
        AnalysisExecutor, "_record_ml_outcome", staticmethod(_explode)
    )
    executor = AnalysisExecutor(pool=_ScriptedPool([_ok_outcome({"a": 1.0})]))
    payload = executor._execute(job, _context(analysis_id), _queue())
    assert payload["status"] == AnalysisStatus.FAILED.value
    saved = analysis_store.get(analysis_id)
    assert saved is not None
    assert saved.features == {}
    assert saved.analysis_evidence is None
    assert saved.analysis_trace["analysis_id"] == analysis_id
    trace = DecisionTrace.from_dict(saved.analysis_trace)
    assert trace is not None
    stages_recorded = [event.stage.value for event in trace.events]
    assert "feature_extraction" in stages_recorded


def test_fails_after_inference_before_assembly(
    stored_row, stubbed_ml, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A risk-stage failure after a successful prediction: no verdict
    assembly happens, the failure names its cause, and the record keeps the
    identity of the execution that owned the prediction."""
    analysis_id = "m15-fail-late"
    job = stored_row(analysis_id)

    def _explode(*a, **kw):
        raise RuntimeError("risk recorder exploded")

    monkeypatch.setattr(AnalysisExecutor, "_record_risk", staticmethod(_explode))
    executor = AnalysisExecutor(pool=_ScriptedPool([_ok_outcome({"a": 1.0})]))
    payload = executor._execute(job, _context(analysis_id), _queue())
    assert payload["status"] == AnalysisStatus.FAILED.value
    saved = analysis_store.get(analysis_id)
    assert saved is not None
    assert saved.ml_result is None  # terminal failure carries no model output
    assert saved.status == AnalysisStatus.FAILED.value
    assert saved.analysis_trace["analysis_id"] == analysis_id


def test_optionally_failing_diagnostics_never_fails_the_analysis(
    stored_row, stubbed_ml, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Diagnostics are observability: a crash during diagnostics is recorded
    as an explicitly failed report and the analysis still completes with its
    verdict untouched and its identity intact."""
    import malguard.execution.executor as executor_module

    analysis_id = "m15-diag-crash"
    job = stored_row(analysis_id)

    def _explode(*a, **kw):
        raise RuntimeError("diagnostics exploded")

    monkeypatch.setattr(executor_module, "diagnose_features", _explode)
    # The PDF model is withheld when the recorded structure is not validated;
    # this test isolates the diagnostics failure, so its fixture is a
    # structurally validated PDF.
    outcome = _ok_outcome({"a": 1.0})
    outcome.structural["status"] = "validated"
    outcome.structural["complete"] = True
    outcome.structural["downstream_eligible"] = True
    executor = AnalysisExecutor(pool=_ScriptedPool([outcome]))
    payload = executor._execute(job, _context(analysis_id), _queue())
    assert payload["status"] == AnalysisStatus.COMPLETED.value
    saved = analysis_store.get(analysis_id)
    assert saved is not None
    assert saved.feature_diagnostics is not None
    assert saved.feature_diagnostics["diagnostics_failed"] is True
    report = check_consistency(saved, analysis_id)
    assert "diagnostics_failed" in [f.code for f in report.findings]
    assert _identity_violations(saved) == set()
    assert saved.verdict == "low_risk"  # untouched by diagnostic failure


def test_fails_during_persistence_returns_failed_and_keeps_record_honest(
    stored_row, stubbed_ml, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When persistence itself fails, the payload honestly reports failure;
    no half-bound record is committed; the identity is not rewritten by the
    save's failure."""
    analysis_id = "m15-persist-fail"
    job = stored_row(analysis_id)
    executor = AnalysisExecutor(pool=_ScriptedPool([_ok_outcome({"a": 1.0})]))

    def _explode(*a, **kw):
        raise RuntimeError("db exploded")

    monkeypatch.setattr(analysis_store, "save", _explode)
    payload = executor._execute(job, _context(analysis_id), _queue())
    assert payload["status"] == AnalysisStatus.FAILED.value
    assert payload["analysis_id"] == analysis_id
    # The failed-terminal write also failed: the row is still not terminal
    # and holds no completed evidence that was never durably committed.
    monkeypatch.undo()
    status = analysis_store.get_status(analysis_id)
    assert status not in (AnalysisStatus.COMPLETED.value,)
    row = analysis_store.get(analysis_id)
    assert row is not None
    assert row.extraction_provenance is None


# --------------------------------------------------------------------- retry


def test_retry_is_a_new_execution_identity_and_no_shared_evidence(
    stored_row, stubbed_ml
) -> None:
    """A retry after a failed execution runs under a NEW id (the M15 rule
    the store enforces durably): no evidence is shared, the earlier record
    stays failed and untouched."""
    first, second = "m15-retry-a", "m15-retry-b"
    job_first = stored_row(first)
    job_second = stored_row(second)
    executor = AnalysisExecutor(
        pool=_ScriptedPool([_failed_outcome(), _ok_outcome({"q": 1.0})])
    )
    executor._execute(job_first, _context(first), _queue())
    executor._execute(job_second, _context(second), _queue())
    failed = analysis_store.get(first)
    retried = analysis_store.get(second)
    assert failed is not None and retried is not None
    assert failed.analysis_trace["analysis_id"] == first
    assert retried.analysis_trace["analysis_id"] == second
    assert retried.analysis_evidence["analysis_id"] == second
    assert retried.extraction_provenance["observed_names"] == ["q"]


def test_read_only_retrieval_creates_no_execution(stored_row, stubbed_ml) -> None:
    """Polling a result is never a new run: no row, no overlay churn -- the
    record is returned untouched, as many times as a client asks."""
    analysis_id = "m15-poll"
    job = stored_row(analysis_id)
    executor = AnalysisExecutor(pool=_ScriptedPool([_ok_outcome({"p": 1.0})]))
    executor._execute(job, _context(analysis_id), _queue())
    before = analysis_store.count_all()
    for _ in range(5):
        saved = analysis_store.get(analysis_id)
        assert saved is not None
    assert analysis_store.count_all() == before
    assert saved.analysis_evidence["analysis_id"] == analysis_id


# ---------------------------------------------------------------- concurrency


def test_concurrent_same_identity_is_refused_at_creation() -> None:
    """Two submitters racing for one durable identity: the second create is
    refused -- no row is silently shared."""
    identity = "m15-race-same"
    results: list[str] = []
    first_done = threading.Event()

    def one() -> None:
        analysis_store.create(
            identity, file_name="first.pdf", file_type="pdf",
            sha256="d" * 64, file_size=1,
        )
        results.append("first")
        first_done.set()

    def two() -> None:
        first_done.wait(timeout=5)  # deterministic order, not timing
        try:
            analysis_store.create(
                identity, file_name="second.pdf", file_type="pdf",
                sha256="d" * 64, file_size=1,
            )
            results.append("second")
        except ValueError:
            results.append("refused")

    thread_one = threading.Thread(target=one)
    thread_two = threading.Thread(target=two)
    thread_one.start()
    thread_two.start()
    thread_one.join(timeout=5)
    thread_two.join(timeout=5)
    assert results == ["first", "refused"]
    saved = analysis_store.get(identity)
    assert saved is not None


def test_concurrent_different_ids_barrier_isolated(stored_row, stubbed_ml) -> None:
    """Two executions, different durable ids, forced to overlap at a barrier:
    neither record, trace, envelope nor overlay shows the other id."""
    id_a, id_b = "m15-conc-bar-a", "m15-conc-bar-b"
    jobs = {i: stored_row(i) for i in (id_a, id_b)}
    pool = _BarrierPool(
        {
            id_a: _ok_outcome({"only-a": 1.0}),
            id_b: _ok_outcome({"only-b": 2.0}),
        },
        barrier_parties=2,
    )
    executor = AnalysisExecutor(pool=pool)
    failures: list[BaseException] = []

    def run(identity: str) -> None:
        try:
            executor._execute(jobs[identity], _context(identity), _queue())
        except BaseException as exc:  # noqa: BLE001 - reported below
            failures.append(exc)

    threads = [threading.Thread(target=run, args=(i,)) for i in (id_a, id_b)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)
    assert not failures, f"concurrent executions raised: {failures}"
    assert sorted(pool.reached) == sorted([id_a, id_b]), (
        "the barrier forced a real overlap"
    )
    a = analysis_store.get(id_a)
    b = analysis_store.get(id_b)
    assert a is not None and b is not None
    assert a.extraction_provenance["observed_names"] == ["only-a"]
    assert b.extraction_provenance["observed_names"] == ["only-b"]
    assert a.analysis_evidence["analysis_id"] == id_a
    assert b.analysis_evidence["analysis_id"] == id_b
    assert a.analysis_trace["analysis_id"] == id_a
    assert b.analysis_trace["analysis_id"] == id_b


def test_concurrent_one_failing_one_succeeding_isolated(
    stored_row, stubbed_ml
) -> None:
    """One execution fails (worker rejection) while its neighbor succeeds at
    the same instant: the failure record carries its own classification, the
    success record its own evidence, nothing crossing."""
    id_a, id_b = "m15-conc-mixed-a", "m15-conc-mixed-b"
    stored_row(id_a)
    stored_row(id_b)
    jobs = {
        id_a: AnalysisJob(
            analysis_id=id_a, storage_path="/nonexistent/a.pdf",
            file_name="a.pdf", file_type="pdf", sha256="d" * 64, file_size=1,
        ),
        id_b: AnalysisJob(
            analysis_id=id_b, storage_path="/nonexistent/b.pdf",
            file_name="b.pdf", file_type="pdf", sha256="d" * 64, file_size=1,
        ),
    }
    pool = _BarrierPool(
        {
            id_a: _failed_outcome("memory"),
            id_b: _ok_outcome({"survivor": 1.0}),
        },
        barrier_parties=2,
    )
    executor = AnalysisExecutor(pool=pool)
    threads = [
        threading.Thread(
            target=lambda identity: executor._execute(
                jobs[identity], _context(identity), _queue()
            ),
            args=(identity,),
        )
        for identity in (id_a, id_b)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)
    failed = analysis_store.get(id_a)
    done = analysis_store.get(id_b)
    assert failed is not None and done is not None
    assert failed.status == AnalysisStatus.FAILED.value
    assert done.status == AnalysisStatus.COMPLETED.value
    assert done.extraction_provenance["observed_names"] == ["survivor"]
    trace = DecisionTrace.from_dict(failed.analysis_trace)
    assert trace is not None and trace.analysis_id == id_a
    error_kinds = [
        event.details.get("error_kind")
        for event in trace.events
        if event.stage.value == "analysis"
    ]
    assert "memory" in error_kinds


def test_worker_identity_binding_is_per_job_not_per_process(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A pooled worker object completes one job and is reused: after a clean
    release its identity slot is cleared, so no later execution can inherit
    a previous job's binding. Mid-job the dispatch carried the job's own id."""
    class _HeapProc:
        pid = -99

        def poll(self):
            return None

        def terminate(self):
            pass

        def kill(self):
            pass

        def wait(self, timeout=None):
            return 0

    class _RecordingStdin:
        def __init__(self):
            self.frames: list[dict] = []

        def write(self, data: bytes) -> int:
            if data.startswith(b"{"):
                self.frames.append(json.loads(data.decode("utf-8")))
            return len(data)

        def flush(self):
            pass

    worker = _Worker.__new__(_Worker)
    worker.proc = _HeapProc()
    worker.temp_dir = tmp_path / "worker-scratch"
    worker.temp_dir.mkdir()
    worker.stdin = _RecordingStdin()
    worker.pid = _HeapProc.pid
    worker.spawned_at = worker.last_used = 0.0
    worker.busy = False
    worker.analysis_id = None
    worker.deadline = None
    worker.dead_since = None
    worker.inbox = queue_module.SimpleQueue()

    pool = _PoolWithWorker(worker, "m15-workerbinding")
    outcome = pool.run_job(
        AnalysisJob(
            analysis_id="m15-workerbinding",
            storage_path="/nonexistent/x.pdf",
            file_name="x.pdf",
            file_type="pdf",
            sha256="d" * 64,
            file_size=1,
        )
    )
    assert outcome.ok is True  # the pre-loaded frame matched, so the job ran
    assert worker.stdin.frames[0]["job"]["analysis_id"] == "m15-workerbinding"
    # The per-job binding was released with the job: no cross-job memory.
    assert worker.analysis_id is None


def _PoolWithWorker(worker: _Worker, job_id: str):  # noqa: N802 - test helper factory
    """A WorkerPool whose acquire returns the given synthetic worker and
    whose inbox is pre-loaded with the matching result frame for ``job_id``
    (so ``_release`` runs its live-worker branch and clears the binding)."""
    pool = WorkerPool()
    worker.inbox.put(
        {
            "type": "result",
            "ok": True,
            "analysis_id": job_id,
            "features": {"echo": 1.0},
        }
    )
    pool._acquire = lambda timeout: worker  # synthetic worker injection
    return pool
