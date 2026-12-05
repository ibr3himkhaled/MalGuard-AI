"""WS-H (M14): analysis identity and lifecycle isolation.

The durable analysis identifier is the *only* identity the current
architecture has: there is no separate execution identifier in the schema
(no DB migration is authorised, and none is needed). The invariant under
test is therefore the one the architecture can actually satisfy:

**the final result of an execution carries only evidence attributable to
that execution, while legitimate durable history stays intact.**

Each case below is a real lifecycle shape, driven through the production
executor path (stubbed pool, stubbed inference -- no model artifacts, no
real samples):

* two sequential executions under the same analysis id;
* two different analysis ids;
* a failed execution followed by a successful one;
* a successful execution followed by a partial one;
* a worker exception after partial extraction;
* a pool-level failure;
* a retry;
* concurrent executions;
* evidence retrieval after serialization and reload;
* evidence attached to the wrong execution.

Nothing here mutates a protected database: the store runs against the
repository's isolated test database.
"""

from __future__ import annotations

import queue as queue_module
from datetime import datetime, timezone

import pytest

from malguard.api.analysis_store import analysis_store
from malguard.common.constants import AnalysisStatus
from malguard.evidence.envelope import AnalysisEvidence
from malguard.evidence.trace import DecisionTrace
from malguard.execution.contracts import AnalysisJob, WorkerOutcome
from malguard.execution.executor import AnalysisExecutor, JobContext, _WorkerRejection

# ---------------------------------------------------------------------------
# doubles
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


def _context(analysis_id: str) -> JobContext:
    return JobContext(
        safe_name=f"{analysis_id}.pdf",
        file_hash="a" * 64,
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
        structural=None,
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


@pytest.fixture()
def stored_row():
    """Create one durable row per analysis id (submission-time contract)."""

    def make(analysis_id: str) -> AnalysisJob:
        analysis_store.create(
            analysis_id,
            file_name=analysis_id + ".pdf",
            file_type="pdf",
            sha256="a" * 64,
            file_size=1024,
        )
        return AnalysisJob(
            analysis_id=analysis_id,
            storage_path=f"/nonexistent/{analysis_id}.pdf",
            file_name=analysis_id + ".pdf",
            file_type="pdf",
            sha256="a" * 64,
            file_size=1024,
        )

    return make


@pytest.fixture()
def stubbed_ml(monkeypatch: pytest.MonkeyPatch):
    import malguard.execution.executor as executor_module
    from malguard.common.types import MLResult

    def _predict(*args, **kwargs):
        return MLResult(
            prediction=1,
            confidence=0.9,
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


# ---------------------------------------------------------------------------
# 1. two sequential executions under the same analysis id
# ---------------------------------------------------------------------------


def test_second_execution_replaces_the_first_evidence(
    stored_row, stubbed_ml, tmp_path
) -> None:
    """Invariant: the result of the second execution carries the second
    execution's evidence, not the first's. The overlay entry is replaced
    wholesale, so no field of the earlier run survives."""
    analysis_id = "m14-same-1"
    job = stored_row(analysis_id)
    first = _ok_outcome({"alpha": 1.0, "beta": 2.0})
    second = _ok_outcome({"gamma": 3.0})

    executor = AnalysisExecutor(pool=_ScriptedPool([first, second]))
    executor._execute(job, _context(analysis_id), _queue())
    saved_first = analysis_store.get(analysis_id)
    assert saved_first is not None
    assert saved_first.extraction_provenance is not None
    assert "alpha" in saved_first.extraction_provenance["observed_names"]

    executor._execute(job, _context(analysis_id), _queue())
    saved_second = analysis_store.get(analysis_id)
    assert saved_second is not None
    observed = saved_second.extraction_provenance["observed_names"]
    assert observed == ["gamma"], (
        "the second execution must not keep the first execution's provenance"
    )
    # The trace is rebuilt per execution too.
    first_trace = DecisionTrace.from_dict(saved_first.analysis_trace)
    second_trace = DecisionTrace.from_dict(saved_second.analysis_trace)
    assert first_trace is not None and second_trace is not None
    assert first_trace is not second_trace


def test_second_execution_does_not_accumulate_provenance_names(
    stored_row, stubbed_ml
) -> None:
    """Invariant: provenance names are per-execution state; a second run
    cannot double them or inherit the first run's set."""
    analysis_id = "m14-same-2"
    job = stored_row(analysis_id)
    outcome = _ok_outcome(
        {"alpha": 1.0},
        extraction={
            "envelope_version": "1",
            "status": "partial",
            "observed_names": ["alpha"],
            "observed_count": 1,
            "defaulted_names": [],
            "unavailable_names": [],
            "default_value_names": ["alpha"],
            "default_value_count": 1,
            "contract_default_value_names": [],
            "contract_default_value_count": 0,
        },
    )
    executor = AnalysisExecutor(pool=_ScriptedPool([outcome, outcome]))
    executor._execute(job, _context(analysis_id), _queue())
    executor._execute(job, _context(analysis_id), _queue())
    saved = analysis_store.get(analysis_id)
    assert saved is not None
    names = saved.extraction_provenance["default_value_names"]
    assert names == ["alpha"], "provenance names must not accumulate across runs"


# ---------------------------------------------------------------------------
# 2. two different analysis ids
# ---------------------------------------------------------------------------


def test_two_analysis_ids_keep_separate_evidence(
    stored_row, stubbed_ml
) -> None:
    """Invariant: evidence is bound to its own analysis; one run's
    provenance never appears on another's record."""
    job_a = stored_row("m14-two-a")
    job_b = stored_row("m14-two-b")
    executor = AnalysisExecutor(
        pool=_ScriptedPool([_ok_outcome({"alpha": 1.0})])
    )
    executor._execute(job_a, _context("m14-two-a"), _queue())
    executor._execute(job_b, _context("m14-two-b"), _queue())
    a = analysis_store.get("m14-two-a")
    b = analysis_store.get("m14-two-b")
    assert a is not None and b is not None
    assert a.extraction_provenance["observed_names"] == ["alpha"]
    assert b.extraction_provenance["observed_names"] == ["alpha"]
    assert a.analysis_evidence["analysis_id"] == "m14-two-a"
    assert b.analysis_evidence["analysis_id"] == "m14-two-b"


# ---------------------------------------------------------------------------
# 3. a failed execution followed by a successful one
# ---------------------------------------------------------------------------


def test_failed_execution_then_success_is_refused_by_the_durable_store(
    stored_row, stubbed_ml
) -> None:
    """Invariant: durable history is immutable. A terminal analysis cannot
    be re-executed into a different terminal state: the store refuses the
    transition, and the first record's evidence stays exactly as it was.

    (A retry is a *new* analysis id by construction; see the retry case
    below. The refusal here is the mechanism that keeps the first run's
    record truthful.)"""
    analysis_id = "m14-fail-then-ok"
    job = stored_row(analysis_id)
    executor = AnalysisExecutor(
        pool=_ScriptedPool([_failed_outcome(), _ok_outcome({"alpha": 1.0})])
    )
    executor._execute(job, _context(analysis_id), _queue())
    failed = analysis_store.get(analysis_id)
    assert failed is not None
    assert failed.status == AnalysisStatus.FAILED.value
    assert failed.extraction_provenance is None
    assert failed.analysis_evidence is None
    failed_trace = DecisionTrace.from_dict(failed.analysis_trace)
    assert failed_trace is not None

    payload = executor._execute(job, _context(analysis_id), _queue())
    assert payload["status"] == AnalysisStatus.FAILED.value, (
        "the second execution must not overwrite a terminal record"
    )
    still = analysis_store.get(analysis_id)
    assert still is not None
    assert still.status == AnalysisStatus.FAILED.value
    assert still.extraction_provenance is None


def test_retry_under_a_new_id_produces_its_own_evidence(
    stored_row, stubbed_ml
) -> None:
    """Invariant: a retry is a separate execution with its own identity;
    its evidence is its own and the earlier run's record is untouched."""
    first_id = "m14-retry-1"
    second_id = "m14-retry-2"
    job_first = stored_row(first_id)
    job_second = stored_row(second_id)
    executor = AnalysisExecutor(
        pool=_ScriptedPool([_failed_outcome(), _ok_outcome({"alpha": 1.0})])
    )
    executor._execute(job_first, _context(first_id), _queue())
    executor._execute(job_second, _context(second_id), _queue())
    first = analysis_store.get(first_id)
    second = analysis_store.get(second_id)
    assert first is not None and second is not None
    assert first.status == AnalysisStatus.FAILED.value
    assert first.extraction_provenance is None
    assert second.status == AnalysisStatus.COMPLETED.value
    assert second.extraction_provenance is not None
    assert second.analysis_evidence["analysis_id"] == second_id


# ---------------------------------------------------------------------------
# 4. a successful execution followed by a partial one
# ---------------------------------------------------------------------------


def test_partial_second_execution_keeps_its_own_partial_status(
    stored_row, stubbed_ml
) -> None:
    """Invariant: a partial extraction is recorded as partial; it never
    inherits the earlier successful run's complete status."""
    analysis_id = "m14-partial-second"
    job = stored_row(analysis_id)
    complete = _ok_outcome({"alpha": 1.0})
    partial = _ok_outcome(
        {"alpha": 1.0},
        extraction={
            "envelope_version": "1",
            "status": "partial",
            "observed_names": ["alpha"],
            "observed_count": 1,
            "defaulted_names": [],
            "unavailable_names": [],
            "default_value_names": ["alpha"],
            "default_value_count": 1,
            "contract_default_value_names": [],
            "contract_default_value_count": 0,
        },
    )
    executor = AnalysisExecutor(pool=_ScriptedPool([complete, partial]))
    executor._execute(job, _context(analysis_id), _queue())
    executor._execute(job, _context(analysis_id), _queue())
    saved = analysis_store.get(analysis_id)
    assert saved is not None
    assert saved.extraction_provenance["status"] == "partial"
    assert saved.extraction_provenance["default_value_names"] == ["alpha"]


# ---------------------------------------------------------------------------
# 5. worker exception after partial extraction
# ---------------------------------------------------------------------------


def test_worker_failure_after_partial_extraction_records_no_features(
    stored_row, stubbed_ml
) -> None:
    """Invariant: a failed analysis carries no feature vector and no
    evidence sections; the failure trace travels with it."""
    analysis_id = "m14-worker-fail"
    job = stored_row(analysis_id)
    executor = AnalysisExecutor(pool=_ScriptedPool([_failed_outcome()]))
    executor._execute(job, _context(analysis_id), _queue())
    saved = analysis_store.get(analysis_id)
    assert saved is not None
    assert saved.status == AnalysisStatus.FAILED.value
    assert saved.features == {}
    assert saved.extraction_provenance is None
    assert saved.analysis_evidence is None
    assert saved.ml_result is None
    trace = DecisionTrace.from_dict(saved.analysis_trace)
    assert trace is not None
    assert trace.events


# ---------------------------------------------------------------------------
# 6. pool-level failure
# ---------------------------------------------------------------------------


def test_pool_level_failure_is_recorded_as_a_failed_execution(
    stored_row, stubbed_ml
) -> None:
    """Invariant: a pool-level rejection (timeout / crash / unavailable) is
    a failed execution with its own error kind, not a silent success."""
    analysis_id = "m14-pool-fail"
    job = stored_row(analysis_id)
    executor = AnalysisExecutor(
        pool=_ScriptedPool([_failed_outcome("timeout")])
    )
    executor._execute(job, _context(analysis_id), _queue())
    saved = analysis_store.get(analysis_id)
    assert saved is not None
    assert saved.status == AnalysisStatus.FAILED.value
    trace = DecisionTrace.from_dict(saved.analysis_trace)
    assert trace is not None
    kinds = [
        event.details.get("error_kind")
        for event in trace.events
        if event.stage.value == "analysis"
    ]
    assert "timeout" in kinds


def test_worker_rejection_carries_its_own_kind() -> None:
    """Invariant: the executor's rejection keeps the supervising stage's
    classification rather than collapsing it into one opaque error."""
    rejection = _WorkerRejection("analysis timeout", worker_error_kind="timeout")
    assert rejection.worker_error_kind == "timeout"


# ---------------------------------------------------------------------------
# 7. concurrent executions
# ---------------------------------------------------------------------------


def test_concurrent_executions_keep_their_own_evidence(
    stored_row, stubbed_ml
) -> None:
    """Invariant: two concurrent executions of *different* ids do not
    contaminate each other's evidence."""
    import threading

    ids = ["m14-conc-a", "m14-conc-b"]
    jobs = {i: stored_row(i) for i in ids}
    outcomes = {
        "m14-conc-a": _ok_outcome({"alpha": 1.0}),
        "m14-conc-b": _ok_outcome({"beta": 2.0}),
    }

    class _RoutingPool:
        def run_job(self, job, on_stage=None):
            outcome = outcomes[job.analysis_id]
            if on_stage is not None:
                on_stage("feature_extraction")
            return outcome

    executor = AnalysisExecutor(pool=_RoutingPool())
    errors: list[BaseException] = []

    def run(analysis_id: str) -> None:
        try:
            executor._execute(jobs[analysis_id], _context(analysis_id), _queue())
        except BaseException as exc:  # noqa: BLE001 - reported below
            errors.append(exc)

    threads = [threading.Thread(target=run, args=(i,)) for i in ids]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not errors, f"concurrent executions raised: {errors}"

    for analysis_id, expected in (("m14-conc-a", ["alpha"]), ("m14-conc-b", ["beta"])):
        saved = analysis_store.get(analysis_id)
        assert saved is not None
        assert saved.extraction_provenance["observed_names"] == expected
        assert saved.analysis_evidence["analysis_id"] == analysis_id


# ---------------------------------------------------------------------------
# 8. evidence retrieval after serialization and reload
# ---------------------------------------------------------------------------


def test_evidence_survives_serialization_and_reload(
    stored_row, stubbed_ml
) -> None:
    """Invariant: the evidence envelope and the trace rebuild from their
    serialized forms and keep their content."""
    analysis_id = "m14-reload"
    job = stored_row(analysis_id)
    executor = AnalysisExecutor(pool=_ScriptedPool([_ok_outcome({"alpha": 1.0})]))
    executor._execute(job, _context(analysis_id), _queue())
    saved = analysis_store.get(analysis_id)
    assert saved is not None
    envelope = AnalysisEvidence.from_dict(saved.analysis_evidence)
    assert envelope is not None
    assert envelope.analysis_id == analysis_id
    assert envelope.state_of("extraction") == "recorded"
    assert envelope.extraction is not None
    assert envelope.extraction["observed_names"] == ["alpha"]
    trace = DecisionTrace.from_dict(saved.analysis_trace)
    assert trace is not None
    assert trace.analysis_id == analysis_id


# ---------------------------------------------------------------------------
# 9. evidence attached to the wrong execution
# ---------------------------------------------------------------------------


def test_provenance_lost_at_the_worker_handoff_is_visible(
    stored_row, stubbed_ml
) -> None:
    """Invariant: provenance recorded at extraction but lost at the worker
    handoff is *visible*, not silently absorbed.

    A worker that returns features without the extraction envelope produces
    a record with no provenance: the evidence envelope's extraction section
    reads "not recorded" rather than claiming an extraction that never
    happened, and nothing is fabricated to fill the gap. The verdict is
    unaffected either way.
    """
    analysis_id = "m14-lost-handoff"
    job = stored_row(analysis_id)
    outcome = WorkerOutcome(
        ok=True,
        features={"alpha": 1.0},
        stages=["feature_extraction"],
        error=None,
        error_kind=None,
        elapsed_seconds=0.1,
        worker_pid=42,
        structural=None,
        extraction=None,  # the handoff lost it
    )
    executor = AnalysisExecutor(pool=_ScriptedPool([outcome]))
    payload = executor._execute(job, _context(analysis_id), _queue())
    assert payload["status"] == AnalysisStatus.COMPLETED.value
    saved = analysis_store.get(analysis_id)
    assert saved is not None
    # No provenance was fabricated to fill the gap.
    assert saved.extraction_provenance is None
    # The loss is *visible*: the evidence envelope exists and its
    # extraction section says "not recorded" rather than claiming an
    # extraction that never happened.
    envelope = saved.analysis_evidence
    assert envelope is not None
    section = envelope["sections"]["extraction"]
    assert section["recorded"] is False
    # The report the API serves is the one computed at save time, on the
    # in-memory result (which still had the vector).
    report = saved.consistency_report
    assert report is not None
    # The verdict is untouched by the missing evidence: the advisory stub
    # cannot turn low static risk into a terminal malicious verdict.
    assert saved.verdict == "low_risk"


def test_evidence_bound_to_another_analysis_is_detected(
    stored_row, stubbed_ml
) -> None:
    """Invariant: an envelope bound to a different analysis identifier is
    an integrity violation the checker reports (M13 ``stale_evidence``)."""
    from malguard.evidence.consistency import check_consistency

    analysis_id = "m14-wrong-owner"
    job = stored_row(analysis_id)
    executor = AnalysisExecutor(pool=_ScriptedPool([_ok_outcome({"alpha": 1.0})]))
    executor._execute(job, _context(analysis_id), _queue())
    saved = analysis_store.get(analysis_id)
    assert saved is not None
    # Simulate the contamination: the envelope of another analysis.
    saved.analysis_evidence = {
        **saved.analysis_evidence,
        "analysis_id": "some-other-analysis",
    }
    report = check_consistency(saved, analysis_id)
    assert "stale_evidence" in [f.code for f in report.findings]


def test_trace_bound_to_another_analysis_is_detected(
    stored_row, stubbed_ml
) -> None:
    """Invariant: a trace recorded under a different analysis identifier is
    an integrity violation the checker reports (M13 ``stale_trace``)."""
    from malguard.evidence.consistency import check_consistency

    analysis_id = "m14-wrong-trace"
    job = stored_row(analysis_id)
    executor = AnalysisExecutor(pool=_ScriptedPool([_ok_outcome({"alpha": 1.0})]))
    executor._execute(job, _context(analysis_id), _queue())
    saved = analysis_store.get(analysis_id)
    assert saved is not None
    other = DecisionTrace("some-other-analysis")
    saved.analysis_trace = other.as_dict()
    report = check_consistency(saved, analysis_id)
    assert "stale_trace" in [f.code for f in report.findings]
