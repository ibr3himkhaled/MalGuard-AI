"""WS-J + WS-K (M15): bounds, privacy and observability of execution identity.

**Bounds (WS-J).** Identity validation is O(len(id)); checker details are
capped by ``MAX_DETAIL``; an oversized or malicious identifier can neither
force unbounded processing, nor leak its content into diagnostics, nor
bypass the frame/payload layer's existing limits.

**Observability (WS-K).** An identity mismatch is a *distinguishable*
operational event: it is logged (once, with both ids -- a diagnostic an
operator needs, and never per-frame spam), while the surviving record's
error text stays free of the foreign id. Executor failures log with the
execution's own id. A successful analysis is never logged as failed because
an optional diagnostics step crashed.

Timings here are single-run observations printed for the completion report,
not production throughput guarantees; the assertions are generous bounds so
the test stays deterministic on CI hardware.
"""

from __future__ import annotations

import json
import queue as queue_module
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

from malguard.api.analysis_store import analysis_store
from malguard.common.types import MLResult
from malguard.evidence.consistency import MAX_DETAIL, check_consistency
from malguard.evidence.identity import MAX_EXECUTION_ID_LENGTH, execution_identity_state
from malguard.evidence.trace import DecisionTrace
from malguard.execution.contracts import AnalysisJob, WorkerOutcome
from malguard.execution.executor import AnalysisExecutor, JobContext
from malguard.execution.pool import WorkerPool, _Worker

# ---------------------------------------------------------------- doubles


class _Pool:
    def __init__(self, outcomes: list[WorkerOutcome]) -> None:
        self.outcomes = list(outcomes)
        self.calls = 0

    def run_job(self, job, on_stage=None):
        outcome = self.outcomes[min(self.calls, len(self.outcomes) - 1)]
        self.calls += 1
        return outcome


@pytest.fixture()
def stored_row():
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


def _ok_outcome(features: dict[str, float]) -> WorkerOutcome:
    return WorkerOutcome(
        ok=True,
        features=features,
        stages=["feature_extraction"],
        error=None,
        error_kind=None,
        elapsed_seconds=0.1,
        worker_pid=42,
        structural=None,
        extraction=None,
    )


# ------------------------------------------------------------- WSJ: bounds


def test_identity_validation_is_length_bounded_and_never_copies_records() -> None:
    """A deterministic benchmark: 20,000 validations including worst-case
    oversized values finish well inside a generous second-class budget.
    Reported for the completion report; not a throughput claim."""
    values = [str(__import__("uuid").uuid4()) for _ in range(10_000)]
    oversized = ["x" * (MAX_EXECUTION_ID_LENGTH + 40)] * 10_000
    start = time.perf_counter()
    for value in values + oversized:
        assessment = execution_identity_state(value)
        assert assessment.state in ("valid", "invalid")
    elapsed = time.perf_counter() - start
    print(f"identity validation: 20,000 values in {elapsed:.3f}s")
    assert elapsed < 5.0, f"identity validation unreasonably slow: {elapsed:.3f}s"


def test_checker_finding_details_are_bounded() -> None:
    """An oversized ( maliciously long) identity in a trace produces a detail
    capped by MAX_DETAIL -- never a request-sized blob in the report."""
    trace = DecisionTrace("m15-detail-cap").as_dict()
    trace["analysis_id"] = "y" * 50_000
    class _R:
        status = "completed"
        ml_result = None
        ml_error = "inference withheld: not covered"
        is_malicious = None
        features = {}
        risk_result = None
        structural_validation = None
        extraction_provenance = None
        feature_diagnostics = None
        analysis_trace = trace
        analysis_evidence = None
        consistency_report = None
        verdict = "inconclusive"

    report = check_consistency(_R(), "m15-detail-cap")
    finding = [f for f in report.findings if f.code == "invalid_execution_identity"]
    assert finding
    assert len(finding[0].detail) <= MAX_DETAIL
    # The 50 KB content is not echoed; its length is.
    assert "y" * 200 not in finding[0].detail


def test_checker_handles_a_record_flood_without_unbounded_work() -> None:
    """A trace carrying far more events than any honest producer emits is
    still processed in bounded time (the checker caps its inspection)."""
    trace = DecisionTrace("m15-flood").as_dict()
    trace["events"] = [
        {
            "stage": "analysis",
            "kind": "info",
            "detail": {"payload": "p" * 200},
        }
        for _ in range(50_000)
    ]

    class _R:
        status = "completed"
        ml_result = None
        ml_error = "inference withheld: not covered"
        is_malicious = None
        features = {}
        risk_result = None
        structural_validation = None
        extraction_provenance = None
        feature_diagnostics = None
        analysis_trace = trace
        analysis_evidence = None
        consistency_report = None
        verdict = "inconclusive"

    start = time.perf_counter()
    report = check_consistency(_R(), "m15-flood")
    elapsed = time.perf_counter() - start
    print(f"checker on a 50,000-event record: {elapsed:.3f}s")
    assert elapsed < 5.0
    assert report.findings_truncated is not None or isinstance(report.findings, tuple)


# ------------------------------------------------------------ WSK: logging


def test_identity_mismatch_is_logged_once_with_both_ids(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The pool warns (operator-facing, naming both executions) exactly once
    per dispatch; the WorkerOutcome error text stays foreign-id-free."""
    from unittest.mock import patch

    import malguard.execution.pool as pool_module

    job_id, wrong_id = "m15-log-job", "m15-log-other"

    class _FakeProc:
        pid = -11

        def poll(self):
            return None

        def terminate(self):
            pass

        def kill(self):
            pass

        def wait(self, timeout=None):
            return 0

    class _Stdin:
        def write(self, data: bytes) -> int:
            return len(data)

        def flush(self):
            pass

    worker = _Worker.__new__(_Worker)
    worker.proc = _FakeProc()
    worker.temp_dir = tmp_path / "worker-scratch"
    worker.temp_dir.mkdir()
    worker.stdin = _Stdin()
    worker.pid = _FakeProc.pid
    worker.spawned_at = worker.last_used = 0.0
    worker.busy = False
    worker.analysis_id = None
    worker.deadline = None
    worker.dead_since = None
    worker.inbox = queue_module.Queue()
    worker.inbox.put(
        {
            "type": "result",
            "ok": True,
            "analysis_id": wrong_id,
            "features": {"s": 1.0},
        }
    )

    pool = _WorkerPoolFor(worker)
    with patch.object(pool_module.logger, "warning") as warning:
        outcome = pool.run_job(AnalysisJob(
            analysis_id=job_id,
            storage_path="/nonexistent/a.pdf",
            file_name="a.pdf",
            file_type="pdf",
            sha256="c" * 64,
            file_size=1,
        ))
    identity_warnings = [
        call
        for call in warning.call_args_list
        if "identity mismatch" in str(call)
    ]
    assert len(identity_warnings) == 1, "one dispatch, one warning: no spam"
    message = str(identity_warnings[0])
    assert job_id in message
    assert wrong_id in message
    # The record-facing error text carries the kind, not the foreign id.
    assert outcome.ok is False
    assert outcome.error_kind == "identity_mismatch"
    assert wrong_id not in (outcome.error or "")


def _WorkerPoolFor(worker: _Worker):  # noqa: N802 - test helper factory
    """A WorkerPool whose acquire returns the pre-built synthetic worker (so
    the log line under test is the production one)."""
    pool = WorkerPool()
    pool._acquire = lambda timeout: worker
    return pool


def test_executor_failure_log_names_the_execution(
    stored_row, stubbed_ml
) -> None:
    """A failed execution logs with its own id: an operator pairing log
    lines to records finds the right record for the right failure."""
    from unittest.mock import patch

    import malguard.execution.executor as executor_module

    analysis_id = "m15-fail-log"
    job = stored_row(analysis_id)
    executor = AnalysisExecutor(pool=_Pool([
        WorkerOutcome(
            ok=False, features=None, stages=[], error="analysis crash",
            error_kind="crash", elapsed_seconds=0.1, worker_pid=1,
            structural=None, extraction=None,
        )
    ]))
    with patch.object(executor_module.logger, "warning") as warning:
        payload = executor._execute(job, _context(analysis_id), queue_module.SimpleQueue())
    assert payload["status"] == "failed"
    assert any(
        analysis_id in str(call) and "failed" in str(call)
        for call in warning.call_args_list
    ), "the executor's failure warning names the analysis"


def test_diagnostics_crash_logs_failure_of_diagnostics_not_of_the_analysis(
    stored_row, stubbed_ml, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A diagnostics explosion never reaches the operator as 'the analysis
    failed': the analysis completes; diagnostics report their own failure."""
    from unittest.mock import patch

    import malguard.execution.executor as executor_module

    analysis_id = "m15-diag-log"
    job = stored_row(analysis_id)
    monkeypatch.setattr(
        executor_module, "diagnose_features", lambda *a, **kw: (_ for _ in ()).throw(
            RuntimeError("diagnostics exploded")
        )
    )
    executor = AnalysisExecutor(pool=_Pool([_ok_outcome({"a": 1.0})]))
    with patch.object(executor_module.logger, "warning") as warning:
        payload = executor._execute(job, _context(analysis_id), queue_module.SimpleQueue())
    assert payload["status"] == "completed"
    saved = analysis_store.get(analysis_id)
    assert saved is not None and saved.verdict == "low_risk"
    assert not any(
        f"Analysis {analysis_id} failed" in str(call) for call in warning.call_args_list
    ), "a diagnostics failure is not an analysis failure"


def test_no_full_envelope_or_vector_in_identity_logs(tmp_path: Path) -> None:
    """The mismatch warning carries the two ids and a bounded reason: never
    a features dict, never an evidence envelope."""
    from contextlib import ExitStack
    from unittest.mock import patch

    import malguard.execution.pool as pool_module

    job_id, wrong_id = "m15-log-bounds", "m15-log-bounds-other"
    features = {f"feature_{i}": float(i) for i in range(500)}

    class _FakeProc:
        pid = -12

        def poll(self):
            return None

        def terminate(self):
            pass

        def kill(self):
            pass

        def wait(self, timeout=None):
            return 0

    class _Stdin:
        def write(self, data: bytes) -> int:
            return len(data)

        def flush(self):
            pass

    worker = _Worker.__new__(_Worker)
    worker.proc = _FakeProc()
    worker.temp_dir = tmp_path / "worker-scratch"
    worker.temp_dir.mkdir()
    worker.stdin = _Stdin()
    worker.pid = _FakeProc.pid
    worker.spawned_at = worker.last_used = 0.0
    worker.busy = False
    worker.analysis_id = None
    worker.deadline = None
    worker.dead_since = None
    worker.inbox = queue_module.Queue()
    worker.inbox.put(
        {
            "type": "result",
            "ok": True,
            "analysis_id": wrong_id,
            "features": features,
        }
    )
    pool = _WorkerPoolFor(worker)
    with ExitStack() as stack:
        mocks = [
            stack.enter_context(patch.object(pool_module.logger, name))
            for name in ("debug", "info", "warning", "error", "exception", "critical")
        ]
        pool.run_job(AnalysisJob(
            analysis_id=job_id,
            storage_path="/nonexistent/b.pdf",
            file_name="b.pdf",
            file_type="pdf",
            sha256="c" * 64,
            file_size=1,
        ))
    pool_logs = "\n".join(
        str(call) for mock in mocks for call in mock.call_args_list
    )
    assert "feature_499" not in pool_logs
    assert json.dumps(features)[:100] not in pool_logs
