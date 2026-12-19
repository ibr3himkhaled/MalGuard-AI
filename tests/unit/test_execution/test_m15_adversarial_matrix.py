"""WS-L (M15): the 25+-scenario adversarial matrix for execution identity.

Every scenario is an attempt to *break* the identity model or to make the
pipeline silently misattribute, reuse or fabricate an execution's evidence.
Each test here exercises the real code path (dispatch deserialization, the
pool's echo contract, the consistency checker, the durable store, the API
surface) -- none of them stubs the invariant away -- and asserts the
identity invariant, not merely a look-alike signal.

Scenario map (also the module's reading order):

  01 oversized identity at dispatch deserialization ......... refused (WS-B)
  02 wrong-type identity at dispatch deserialization ........ refused (WS-B)
  03 empty identity at dispatch deserialization ............. refused (WS-B)
  04 control-character identity at dispatch ................. refused (WS-B)
  05 worker echoes a different execution .................... identity_mismatch,
       foreign id never echoed to the record (WS-B)
  06 pre-M15 worker without an echo ......................... legacy-compatible
  07 trace names another execution vs reference ............. stale_trace (WS-E)
  08 envelope names another execution vs reference .......... stale_evidence (WS-E)
  09 malformed identity inside a record ..................... invalid_execution_
       identity, detail bounded, no value echo (WS-A/E)
  10 current-format record without an identity .............. missing_required_
       execution_identity violation (WS-E)
  11 legacy record (neither version nor identity) ........... legacy warning only
  12 trace vs envelope disagree (both foreign) .............. stale_trace +
       stale_evidence + execution_identity_mismatch co-fire
  13 both records carry the SAME foreign id ................. stale findings
       fire, sibling mismatch does not (sibling agreement)
  14 wrong-type identity in a serialized trace .............. from_dict refuses;
       trace honestly absent, nothing fabricated (WS-G)
  15 full honest execution binds every record to its id ..... no violations (WS-C)
  16 second attempt on a completed execution ................ refused overwrite,
       record keeps the completed execution (WS-D)
  17 retry under a NEW identity ............................. two records, no
       cross-binding (WS-D)
  18 retrieval is key-scoped ................................ foreign keys find
       nothing (WS-D)
  19 two submitters race one identity ....................... second create
       refused (WS-F)
  20 two executions overlap at a barrier, distinct ids ...... per-record binding
       holds (WS-F)
  21 dispatch payload JSON round trip ....................... identity intact
       byte-for-byte (WS-G)
  22 store -> read-back -> API response chain ............... one id everywhere;
       foreign lookup is a miss, not a neighbor (WS-G)
  23 dashboard with a legacy-identity record ................ renders honestly,
       verdict unchanged (WS-L route probe)
  24 repeated schema initialisation ......................... idempotent; no
       migration was created for identity (Path 2) (WS-D/I)
  25 migration head is unchanged by M15 ..................... M15 itself added no
       migration; head is the current chain end
  26 declared-disposable run refuses the production target .. in-process mirror
       of the integration guard (WS-I)

No scenario writes to the protected production database; the per-test
isolation machinery points every write at a temporary database.
"""

from __future__ import annotations

import json
import queue as queue_module
import threading
from datetime import datetime, timezone
from pathlib import Path

import pytest

from config.database import (  # noqa: E402  (repo-root import, repo convention)
    UnsafeDatabaseTargetError,
    require_disposable,
    resolve_database,
)
from malguard.api.analysis_store import analysis_store
from malguard.api.presentation import build_analysis_response
from malguard.common.types import AnalysisResult, MLResult, RiskResult
from malguard.evidence.consistency import check_consistency
from malguard.evidence.envelope import AnalysisEvidence
from malguard.evidence.identity import MAX_EXECUTION_ID_LENGTH, execution_identity_state
from malguard.evidence.trace import DecisionTrace
from malguard.execution.contracts import AnalysisJob, WorkerOutcome
from malguard.execution.executor import AnalysisExecutor, JobContext
from malguard.execution.pool import WorkerPool, _Worker

# ---------------------------------------------------------------------------
# doubles (self-contained on purpose: each M15 file proves the shapes it uses)
# ---------------------------------------------------------------------------


class _ScriptedPool:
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


def _record(analysis_id: str, **observability) -> AnalysisResult:
    """A completed result with honest baseline fields."""
    return AnalysisResult(
        file_name=f"{analysis_id}.pdf",
        file_type="pdf",
        sha256="b" * 64,
        file_size=1024,
        is_malicious=False,
        ml_result=MLResult(
            prediction=0,
            confidence=0.5,
            model_name="universal_rf",
            model_version="1",
            feature_importance={},
            feature_importance_kind="none",
            feature_importance_scope="global",
            feature_schema_id="test-schema",
            schema_id="test-contract",
        ),
        risk_result=RiskResult(score=0.0, level="inconclusive"),
        explanation="",
        features={},
        started_at=None,  # type: ignore[arg-type]
        completed_at=None,
        status="completed",
        **observability,
    )


def _codes(result, ref: str | None) -> list[str]:
    return [f.code for f in check_consistency(result, ref).findings]


def _identity_report_codes(result, ref: str | None) -> list[str]:
    identity_codes = {
        "execution_identity_mismatch",
        "invalid_execution_identity",
        "missing_required_execution_identity",
        "legacy_identity_unavailable",
        "stale_trace",
        "stale_evidence",
    }
    return [c for c in _codes(result, ref) if c in identity_codes]


# ---------------------------------------------------------------------------
# 01-04: dispatch deserialization refuses malformed identities (real from_payload)
# ---------------------------------------------------------------------------


def _dispatch_payload(analysis_id: object) -> dict:
    return {
        "analysis_id": analysis_id,
        "storage_path": "/nonexistent/x.pdf",
        "file_name": "x.pdf",
        "file_type": "pdf",
        "sha256": "c" * 64,
        "file_size": 1,
    }


def test_matrix_01_oversized_identity_refused_at_dispatch() -> None:
    with pytest.raises(ValueError, match="malformed"):
        AnalysisJob.from_payload(
            _dispatch_payload("z" * (MAX_EXECUTION_ID_LENGTH + 1))
        )


def test_matrix_02_wrong_type_identity_refused_at_dispatch() -> None:
    with pytest.raises((ValueError, TypeError)):
        AnalysisJob.from_payload(_dispatch_payload(424242))


def test_matrix_03_empty_identity_refused_at_dispatch() -> None:
    with pytest.raises(ValueError, match="malformed"):
        AnalysisJob.from_payload(_dispatch_payload(""))


def test_matrix_04_control_character_identity_refused() -> None:
    assessment = execution_identity_state("m15\tmatrix")
    assert assessment.state == "invalid"
    with pytest.raises(ValueError, match="malformed"):
        AnalysisJob.from_payload(_dispatch_payload("m15\tmatrix"))


# ---------------------------------------------------------------------------
# 05-06: the pool's echo contract (synthetic worker, real pool dispatch path)
# ---------------------------------------------------------------------------


class _FakeProc:
    pid = -33

    def __init__(self) -> None:
        self.terminated = False

    def poll(self):
        return None

    def terminate(self):
        self.terminated = True

    def kill(self):
        self.terminated = True

    def wait(self, timeout=None):
        return 0


class _RecordingStdin:
    """Accepts 4-byte length headers + JSON bodies like the pipe layer."""

    def __init__(self) -> None:
        self.frames: list[dict] = []

    def write(self, data: bytes) -> int:
        if data.startswith(b"{"):
            self.frames.append(json.loads(data.decode("utf-8")))
        return len(data)

    def flush(self):
        pass


def _worker_with_result(frame: dict, temp_dir: Path) -> _Worker:
    worker = _Worker.__new__(_Worker)
    worker.proc = _FakeProc()
    worker.temp_dir = temp_dir / "worker-scratch"
    worker.temp_dir.mkdir()
    worker.stdin = _RecordingStdin()
    worker.pid = _FakeProc.pid
    worker.spawned_at = worker.last_used = 0.0
    worker.busy = False
    worker.analysis_id = None
    worker.deadline = None
    worker.dead_since = None
    worker.inbox = queue_module.Queue()
    worker.inbox.put(frame)
    return worker


def _pool_holding(worker: _Worker) -> WorkerPool:
    pool = WorkerPool()
    pool._acquire = lambda timeout: worker
    return pool


def _job_for(analysis_id: str) -> AnalysisJob:
    return AnalysisJob(
        analysis_id=analysis_id,
        storage_path="/nonexistent/m.pdf",
        file_name="m.pdf",
        file_type="pdf",
        sha256="c" * 64,
        file_size=1,
    )


def test_matrix_05_foreign_echo_is_identity_mismatch_without_value_echo(tmp_path: Path) -> None:
    foreign = "m15-matrix-foreign"
    worker = _worker_with_result(
        {"type": "result", "ok": True, "analysis_id": foreign, "features": {"f": 1.0}},
        tmp_path,
    )
    pool = _pool_holding(worker)
    outcome = pool.run_job(_job_for("m15-matrix-job"))
    assert outcome.ok is False
    assert outcome.error_kind == "identity_mismatch"
    assert foreign not in (outcome.error or "")
    # the worker is terminated so it can never answer another execution
    assert worker.proc.terminated is True


def test_matrix_06_legacy_worker_without_echo_is_accepted(tmp_path: Path) -> None:
    pool = _pool_holding(
        _worker_with_result({"type": "result", "ok": True, "features": {"f": 1.0}}, tmp_path)
    )
    outcome = pool.run_job(_job_for("m15-matrix-legacy-worker"))
    assert outcome.ok is True, outcome.error


# ---------------------------------------------------------------------------
# 07-13: the consistency checker's identity findings (real checker)
# ---------------------------------------------------------------------------


def test_matrix_07_trace_named_for_another_execution_is_stale() -> None:
    result = _record(
        "m15-ref-1", analysis_trace=DecisionTrace("m15-ref-other").as_dict()
    )
    codes = _identity_report_codes(result, "m15-ref-1")
    assert codes == ["stale_trace"]


def test_matrix_08_envelope_named_for_another_execution_is_stale_evidence() -> None:
    envelope = AnalysisEvidence(
        "m15-ref-other", extraction={"observed_names": ["a"], "observed_count": 1}
    )
    result = _record("m15-ref-1", analysis_evidence=envelope.as_dict())
    codes = _identity_report_codes(result, "m15-ref-1")
    assert codes == ["stale_evidence"]


def test_matrix_09_malformed_identity_is_reported_bounded_without_echo() -> None:
    trace = DecisionTrace("m15-shape-ok").as_dict()
    trace["analysis_id"] = "\x07" * (MAX_EXECUTION_ID_LENGTH + 10)
    report = check_consistency(_record("m15-shape-ok", analysis_trace=trace), "m15-shape-ok")
    finding = [f for f in report.findings if f.code == "invalid_execution_identity"]
    assert finding and finding[0].severity == "violation"
    assert "\x07\x07" not in finding[0].detail, "the value is never echoed"
    assert report.checked_at_stage_state["trace_identity_state"] == "invalid"


def test_matrix_10_version_declared_but_identity_missing_is_a_violation() -> None:
    trace = DecisionTrace("m15-shape-ok").as_dict()
    trace.pop("analysis_id")
    result = _record("m15-shape-ok", analysis_trace=trace)
    codes = _identity_report_codes(result, "m15-shape-ok")
    assert codes == ["missing_required_execution_identity"]


def test_matrix_11_fully_legacy_record_is_warning_only() -> None:
    trace = {"truncated": False, "events": []}
    envelope = {"generated": "pre-M15"}
    result = _record("m15-legacy", analysis_trace=trace, analysis_evidence=envelope)
    codes = _identity_report_codes(result, "m15-legacy")
    assert codes.count("legacy_identity_unavailable") == 2
    for violation in (
        "missing_required_execution_identity",
        "invalid_execution_identity",
        "execution_identity_mismatch",
    ):
        assert violation not in codes


def test_matrix_12_disagreeing_foreign_siblings_fire_stale_and_mismatch() -> None:
    envelope = AnalysisEvidence(
        "m15-env-foreign", extraction={"observed_names": ["a"], "observed_count": 1}
    )
    result = _record(
        "m15-ref-1",
        analysis_trace=DecisionTrace("m15-trace-foreign").as_dict(),
        analysis_evidence=envelope.as_dict(),
    )
    codes = _identity_report_codes(result, "m15-ref-1")
    assert "execution_identity_mismatch" in codes
    assert "stale_trace" in codes
    assert "stale_evidence" in codes


def test_matrix_13_same_foreign_id_in_both_records_has_no_sibling_mismatch() -> None:
    envelope = AnalysisEvidence(
        "m15-same-foreign", extraction={"observed_names": ["a"], "observed_count": 1}
    )
    result = _record(
        "m15-ref-1",
        analysis_trace=DecisionTrace("m15-same-foreign").as_dict(),
        analysis_evidence=envelope.as_dict(),
    )
    codes = _codes(result, "m15-ref-1")
    assert "execution_identity_mismatch" not in codes
    assert "stale_trace" in codes and "stale_evidence" in codes


# ---------------------------------------------------------------------------
# 14: a corrupted identity in a serialized trace cannot become an identity
# ---------------------------------------------------------------------------


def test_matrix_14_wrong_type_in_serialized_trace_is_refused_not_coerced() -> None:
    trace = DecisionTrace("m15-ref-1").as_dict()
    trace["analysis_id"] = 98765
    assert DecisionTrace.from_dict(trace) is None


# ---------------------------------------------------------------------------
# 15-20: execution/persistence binding (real executor + real durable store)
# ---------------------------------------------------------------------------


def test_matrix_15_honest_execution_binds_every_record_to_its_id(
    stored_row, stubbed_ml
) -> None:
    analysis_id = "m15-matrix-honest"
    job = stored_row(analysis_id)
    executor = AnalysisExecutor(pool=_ScriptedPool([_ok_outcome({"a": 1.0})]))
    payload = executor._execute(job, _context(analysis_id), _queue())
    assert payload["status"] == "completed"
    saved = analysis_store.get(analysis_id)
    assert saved is not None
    assert saved.analysis_trace["analysis_id"] == analysis_id
    assert saved.analysis_evidence["analysis_id"] == analysis_id
    codes = _identity_report_codes(saved, analysis_id)
    assert [c for c in codes if c != "legacy_identity_unavailable"] == []


def test_matrix_16_second_attempt_cannot_overwrite_a_completed_record(
    stored_row, stubbed_ml
) -> None:
    analysis_id = "m15-matrix-immut"
    job = stored_row(analysis_id)
    executor = AnalysisExecutor(
        pool=_ScriptedPool([_ok_outcome({"a": 1.0}), _failed_outcome()])
    )
    executor._execute(job, _context(analysis_id), _queue())
    payload = executor._execute(job, _context(analysis_id), _queue())
    assert payload["status"] == "failed"
    saved = analysis_store.get(analysis_id)
    assert saved is not None
    # the completed execution's records survived, still carrying its id
    assert saved.analysis_trace["analysis_id"] == analysis_id
    assert saved.analysis_evidence["analysis_id"] == analysis_id


def test_matrix_17_retry_goes_to_a_new_record_not_the_old_one(
    stored_row, stubbed_ml
) -> None:
    failed_id, retry_id = "m15-matrix-fail", "m15-matrix-retry"
    executor = AnalysisExecutor(pool=_ScriptedPool([_failed_outcome()]))
    executor._execute(stored_row(failed_id), _context(failed_id), _queue())
    executor_retry = AnalysisExecutor(pool=_ScriptedPool([_ok_outcome({"r": 1.0})]))
    retry_row = stored_row(retry_id)
    payload = executor_retry._execute(retry_row, _context(retry_id), _queue())
    assert payload["status"] == "completed"
    failed = analysis_store.get(failed_id)
    retried = analysis_store.get(retry_id)
    assert failed is not None and failed.status == "failed"
    # the failed record keeps its own id and never gained the retry's evidence
    assert failed.analysis_trace["analysis_id"] == failed_id
    assert failed.analysis_evidence is None
    assert retried.analysis_trace["analysis_id"] == retry_id
    assert retried.analysis_trace["analysis_id"] != failed_id


def test_matrix_18_retrieval_never_leaks_a_neighbor_execution(
    stored_row, stubbed_ml
) -> None:
    analysis_id, probe = "m15-matrix-scoped", "m15-matrix-foreign-key"
    executor = AnalysisExecutor(pool=_ScriptedPool([_ok_outcome({"s": 1.0})]))
    executor._execute(stored_row(analysis_id), _context(analysis_id), _queue())
    assert analysis_store.get(probe) is None


def test_matrix_19_two_submitters_racing_one_identity_second_is_refused() -> None:
    identity = "m15-matrix-race"
    results: list[str] = []
    gate = threading.Event()

    def first() -> None:
        analysis_store.create(
            identity, file_name="first.pdf", file_type="pdf",
            sha256="d" * 64, file_size=1,
        )
        results.append("first")
        gate.set()

    def second() -> None:
        gate.wait(timeout=5)
        try:
            analysis_store.create(
                identity, file_name="second.pdf", file_type="pdf",
                sha256="d" * 64, file_size=1,
            )
            results.append("second")
        except ValueError:
            results.append("refused")

    threads = [threading.Thread(target=first), threading.Thread(target=second)]
    threads[0].start()
    threads[1].start()
    threads[0].join(timeout=5)
    threads[1].join(timeout=5)
    assert results == ["first", "refused"]
    assert analysis_store.get(identity) is not None


def test_matrix_20_overlapping_distinct_executions_stay_bound_to_their_ids(
    stored_row, stubbed_ml
) -> None:
    id_a, id_b = "m15-matrix-bara", "m15-matrix-barb"
    jobs = {i: stored_row(i) for i in (id_a, id_b)}
    pool = _BarrierPool(
        {id_a: _ok_outcome({"a": 1.0}), id_b: _ok_outcome({"b": 1.0})},
        barrier_parties=2,
    )
    executor = AnalysisExecutor(pool=pool)
    payloads: dict[str, dict] = {}

    def run(target: str) -> None:
        payloads[target] = executor._execute(
            jobs[target], _context(target), _queue()
        )

    threads = [threading.Thread(target=run, args=(i,)) for i in (id_a, id_b)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)
    assert set(pool.reached) == {id_a, id_b}  # both executions met the barrier
    assert payloads[id_a]["status"] == "completed"
    assert payloads[id_b]["status"] == "completed"
    for target in (id_a, id_b):
        saved = analysis_store.get(target)
        assert saved is not None
        assert saved.analysis_trace["analysis_id"] == target
        assert saved.analysis_evidence["analysis_id"] == target
        assert saved.extraction_provenance["observed_names"] == [
            "a" if target == id_a else "b"
        ]


# ---------------------------------------------------------------------------
# 21-22: serialization and API chain (WS-G condensed)
# ---------------------------------------------------------------------------


def test_matrix_21_dispatch_payload_round_trip_keeps_the_identity() -> None:
    job = _job_for("m15-matrix-payload")
    payload = json.loads(json.dumps(job.to_payload()))
    rebuilt = AnalysisJob.from_payload(payload)
    assert rebuilt.analysis_id == "m15-matrix-payload"
    assert rebuilt.to_payload() == job.to_payload()


def test_matrix_22_store_readback_and_response_carry_one_id() -> None:
    analysis_id = "m15-matrix-chain"
    analysis_store.create(
        analysis_id, file_name=f"{analysis_id}.pdf", file_type="pdf",
        sha256="b" * 64, file_size=1024,
    )
    analysis_store.save(
        analysis_id, _record(analysis_id, analysis_trace=DecisionTrace(analysis_id).as_dict())
    )
    rebuilt = analysis_store.get(analysis_id)
    assert rebuilt is not None
    assert rebuilt.analysis_trace["analysis_id"] == analysis_id
    response = build_analysis_response(analysis_id, rebuilt)
    assert response.analysis_id == analysis_id
    assert analysis_store.get("m15-matrix-chain-x") is None


# ---------------------------------------------------------------------------
# 23: route-level probe -- dashboard with a legacy-identity record
# ---------------------------------------------------------------------------


def test_matrix_23_dashboard_renders_a_legacy_identity_record(client) -> None:
    analysis_id = "m15-matrix-legacy-route"
    analysis_store.create(
        analysis_id, file_name=f"{analysis_id}.pdf", file_type="pdf",
        sha256="b" * 64, file_size=1024,
    )
    result = _record(
        analysis_id,
        analysis_trace={"truncated": False, "events": []},
        analysis_evidence={"generated": "pre-M15"},
    )
    analysis_store.save(
        analysis_id,
        _record(
            analysis_id,
            analysis_trace={"truncated": False, "events": []},
            analysis_evidence={"generated": "pre-M15"},
            consistency_report=check_consistency(result, analysis_id).as_dict(),
        ),
    )
    # The console reads the analysis workspace projection; the page itself is
    # the SPA shell now, so the observation code is asserted where it lives.
    response = client.get(f"/api/v1/ui/analysis/{analysis_id}")
    assert response.status_code == 200, response.text[:400]
    body = response.text
    assert "analysis" in body.lower()
    # the legacy warning is surfaced as its own observation code
    assert "legacy_identity_unavailable" in body


# ---------------------------------------------------------------------------
# 24-25: persistence design is Path-2 (no migration), pinned against drift
# ---------------------------------------------------------------------------


def test_matrix_24_repeated_schema_initialisation_is_idempotent(tmp_path: Path) -> None:
    from malguard.db.bootstrap import create_schema_if_absent
    from malguard.db.session import effective_url, use_database

    url = f"sqlite:///{(tmp_path / 'm15-matrix-init.db').as_posix()}"
    previous = effective_url()
    use_database(url)
    try:
        assert create_schema_if_absent() == "created"
        assert create_schema_if_absent() == "existing"
    finally:
        use_database(previous)


def test_matrix_25_m15_created_no_migration() -> None:
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    from malguard.db import bootstrap

    head = ScriptDirectory.from_config(
        Config(str(Path(bootstrap.__file__).parents[2] / "alembic.ini"))
    ).get_current_head()
    # M15 itself added no revision (Path 2); later reviewed migrations
    # (durable SI evidence, observability, the verdict-basis column) moved the
    # head past it. Updating this line is the review: a migration that adds a
    # revision must be read before it is accepted.
    assert head == "vb1s2b3s4i5s6v7b8", "unreviewed schema head change"


# ---------------------------------------------------------------------------
# 26: the declared-disposable guard refuses the production target (in-process)
# ---------------------------------------------------------------------------


def test_matrix_26_declared_disposable_run_refuses_the_production_target() -> None:
    resolved = resolve_database(
        environ={"MALGUARD_DATABASE_URL": "sqlite:///./data/malguard.db"}
    )
    with pytest.raises(UnsafeDatabaseTargetError):
        require_disposable(
            resolved, purpose="benchmark", environ={"MALGUARD_REQUIRE_DISPOSABLE_DB": "1"}
        )
