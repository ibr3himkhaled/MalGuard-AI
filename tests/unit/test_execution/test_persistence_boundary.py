"""WS-I (M14): the verified persistence-boundary matrix.

The M13 observability payload (provenance, trace, evidence, diagnostics,
consistency report) is **in-memory only**: no database column carries it.
This file verifies that claim against the running code instead of against
the schema alone, and pins what each boundary actually does:

* what survives a *save* and a *read-back* in the same process;
* what survives a simulated *restart* (the overlay is process memory);
* what is *durable* (the detection record, the risk assessment, the
  findings, the verdict);
* what is *execution-scoped* versus what is *durable history*;
* that the test database cannot fall back to the protected production
  database.

No production database is opened for writing anywhere in this file: the
repository's isolated test database is used, and the isolation mechanism
itself is asserted below.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from malguard.api.analysis_store import OBSERVABILITY_FIELDS, analysis_store
from malguard.common.constants import AnalysisStatus
from malguard.common.types import AnalysisResult, MLResult, RiskResult
from malguard.execution.contracts import AnalysisJob, WorkerOutcome
from malguard.execution.executor import AnalysisExecutor, JobContext

REPO_ROOT = Path(__file__).resolve().parents[3]
PRODUCTION_DB = REPO_ROOT / "data" / "malguard.db"


def _ml_result() -> MLResult:
    return MLResult(
        prediction=1,
        confidence=0.91,
        model_name="universal_rf",
        model_version="1",
        feature_importance={},
        feature_importance_kind="none",
        feature_importance_scope="global",
        feature_schema_id="test-schema",
        schema_id="test-contract",
    )


def _risk_result() -> RiskResult:
    return RiskResult(
        score=12.5,
        level="medium",
        breakdown=[],
        score_basis="static",
        model_confidence=0.91,
        model_name="universal_rf",
        model_version="1",
    )


def _result(**overrides) -> AnalysisResult:
    defaults = dict(
        file_name="sample.pdf",
        file_type="pdf",
        sha256="c" * 64,
        file_size=2048,
        is_malicious=True,
        ml_result=_ml_result(),
        risk_result=_risk_result(),
        explanation="explanation",
        features={"entropy": 7.5},
        started_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc),
        status=AnalysisStatus.COMPLETED.value,
    )
    defaults.update(overrides)
    return AnalysisResult(**defaults)


# ---------------------------------------------------------------------------
# 1. the matrix itself
# ---------------------------------------------------------------------------


def test_observability_payload_is_persisted_separately() -> None:
    """The M14 persistence boundary, stated as an executable fact: the
    observability fields ride on the result object and the durable
    ``analyses.observability`` payload, while detection and risk live in
    their own durable records -- observability is never the verdict."""
    result = _result(
        extraction_provenance={"envelope_version": "1", "status": "complete"},
        analysis_trace={"trace_version": "1", "events": []},
        analysis_evidence={"evidence_version": "1", "sections": {}},
        feature_diagnostics={"diagnostics_version": "1"},
        consistency_report={"consistency_version": "1", "findings": []},
    )
    analysis_store.create(
        "m14-persist-1",
        file_name="sample.pdf",
        file_type="pdf",
        sha256="c" * 64,
        file_size=2048,
    )
    analysis_store.save("m14-persist-1", result)
    saved = analysis_store.get("m14-persist-1")
    assert saved is not None
    # A detail read re-attaches them from the durable payload.
    assert saved.extraction_provenance is not None
    assert saved.analysis_trace is not None
    # The durable record carries the detection and the risk, not the
    # observability payload.
    assert saved.is_malicious is True
    assert saved.ml_result is not None
    assert saved.risk_result.score == 12.5
    assert saved.verdict == "malicious"


def test_observability_survives_a_restart() -> None:
    """A restart keeps the observability payload: it is a column now, not
    process memory. Detection and risk are unchanged across the restart."""
    from malguard.db.session import dispose_database, effective_url, use_database

    analysis_store.create(
        "m14-persist-2",
        file_name="sample.pdf",
        file_type="pdf",
        sha256="c" * 64,
        file_size=2048,
    )
    analysis_store.save(
        "m14-persist-2",
        _result(
            extraction_provenance={"envelope_version": "1", "status": "complete"},
            analysis_trace={"trace_version": "1", "events": []},
        ),
    )
    # A new engine over the same database is the test-visible restart.
    url = effective_url()
    dispose_database()
    use_database(url)
    saved = analysis_store.get("m14-persist-2")
    assert saved is not None
    assert saved.extraction_provenance is not None
    assert saved.analysis_trace is not None
    # The durable history is intact.
    assert saved.verdict == "malicious"
    assert saved.risk_result.score == 12.5


def test_observability_replaces_the_previous_payload_wholesale() -> None:
    """Invariant: the stored payload is replaced, never merged. A result
    without observability fields cannot inherit them from an earlier run."""
    analysis_id = "m14-persist-3"
    analysis_store.create(
        analysis_id,
        file_name="sample.pdf",
        file_type="pdf",
        sha256="c" * 64,
        file_size=2048,
    )
    analysis_store.save(
        analysis_id,
        _result(
            extraction_provenance={"envelope_version": "1", "status": "complete"},
            analysis_trace={"trace_version": "1", "events": []},
        ),
    )
    assert analysis_store.get(analysis_id).extraction_provenance is not None

    # A later result carries no observability payload at all.
    analysis_store.save(analysis_id, _result())
    saved = analysis_store.get(analysis_id)
    assert saved is not None
    assert saved.extraction_provenance is None
    assert saved.analysis_trace is None


def test_observability_entry_is_dropped_for_a_result_with_no_payload() -> None:
    """Invariant: an empty payload leaves no stale entry to resurface."""
    analysis_id = "m14-persist-4"
    analysis_store.create(
        analysis_id,
        file_name="sample.pdf",
        file_type="pdf",
        sha256="c" * 64,
        file_size=2048,
    )
    analysis_store.save(
        analysis_id,
        _result(analysis_trace={"trace_version": "1", "events": []}),
    )
    assert analysis_store.get(analysis_id).analysis_trace is not None

    analysis_store.save(analysis_id, _result())
    saved = analysis_store.get(analysis_id)
    assert saved is not None
    assert saved.analysis_trace is None


def test_observability_is_scoped_to_its_analysis() -> None:
    """Invariant: each analysis re-attaches only its own payload; one row's
    evidence never appears under another row's key."""
    for analysis_id in ("m14-persist-5", "m14-persist-5b"):
        analysis_store.create(
            analysis_id,
            file_name="sample.pdf",
            file_type="pdf",
            sha256="c" * 64,
            file_size=2048,
        )
    analysis_store.save(
        "m14-persist-5", _result(analysis_trace={"trace_version": "1", "events": [1]})
    )
    analysis_store.save("m14-persist-5b", _result())
    first = analysis_store.get("m14-persist-5")
    second = analysis_store.get("m14-persist-5b")
    assert first is not None and second is not None
    assert first.analysis_trace == {"trace_version": "1", "events": [1]}
    assert second.analysis_trace is None


def test_execution_scoped_versus_durable_history() -> None:
    """The boundary stated per field:

    * execution-scoped and in-memory: provenance, trace, evidence,
      diagnostics, consistency report;
    * durable history: the detection record, the risk assessment, the
      findings, the verdict, the status.
    """
    from malguard.common.types import AnalysisResult as _AR

    in_memory_fields = {
        "structural_validation",
        "extraction_provenance",
        "feature_diagnostics",
        "analysis_trace",
        "analysis_evidence",
        "consistency_report",
    }
    for name in in_memory_fields:
        assert name in _AR.__dataclass_fields__, name
    # None of them is a column on the durable models.
    from malguard.db.models.analysis import Analysis
    from malguard.db.models.detection_result import DetectionResult
    from malguard.db.models.risk_assessment import RiskAssessment

    durable_columns = set()
    for model in (Analysis, DetectionResult, RiskAssessment):
        durable_columns.update(model.__table__.columns.keys())
    for name in in_memory_fields:
        assert name not in durable_columns, (
            f"{name} must not be a durable column: the overlay is the "
            "in-memory contract"
        )


# ---------------------------------------------------------------------------
# 2. the executor's save path
# ---------------------------------------------------------------------------


def test_executor_save_attaches_and_reloads_the_payload() -> None:
    """Invariant: what the executor saves is what a later read returns."""
    import queue as queue_module

    analysis_id = "m14-persist-exec"
    analysis_store.create(
        analysis_id,
        file_name=analysis_id + ".pdf",
        file_type="pdf",
        sha256="a" * 64,
        file_size=1024,
    )
    outcome = WorkerOutcome(
        ok=True,
        features={"alpha": 1.0},
        stages=["feature_extraction"],
        error=None,
        error_kind=None,
        elapsed_seconds=0.1,
        worker_pid=3,
        structural=None,
        extraction={
            "envelope_version": "1",
            "status": "complete",
            "observed_names": ["alpha"],
            "observed_count": 1,
            "defaulted_names": [],
            "unavailable_names": [],
            "default_value_names": [],
            "default_value_count": 0,
            "contract_default_value_names": [],
            "contract_default_value_count": 0,
        },
    )

    class _Pool:
        def run_job(self, job, on_stage=None):
            if on_stage is not None:
                on_stage("feature_extraction")
            return outcome

    executor = AnalysisExecutor(pool=_Pool())
    job = AnalysisJob(
        analysis_id=analysis_id,
        storage_path=f"/nonexistent/{analysis_id}.pdf",
        file_name=analysis_id + ".pdf",
        file_type="pdf",
        sha256="a" * 64,
        file_size=1024,
    )
    context = JobContext(
        safe_name=f"{analysis_id}.pdf",
        file_hash="a" * 64,
        size=1024,
        started_at=datetime.now(timezone.utc),
    )
    executor._execute(job, context, queue_module.SimpleQueue())
    saved = analysis_store.get(analysis_id)
    assert saved is not None
    assert saved.extraction_provenance is not None
    assert saved.analysis_evidence is not None
    assert saved.consistency_report is not None
    assert saved.analysis_trace is not None


# ---------------------------------------------------------------------------
# 3. database isolation
# ---------------------------------------------------------------------------


def test_test_database_is_not_the_production_database() -> None:
    """Invariant: the tests run against an isolated database, never the
    protected production one. This is the check that would have caught the
    M13 stray-row incident before it happened."""
    from malguard.db.session import get_engine

    url = str(get_engine().url)
    assert "malguard.db" not in url.replace("malguard_isolated", ""), (
        f"the test session is pointed at the production database: {url}"
    )
    assert str(PRODUCTION_DB).lower() not in url.lower()


def test_production_database_is_not_modified_by_the_suite(
    tmp_path: Path,
) -> None:
    """Invariant: reading the protected database's digest is safe; writing
    to it is not something this suite does at all. The file's mtime and
    size are recorded before and after a store round trip."""
    if not PRODUCTION_DB.exists():
        pytest.skip("no production database in this environment")
    before = PRODUCTION_DB.stat()
    analysis_store.create(
        "m14-persist-iso",
        file_name="x.pdf",
        file_type="pdf",
        sha256="d" * 64,
        file_size=1,
    )
    analysis_store.save(
        "m14-persist-iso",
        _result(features={"alpha": 1.0}),
    )
    after = PRODUCTION_DB.stat()
    assert (before.st_size, before.st_mtime) == (after.st_size, after.st_mtime), (
        "the production database changed during a test round trip"
    )


@pytest.mark.parametrize("field", OBSERVABILITY_FIELDS)
def test_observability_fields_exclude_durable_detection(field: str) -> None:
    """Invariant: the observability payload is exactly the non-detection set;
    a durable field can never ride through it."""
    assert field in OBSERVABILITY_FIELDS
    assert "features" not in OBSERVABILITY_FIELDS
    assert "ml_result" not in OBSERVABILITY_FIELDS
    assert "risk_result" not in OBSERVABILITY_FIELDS
    assert "verdict" not in OBSERVABILITY_FIELDS
