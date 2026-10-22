"""M13 WS-F: result/trace lifecycle integrity across repeated analyses.

The overlay disciplines M12 established (keyed replacement, FIFO eviction,
absence-never-resurrected) must hold for the M13 consistency report too, and
a *re-analysis* of the same identifier must be able to demonstrate, through
its own records, that nothing was carried over from the previous run.
"""

from __future__ import annotations

from typing import Any

import pytest

import malguard.execution.executor as executor_module
from malguard.execution.contracts import WorkerOutcome
from malguard.execution.executor import AnalysisExecutor
from tests.unit.test_evidence.conftest import (
    _context,
    _FakePool,
    _queue,
)
from tests.unit.test_evidence.conftest import (
    _fetch as _get_saved,
)


@pytest.fixture()
def stubbed_ml(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(
        executor_module.InferenceService,
        "predict",
        lambda *a, **k: _ml_result(),
    )


def _ml_result():
    from malguard.common.types import MLResult

    return MLResult(
        prediction=0,
        confidence=0.9,
        model_name="universal_rf",
        model_version="1",
        feature_importance={},
        feature_importance_kind="none",
        feature_importance_scope="global",
        feature_schema_id="test-schema",
        schema_id="test-contract",
    )


def _outcome(rich: bool) -> WorkerOutcome:
    structural = {
        "contract_version": "1.0.0",
        "file_type": "pdf",
        "status": "validated" if rich else "not_checked",
        "parser_available": rich,
        "signature_only_detection": False,
        "reason": None,
        "complete": rich,
        "downstream_eligible": rich,
        "checks": [],
    }
    extraction = {
        "envelope_version": "1",
        "status": "complete" if rich else "partial",
        "observed_names": ["entropy"],
        "defaulted_names": [] if rich else ["file_size"],
        "unavailable_names": [],
        "default_value_names": [],
        "contract_default_value_names": [],
    }
    return WorkerOutcome(
        ok=True,
        features={"entropy": 7.5, "suspicious_api_count": 3},
        stages=["feature_extraction"],
        error=None,
        error_kind=None,
        elapsed_seconds=0.1,
        worker_pid=5,
        structural=structural,
        extraction=extraction,
    )


def _run(executor: AnalysisExecutor, analysis_id: str) -> dict[str, Any]:
    from malguard.execution.contracts import AnalysisJob

    job = AnalysisJob(
        analysis_id=analysis_id,
        storage_path=f"{analysis_id}.pdf",
        file_name=analysis_id + ".pdf",
        file_type="pdf",
        sha256="a" * 64,
        file_size=1024,
    )
    _get_saved(analysis_id)  # precondition is set up by cleaned_row
    return executor._execute(job, _context(analysis_id), _queue())


@pytest.fixture()
def cleaned_row():
    from malguard.api.analysis_store import analysis_store

    def make(analysis_id: str) -> None:
        analysis_store.create(
            analysis_id,
            file_name=analysis_id + ".pdf",
            file_type="pdf",
            sha256="a" * 64,
            file_size=1024,
        )

    return make


def test_second_analysis_of_same_id_uses_only_its_own_records(
    stubbed_ml, cleaned_row
) -> None:
    """AB/AA/AC matrix: rich first run, honest degraded second run.

    The re-analysis attaches *its own* trace, evidence and consistency
    report; nothing recorded for the previous run may resurface (M12
    absence-never-resurrected, now pinned for the consistency layer too).
    """
    analysis_id = "m13-life-1"
    executor = AnalysisExecutor(pool=_FakePool(_outcome(rich=True)))
    cleaned_row(analysis_id)
    _run(executor, analysis_id)
    rich_saved = _get_saved(analysis_id)
    assert rich_saved.consistency_report is not None
    assert rich_saved.consistency_report["violation_count"] == 0
    rich_trace = rich_saved.analysis_trace

    # Same identifier re-analysed (one durable row, executor re-executed):
    # this time the worker could produce only a structurally unchecked,
    # partially defaulted record.
    executor2 = AnalysisExecutor(pool=_FakePool(_outcome(rich=False)))
    _run(executor2, analysis_id)
    second = _get_saved(analysis_id)
    # The new records replace the old: never merged, never resurrected.
    assert second.analysis_trace != rich_trace
    assert second.analysis_evidence is not None
    assert second.analysis_evidence["sections"]["structural"]["content"][
        "status"
    ] == "not_checked", "the second run's own structural record stands"
    report = second.consistency_report
    assert report is not None
    assert report["checked_at_stage_state"]["status"] == "completed"
    # The degraded-but-honest second run contradicts nothing: partiality is
    # a warning, not a violation.
    assert report["violation_count"] == 0
    assert any(
        finding["code"] == "structural_not_validated"
        for finding in report["findings"]
    )
