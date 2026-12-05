"""Shared doubles and fixtures for the M11 executor-level evidence tests.

The executor drives the whole pipeline, so the tests stand in for the worker
pool with a canned :class:`WorkerOutcome` and stub the single inference call —
no model artifacts are loaded, no real file is parsed.
"""

from __future__ import annotations

import queue as queue_module
from datetime import datetime, timezone
from typing import Any

import pytest

import malguard.execution.executor as executor_module
from malguard.common.types import MLResult
from malguard.execution.contracts import AnalysisJob, WorkerOutcome


class _FakePool:
    """Stands in for :class:`WorkerPool`: returns a canned outcome."""

    def __init__(self, outcome: WorkerOutcome) -> None:
        self.outcome = outcome
        self.jobs: list[AnalysisJob] = []

    def run_job(self, job, on_stage=None):
        self.jobs.append(job)
        if on_stage is not None and self.outcome.ok:
            on_stage("feature_extraction")
        return self.outcome


def _ml_result(prediction: int = 1, confidence: float = 0.9) -> MLResult:
    return MLResult(
        prediction=prediction,
        confidence=confidence,
        model_name="universal_rf",
        model_version="1",
        feature_importance={},
        feature_importance_kind="none",
        feature_importance_scope="global",
        feature_schema_id="test-schema",
        schema_id="test-contract",
    )


def _context(analysis_id: str):
    from malguard.execution.executor import JobContext

    return JobContext(
        safe_name=f"{analysis_id}.pdf",
        file_hash="a" * 64,
        size=1024,
        started_at=datetime.now(timezone.utc),
    )


def _queue():
    return queue_module.SimpleQueue()


def _fetch(analysis_id: str):
    from malguard.api.analysis_store import analysis_store

    saved = analysis_store.get(analysis_id)
    assert saved is not None, "executor must persist the terminal result"
    return saved


@pytest.fixture()
def stubbed_ml(monkeypatch: pytest.MonkeyPatch):
    """Stub the single inference call."""
    monkeypatch.setattr(
        executor_module.InferenceService,
        "predict",
        lambda *a, **k: _ml_result(),
    )


@pytest.fixture()
def cleaned_job(tmp_path):
    """An ``AnalysisJob`` plus its submission-time store record.

    Mirrors the production flow: the API creates the durable analysis row at
    upload acceptance, before the executor can save the terminal result.
    """

    def make(analysis_id: str = "m11-trace-1", file_type: str = "pdf", **job_overrides: Any) -> AnalysisJob:
        from malguard.api.analysis_store import analysis_store

        analysis_store.create(
            analysis_id,
            file_name=analysis_id + f".{file_type}",
            file_type=file_type,
            sha256="a" * 64,
            file_size=1024,
        )
        return AnalysisJob(
            analysis_id=analysis_id,
            storage_path=str(tmp_path / f"{analysis_id}.{file_type}"),
            file_name=analysis_id + f".{file_type}",
            file_type=file_type,
            sha256="a" * 64,
            file_size=1024,
            **job_overrides,
        )

    return make
