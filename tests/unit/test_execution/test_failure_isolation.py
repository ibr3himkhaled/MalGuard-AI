"""M13 WS-D: analyzer failure isolation and status contracts.

Pins the honest classification chain:

* a worker rejection's own error kind (``missing_upload``, ``unsupported``,
  ``analyzer_error``, pool kinds ``timeout`` / ``memory`` / ``crash`` /
  ``unavailable``) survives into the failed record's decision trace instead
  of collapsing into an opaque runtime error;
* the analyzer-level PE validator states (in logs) when deep validation was
  skipped for lack of LIEF, instead of swallowing the dependency error into
  an apparent clean pass;
* an optional-analyzer failure never invalidates independent evidence:
  failed records carry no features, no inference result and no evidence
  sections, while the failure trace travels with them.
"""

from __future__ import annotations

import sys
from typing import Any

import pytest

from malguard.common.constants import AnalysisStatus
from malguard.evidence.trace import DecisionTrace, EventKind, TraceStage
from malguard.execution.contracts import WorkerOutcome
from malguard.execution.executor import AnalysisExecutor
from tests.unit.test_evidence.conftest import (
    _context,
    _FakePool,
    _queue,
)


@pytest.fixture()
def cleaned_row(tmp_path, monkeypatch: pytest.MonkeyPatch):
    """A store row for one analysis id (submission-time contract)."""
    from malguard.api.analysis_store import analysis_store

    created: list[str] = []

    def make(analysis_id: str = "m13-iso-1") -> Any:
        analysis_store.create(
            analysis_id,
            file_name=analysis_id + ".pdf",
            file_type="pdf",
            sha256="a" * 64,
            file_size=1024,
        )
        created.append(analysis_id)
        from malguard.execution.contracts import AnalysisJob

        return AnalysisJob(
            analysis_id=analysis_id,
            storage_path=str(tmp_path / f"{analysis_id}.pdf"),
            file_name=analysis_id + ".pdf",
            file_type="pdf",
            sha256="a" * 64,
            file_size=1024,
        )

    return make


def _outcome(error_kind: str) -> WorkerOutcome:
    return WorkerOutcome(
        ok=False,
        features=None,
        stages=[],
        error=f"analysis {error_kind}",
        error_kind=error_kind,
        elapsed_seconds=0.1,
        worker_pid=7,
        structural=None,
        extraction=None,
    )


@pytest.mark.parametrize(
    "worker_kind",
    ["missing_upload", "unsupported", "analyzer_error", "timeout", "memory"],
)
def test_worker_failure_kind_survives_to_failed_trace(
    cleaned_row, worker_kind: str
) -> None:
    executor = AnalysisExecutor(pool=_FakePool(_outcome(worker_kind)))
    job = cleaned_row("m13-iso-" + worker_kind)
    payload = executor._execute(job, _context(job.analysis_id), _queue())
    assert payload["status"] == AnalysisStatus.FAILED.value

    from malguard.api.analysis_store import analysis_store

    saved = analysis_store.get(job.analysis_id)
    assert saved is not None
    assert saved.status == AnalysisStatus.FAILED.value
    assert saved.ml_result is None
    assert saved.features == {}
    assert saved.analysis_trace is not None
    trace = DecisionTrace.from_dict(saved.analysis_trace)
    assert trace is not None
    failures = [
        event
        for event in trace.events
        if event.stage is TraceStage.ANALYSIS and event.kind is EventKind.FAILED
    ]
    assert failures, "the failed record must carry its failure event"
    assert failures[-1].details.get("error_kind") == worker_kind


def test_worker_dispatch_event_carries_rejection_kind(cleaned_row) -> None:
    executor = AnalysisExecutor(pool=_FakePool(_outcome("analyzer_error")))
    job = cleaned_row("m13-iso-dispatch")
    executor._execute(job, _context(job.analysis_id), _queue())
    from malguard.api.analysis_store import analysis_store

    saved = analysis_store.get(job.analysis_id)
    trace = DecisionTrace.from_dict(saved.analysis_trace)
    dispatch = [
        event
        for event in trace.events
        if event.stage is TraceStage.WORKER_DISPATCH
    ]
    assert dispatch and dispatch[0].details.get("error_kind") == "analyzer_error"


def test_worker_rejection_is_runtime_error_with_kind() -> None:
    from malguard.execution.executor import _WorkerRejection

    exc = _WorkerRejection("analysis missing_upload", "missing_upload")
    assert isinstance(exc, RuntimeError)
    assert exc.worker_error_kind == "missing_upload"


def test_failed_record_is_independent_of_neighbor_evidence(cleaned_row) -> None:
    """A failed analyzer result must not drag other stages' evidence along."""
    outcome = _outcome("analyzer_error")
    executor = AnalysisExecutor(pool=_FakePool(outcome))
    job = cleaned_row("m13-iso-isolation")
    executor._execute(job, _context(job.analysis_id), _queue())
    from malguard.api.analysis_store import analysis_store

    saved = analysis_store.get(job.analysis_id)
    assert saved.analysis_evidence is None, "no evidence was produced"
    assert saved.is_malicious is None
    assert saved.ml_error is None


# --------------------------------------------------------------------------
# Analyzer-level PE validator honesty (LIEF optional dependency)
# --------------------------------------------------------------------------


def test_pe_validator_states_when_deep_validation_is_skipped(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Missing optional dependency is unavailability, never silent success."""
    import malguard.analyzers.pe.validator as validator_module

    messages: list[str] = []
    monkeypatch.setattr(
        validator_module.logger,
        "warning",
        lambda message, *args: messages.append(message % args if args else message),
    )

    target = tmp_path / "mz.exe"
    target.write_bytes(b"MZ" + b"\x00" * 128)
    monkeypatch.setitem(sys.modules, "lief", None)  # import lief -> ImportError
    result = validator_module.validate_pe(target)
    # The signature-only detector claim is still the recorded outcome -- but
    # the skipped parser stage is stated, never swallowed.
    assert result.file_type == "pe"
    assert any(
        "signature only" in message for message in messages
    ), "the skipped deep-validation stage must be logged"
