"""WS-G + WS-H (M15): identity across serialization boundaries; legacy mix.

Boundary chain asserted here, in order:

1. **Worker handoff**: ``AnalysisJob.to_payload`` -> JSON round trip -> the
   dispatch frame the pool writes carries the same identity (the source the
   echo contract points back at).
2. **Durable + presentation**: an executor-shaped result persisted through
   the analysis store reads back with its identity intact in the trace, the
   envelope and the API response built for the record -- no boundary
   renames, rewrites or re-derives the execution an analysis belongs to.
3. **Legacy mix (WS-H)**: a result holding one legacy record (neither a
   contract version nor an identity) beside one current-format record is
   read compatibly: the legacy record gets ``legacy_identity_unavailable``
   (warning), the current-format record is checked normally, and nothing is
   backfilled with the other record's or the reference id.

No test writes to the protected production database; the per-test isolation
machinery points every write at a temporary database.
"""

from __future__ import annotations

import json

import pytest

from malguard.api.analysis_store import _observability_overlay, analysis_store
from malguard.api.presentation import build_analysis_response
from malguard.common.types import AnalysisResult, MLResult, RiskResult
from malguard.evidence.consistency import check_consistency
from malguard.evidence.trace import DecisionTrace
from malguard.execution.contracts import AnalysisJob

_ID = "77ac6f01-2222-4333-8444-55555555m15g"
_OTHER = "99988877-aaaa-bbbb-cccc-dddddddddoo0"


@pytest.fixture(autouse=True)
def _clean_overlay():
    _observability_overlay.clear()
    yield
    _observability_overlay.clear()


def _store_row(analysis_id: str) -> None:
    analysis_store.create(
        analysis_id,
        file_name=f"{analysis_id}.pdf",
        file_type="pdf",
        sha256="b" * 64,
        file_size=1024,
    )


# ---------------------------------------------------------- WS-G: handoff frame


def test_job_payload_json_round_trip_keeps_the_identity() -> None:
    job = AnalysisJob(
        analysis_id=_ID,
        storage_path=f"u/{_ID}.pdf",
        file_name=f"{_ID}.pdf",
        file_type="pdf",
        sha256="a" * 64,
        file_size=2048,
    )
    # The dispatch frame is JSON over a pipe; what the worker reads back must
    # be the same identity string byte-for-byte.
    payload = json.loads(json.dumps(job.to_payload()))
    rebuilt = AnalysisJob.from_payload(payload)
    assert rebuilt.analysis_id == _ID
    assert rebuilt.to_payload() == job.to_payload()


def test_job_payload_rejects_an_identity_that_is_not_a_string() -> None:
    """``from_payload`` is the deserializer for the dispatch frame: a
    corrupted (non-string) identity must raise, not coerce ``str()``."""
    with pytest.raises((KeyError, TypeError, ValueError)):
        AnalysisJob.from_payload(
            {
                "analysis_id": 424242,
                "storage_path": "u/x.pdf",
                "file_name": "x.pdf",
                "file_type": "pdf",
                "sha256": "a" * 64,
                "file_size": 1,
            }
        )


# --------------------------------------------- WS-G: store + presentation chain


def _result(analysis_id: str, **observability) -> AnalysisResult:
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
        ),
        risk_result=RiskResult(score=0.0, level="inconclusive"),
        explanation="",
        features={},
        started_at=None,  # type: ignore[arg-type]
        completed_at=None,
        status="completed",
        **observability,
    )


def test_store_and_response_chain_carry_one_identity() -> None:
    """Executor-shaped result -> store -> read-back -> API response: the id
    the record describes is the id every boundary surfaces."""
    _store_row(_ID)
    analysis_store.save(_ID, _result(_ID, analysis_trace=DecisionTrace(_ID).as_dict()))
    rebuilt = analysis_store.get(_ID)
    assert rebuilt is not None
    assert rebuilt.analysis_trace["analysis_id"] == _ID
    response = build_analysis_response(_ID, rebuilt)
    assert response.analysis_id == _ID


def test_retrieving_with_a_different_id_yields_nothing_not_neighbors() -> None:
    """A misspelled/foreign lookup key finds no record and no evidence: the
    response for an id the store does not hold is a 404-shaped absence."""
    _store_row(_ID)
    analysis_store.save(_ID, _result(_ID, analysis_trace=DecisionTrace(_ID).as_dict()))
    assert analysis_store.get(_OTHER) is None


# ------------------------------------------------------- WS-H: legacy mix rules


def _legacy_trace() -> dict:
    """A pre-identity serialized trace: no version declaration, no id."""
    return {"events": [{"stage": "analysis", "kind": "info"}], "truncated": False}


def _legacy_envelope() -> dict:
    return {"sections": {}, "generated": "by-hand"}


def test_legacy_trace_beside_current_envelope_is_warning_not_violation() -> None:
    result = _result(_ID, analysis_trace=_legacy_trace(), analysis_evidence=None)
    report = check_consistency(result, _ID)
    codes = [f.code for f in report.findings]
    assert "legacy_identity_unavailable" in codes
    for violation in (
        "missing_required_execution_identity",
        "invalid_execution_identity",
        "execution_identity_mismatch",
    ):
        assert violation not in codes
    assert report.checked_at_stage_state["trace_identity_state"] == "missing"


def test_current_trace_beside_legacy_envelope_is_warning_not_violation() -> None:
    result = _result(
        _ID,
        analysis_trace=DecisionTrace(_ID).as_dict(),
        analysis_evidence=_legacy_envelope(),
    )
    report = check_consistency(result, _ID)
    codes = [f.code for f in report.findings]
    assert "legacy_identity_unavailable" in codes
    for violation in (
        "missing_required_execution_identity",
        "invalid_execution_identity",
        "execution_identity_mismatch",
    ):
        assert violation not in codes


def test_both_legacy_records_never_acuse_tampering() -> None:
    result = _result(
        _ID, analysis_trace=_legacy_trace(), analysis_evidence=_legacy_envelope()
    )
    report = check_consistency(result, _ID)
    codes = [f.code for f in report.findings]
    assert codes.count("legacy_identity_unavailable") == 2  # trace + envelope
    for violation in (
        "missing_required_execution_identity",
        "invalid_execution_identity",
        "execution_identity_mismatch",
    ):
        assert violation not in codes


def test_legacy_records_are_never_backfilled_with_the_reference_id() -> None:
    """The honest handling: the legacy record stays what it is; the checker
    does not rewrite it, and no record inherits the reference id."""
    result = _result(_ID, analysis_trace=_legacy_trace(), analysis_evidence=_legacy_envelope())
    before_trace = json.dumps(result.analysis_trace, sort_keys=True)
    before_envelope = json.dumps(result.analysis_evidence, sort_keys=True)
    check_consistency(result, _ID)
    assert json.dumps(result.analysis_trace, sort_keys=True) == before_trace
    assert json.dumps(result.analysis_evidence, sort_keys=True) == before_envelope
    assert "analysis_id" not in result.analysis_trace
    assert "analysis_id" not in result.analysis_evidence


def test_mixed_versions_versionless_id_records_still_read() -> None:
    """A versionless trace that DOES carry a well-formed id remains readable
    through the existing path (M14 gate semantics preserved by M15)."""
    data = DecisionTrace(_ID).as_dict()
    data.pop("trace_version")
    rebuilt = DecisionTrace.from_dict(data)
    assert rebuilt is not None
    assert rebuilt.analysis_id == _ID
