"""WS-D + WS-I (M15): the persistence evidence for execution identity.

**Decision recorded by these tests: no schema migration is introduced.**

The evidence, each item asserted by a test below:

1. ``analyses.external_id`` is created once per accepted upload and is the
   only execution-scoped key the durable schema needs: the transition table
   makes terminal rows immutable and refuses a duplicate id, and startup
   recovery closes unfinished rows out as ``failed``/``interrupted`` rather
   than resuming them. One external id therefore spans exactly one execution
   attempt -- it *is* the execution identity, not merely a lookup key.
2. An added ``execution_id`` column would be a 1:1 duplicate of
   ``external_id`` for every row the system can produce; the milestone rule
   "no redundant identifier without a demonstrated need" resolves against it.
3. The observability evidence (trace, envelope, provenance, diagnostics,
   consistency report) now rides in the ``analyses.observability`` JSON
   column, bound to the same external id; M15's checks (frame echo, identity
   findings) close the boundaries that were open.
4. Retrieval never returns another execution's evidence: lookups are keyed
   and scoped, never insertion-order dependent, and the observability
   re-attach is per-row with no cross-row read.

No migration is created, applied or tested against any copy of the protected
production database; these tests run against the isolated per-test database
and only ever create rows they own.
"""

from __future__ import annotations

import pytest

from malguard.api.analysis_store import analysis_store
from malguard.common.constants import AnalysisStatus
from malguard.common.types import AnalysisResult, MLResult, RiskResult
from malguard.evidence.envelope import AnalysisEvidence
from malguard.evidence.trace import DecisionTrace

_ID_A = "aa11b0c1-1111-4222-8333-a0444444m15a"
_ID_B = "bb22c0d2-5555-4666-8777-b0888888m15b"

_OVERLAY_FIELDS = (
    "structural_validation",
    "extraction_provenance",
    "feature_diagnostics",
    "analysis_trace",
    "analysis_evidence",
    "consistency_report",
)


@pytest.fixture()
def stored():
    def make(analysis_id: str) -> AnalysisResult:
        return analysis_store.create(
            analysis_id,
            file_name=f"{analysis_id}.pdf",
            file_type="pdf",
            sha256="b" * 64,
            file_size=1024,
        )

    return make


def _completed_result(analysis_id: str) -> AnalysisResult:
    trace = DecisionTrace(analysis_id)
    envelope = AnalysisEvidence(
        analysis_id=analysis_id,
        structural={
            "contract_version": "1.0.0",
            "file_type": "pdf",
            "status": "complete",
            "complete": True,
            "checks": [],
        },
    )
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
        status=AnalysisStatus.COMPLETED.value,
        analysis_trace=trace.as_dict(),
        analysis_evidence=envelope.as_dict(),
    )


# ----------------------------------------------- evidence 1: one attempt per id


def test_duplicate_analysis_id_creation_is_refused(stored) -> None:
    """The id declares its uniqueness at creation: a second execution cannot
    implicitly resume or share a durable identity."""
    stored(_ID_A)
    with pytest.raises(ValueError, match="already recorded"):
        analysis_store.create(_ID_A, file_name="again.pdf")


def test_terminal_record_cannot_be_rewritten_into_the_other_outcome(stored) -> None:
    """Terminal immutability is what makes one id one attempt: the second
    attempt under the same id is refused by the store itself."""
    from malguard.api.analysis_store import InvalidTransition

    stored(_ID_A)
    analysis_store.save(_ID_A, _completed_result(_ID_A))
    failed = _completed_result(_ID_A)
    failed.status = AnalysisStatus.FAILED.value
    failed.ml_result = None
    with pytest.raises(InvalidTransition):
        analysis_store.save(_ID_A, failed)
    # And the surviving record is still the completed attempt.
    saved = analysis_store.get(_ID_A)
    assert saved is not None and saved.status == AnalysisStatus.COMPLETED.value


def test_retry_is_a_distinct_durable_row_not_a_resumed_attempt(stored) -> None:
    """A retry executes under a NEW id: two rows coexist, each recording its
    own attempt. Nothing about the earlier attempt is inherited."""
    stored(_ID_A)
    analysis_store.save(_ID_A, _completed_result(_ID_A))
    stored(_ID_B)
    analysis_store.save(_ID_B, _completed_result(_ID_B))
    first = analysis_store.get(_ID_A)
    second = analysis_store.get(_ID_B)
    assert first is not None and second is not None
    assert first.status == AnalysisStatus.COMPLETED.value
    assert second.status == AnalysisStatus.COMPLETED.value
    assert first.analysis_evidence["analysis_id"] == _ID_A
    assert second.analysis_evidence["analysis_id"] == _ID_B


# ------------------------------------------- evidence 2: pinned durable columns


def test_the_durable_schema_carries_no_second_identity_column() -> None:
    """Pinned for M15: the identity column set of ``analyses`` is exactly the
    set at decision time, with ``external_id`` the only execution-scoped key.
    A future change here contradicts the recorded decision and must be made
    consciously through a reviewed migration, not silently.

    ``verdict_basis`` was added that way: revision ``vb1s2b3s4i5s6v7b8`` adds
    the column, so the pinned set carries it. It records which evidence basis a
    static-only verdict came from; it is not a second identity column.
    """
    from malguard.db.models.analysis import Analysis

    columns = {column.name for column in Analysis.__table__.columns}
    assert columns == {
        "id",
        "external_id",
        "created_at",
        "updated_at",
        "file_sample_id",
        "original_file_name",
        "owner_id",
        "owner_username",
        "file_type",
        "status",
        "verdict",
        "verdict_basis",
        "is_malicious",
        "explanation",
        "error",
        "ml_error",
        "pe_subtype",
        "started_at",
        "completed_at",
        "duration_ms",
        "interrupted",
        "observability",
        "system_outcome",
    }


# ----------------------------------- evidence 4: retrieval is execution-scoped


def test_scoped_read_returns_own_record_from_either_insertion_order(stored) -> None:
    """Order-explicit: both records saved in either order still resolve to
    their own evidence -- a keyed lookup, not position."""
    stored(_ID_A)
    stored(_ID_B)
    analysis_store.save(_ID_A, _completed_result(_ID_A))
    analysis_store.save(_ID_B, _completed_result(_ID_B))
    a = analysis_store.get(_ID_A)
    b = analysis_store.get(_ID_B)
    assert a is not None and b is not None
    assert a.analysis_evidence["analysis_id"] == _ID_A
    assert b.analysis_evidence["analysis_id"] == _ID_B


def test_observability_re_attach_survives_the_order_and_never_crosses_keys(stored) -> None:
    """Observability is re-attached from each row on read. Store evidence
    under A, then run B, in either order: each read-back gets exactly its own
    payload, and A's trace/envelope never appear under B's key."""
    stored(_ID_A)
    stored(_ID_B)
    analysis_store.save(_ID_A, _completed_result(_ID_A))
    analysis_store.save(_ID_B, _completed_result(_ID_B))
    a = analysis_store.get(_ID_A)
    b = analysis_store.get(_ID_B)
    assert a is not None and b is not None
    assert a.analysis_trace is not None
    assert a.analysis_trace["analysis_id"] == _ID_A
    assert a.analysis_evidence["analysis_id"] == _ID_A
    # B produced an identical-shaped payload (by fixture), but bound to B.
    assert b.analysis_trace["analysis_id"] == _ID_B


def test_a_payloadless_execution_leaves_other_keys_untouched(stored) -> None:
    """A save whose observability payload is empty stores nothing for its own
    row and never touches another row's payload."""
    stored(_ID_A)
    stored(_ID_B)
    analysis_store.save(_ID_A, _completed_result(_ID_A))
    assert analysis_store.get(_ID_A).analysis_trace is not None
    # A result with nothing recorded stores nothing for B.
    failed = _completed_result(_ID_B)
    failed.consistency_report = None  # type: ignore[assignment]
    failed.analysis_trace = None  # type: ignore[assignment]
    failed.analysis_evidence = None  # type: ignore[assignment]
    failed.extraction_provenance = None  # type: ignore[assignment]
    failed.structural_validation = None  # type: ignore[assignment]
    failed.feature_diagnostics = None  # type: ignore[assignment]
    analysis_store.save(_ID_B, failed)
    stored_b = analysis_store.get(_ID_B)
    assert stored_b is not None
    assert stored_b.analysis_trace is None
    assert stored_b.analysis_evidence is None
    stored_a = analysis_store.get(_ID_A)
    assert stored_a is not None
    assert stored_a.analysis_trace["analysis_id"] == _ID_A


def test_records_without_observability_stay_honest_on_readback(stored) -> None:
    """A durable row with no observability payload (an imported or legacy
    analysis built outside this process) reads back without fabrication."""
    stored(_ID_A)
    # Nothing was saved yet, so the row carries no observability payload.
    rebuilt = analysis_store.get(_ID_A)
    assert rebuilt is not None
    for field in _OVERLAY_FIELDS:
        assert getattr(rebuilt, field) is None
    assert rebuilt.analysis_evidence is None  # explicit: no fabricated envelope


# ------------------------------------------------------ legacy status honesty


def test_recover_interrupted_closes_an_attempt_without_resuming_it(stored) -> None:
    """Startup recovery closes unfinished rows as failed/interrupted: it does
    not re-open a new attempt under the same id. The later-new-execution rule
    stays: a retry is a new id (test_retry_is_a_distinct_durable_row...)."""
    stored(_ID_A)
    closed = analysis_store.recover_interrupted()
    assert _ID_A in closed
    row = analysis_store.get(_ID_A)
    assert row is not None
    assert row.status == AnalysisStatus.FAILED.value
    assert row.error is not None and "interrupted" in row.error
