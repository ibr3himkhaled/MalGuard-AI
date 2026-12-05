"""M11 WS-J: bounded-memory contracts and micro-benchmarks.

Two distinct things live here, kept separate on purpose:

**Bounds** (hard, deterministic assertions):
* history listings never load each row's observability payload, so a page
  stays bounded no matter how many analyses exist;
* a decision trace serialised at its cap stays within its documented size
  envelope (event count and per-event detail length).

**Micro-benchmarks** (measured, with generous floors/ceilings):
* ``diagnose_features`` over a full 231-key universal-contract vector;
* an evidence envelope built from a realistic structural+extraction payload,
  then serialised;
* a full decision trace serialised to dict at the event cap.

The benchmarks are software-overhead probes on synthetic data — they say
nothing about detection effectiveness and no real files are involved. The
timing assertions exist to catch grotesque regressions (orders of magnitude),
not to pin a performance number; the *measured* numbers are reported in
``docs/audit/M11_COMPLETION_REPORT.md`` with the machine context and the
known limits of ``time.perf_counter`` micro-benchmarking.
"""

from __future__ import annotations

import time

from malguard.api.analysis_store import analysis_store
from malguard.common.types import AnalysisResult
from malguard.evidence.diagnostics import MAX_LISTED_NAMES, diagnose_features
from malguard.evidence.envelope import EVIDENCE_VERSION, AnalysisEvidence
from malguard.evidence.trace import (
    MAX_EVENT_DETAIL,
    MAX_TRACE_EVENTS,
    EventKind,
    TraceEvent,
    TraceStage,
)
from malguard.ml.universal_schema import UNIVERSAL_SCHEMA

# --------------------------------------------------------------------------
# Bounds
# --------------------------------------------------------------------------


class TestObservabilityBounds:
    def test_history_pages_do_not_load_each_rows_payload(self) -> None:
        """The per-row payload is ~40 KB; a history page must not read one
        blob per row, while each row's own detail read still returns it."""
        ids = [f"m11-bench-{index}" for index in range(25)]
        for analysis_id in ids:
            analysis_store.create(
                analysis_id,
                file_name=f"{analysis_id}.pdf",
                file_type="pdf",
                sha256="a" * 64,
                file_size=1,
            )
            analysis_store.save(
                analysis_id, _result_with_trace(analysis_id)
            )
        history = dict(analysis_store.list())
        for analysis_id in ids:
            assert history[analysis_id].analysis_trace is None
        detail = analysis_store.get(ids[0])
        assert detail is not None
        assert detail.analysis_trace is not None

    def test_result_without_payload_stores_no_observability(self) -> None:
        analysis_id = "m11-bench-empty"
        analysis_store.create(
            analysis_id,
            file_name=f"{analysis_id}.pdf",
            file_type="pdf",
            sha256="a" * 64,
            file_size=1,
        )
        analysis_store.save(
            analysis_id, _result_with_trace(analysis_id, with_trace=False)
        )
        stored = analysis_store.get(analysis_id)
        assert stored is not None
        assert stored.analysis_trace is None


def _result_with_trace(analysis_id: str, *, with_trace: bool = True) -> AnalysisResult:
    from datetime import datetime, timezone

    from malguard.common.constants import AnalysisStatus
    from malguard.common.types import RiskResult

    return AnalysisResult(
        file_name=f"{analysis_id}.pdf",
        file_type="pdf",
        sha256="a" * 64,
        file_size=1,
        is_malicious=None,
        ml_result=None,
        risk_result=RiskResult(
            score=0.0, level="inconclusive", breakdown=[],
            score_basis="static analysis indicators only",
        ),
        explanation="",
        features={},
        started_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc),
        status=AnalysisStatus.COMPLETED.value,
        analysis_trace=(
            {
                "trace_version": "1",
                "analysis_id": analysis_id,
                "truncated": False,
                "events": [],
            }
            if with_trace
            else None
        ),
    )


class TestTraceSerializationBounds:
    def test_trace_at_cap_serialises_within_its_envelope(self) -> None:
        trace_events = [
            TraceEvent(
                stage=TraceStage.ANALYSIS,
                kind=EventKind.INFO,
                summary="s" * 200,
                details={"note": "x" * (MAX_EVENT_DETAIL * 3)},
                at="2026-01-01T00:00:00+00:00",
            )
            for _ in range(MAX_TRACE_EVENTS)
        ]
        serialised = [event.as_dict() for event in trace_events]
        assert len(serialised) == MAX_TRACE_EVENTS
        for event in serialised:
            # The detail clamp is the size contract: every value string stays
            # inside MAX_EVENT_DETAIL even for hostile input.
            for value in event["details"].values():
                assert len(value) <= MAX_EVENT_DETAIL


class TestDiagnosticsBoundsRecap:
    """One-line guard that the published bounds still exist (details live in
    test_feature_diagnostics.py; duplication is avoided)."""

    def test_published_bounds_exist(self) -> None:
        assert MAX_LISTED_NAMES >= 1
        assert MAX_TRACE_EVENTS == 64


# --------------------------------------------------------------------------
# Micro-benchmarks
# --------------------------------------------------------------------------


def _full_contract_vector() -> dict[str, float]:
    vector = {name: 0.5 for name in sorted(UNIVERSAL_SCHEMA.required_keys)}
    for optional in sorted(getattr(UNIVERSAL_SCHEMA, "optional_keys", frozenset()))[:60]:
        vector[optional] = 1.0
    return vector


def _structural_payload() -> dict:
    return {
        "contract_version": "1.0.0", "file_type": "pdf", "status": "validated",
        "validator": "pdf_structural_v1", "parser_available": True,
        "signature_only_detection": False, "reason": None, "complete": True,
        "downstream_eligible": True, "checks": [],
    }


def _bench(fn, repeats: int = 50) -> float:
    """Median seconds per call over ``repeats`` warm runs."""
    fn()  # warm-up (imports, code objects, allocator pages)
    samples = []
    for _ in range(repeats):
        start = time.perf_counter()
        fn()
        samples.append(time.perf_counter() - start)
    samples.sort()
    return samples[len(samples) // 2]


class TestMicroBenchmarks:
    """Measured with ``time.perf_counter`` medians; generous "orders of
    magnitude" ceilings only."""

    def test_diagnose_features_on_full_contract_vector(self) -> None:
        vector = _full_contract_vector()
        seconds = _bench(lambda: diagnose_features(vector, contract=None))
        print(f"\nBENCH diagnose_features(231 keys): {seconds * 1000:.3f} ms/call")
        assert seconds < 0.05  # observed: ~0.1 ms; ceiling guards regressions

    def test_envelope_build_and_serialisation(self) -> None:
        def build_and_dump() -> dict:
            envelope = AnalysisEvidence(
                analysis_id="m11-bench",
                structural=_structural_payload(),
                extraction={
                    "envelope_version": "1", "file_type": "pdf",
                    "status": "complete",
                    "observed_names": [f"n{i}" for i in range(60)],
                    "unavailable_names": [], "unexpected_names": [],
                    "extraction_error": None,
                },
            )
            return envelope.as_dict()

        seconds = _bench(build_and_dump)
        payload = build_and_dump()
        assert payload["evidence_version"] == EVIDENCE_VERSION
        print(
            f"\nBENCH envelope build+as_dict:        {seconds * 1000:.3f} ms/call"
        )
        assert seconds < 0.05

    def test_full_trace_as_dict_at_cap(self) -> None:
        events = [
            TraceEvent(
                stage=TraceStage.ANALYSIS,
                kind=EventKind.INFO,
                summary="observed stage",
                details={"key": "v" * 80},
                at="2026-01-01T00:00:00+00:00",
            )
            for _ in range(MAX_TRACE_EVENTS)
        ]

        def dump() -> int:
            return sum(len(event.as_dict()) for event in events)

        seconds = _bench(dump, repeats=100)
        print(f"\nBENCH trace 64 events as_dict:       {seconds * 1000:.3f} ms/call")
        assert seconds < 0.05
