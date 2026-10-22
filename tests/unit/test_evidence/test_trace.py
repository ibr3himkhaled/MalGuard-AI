"""M11 WS-C: decision-trace contract tests.

Pinned behaviour:

* recording is append-only, ordered and bounded;
* the trace never invents events -- missing stages are ``not_run`` with a
  reason, never completed;
* event kinds are stable identifiers with honest distinctions (withheld is
  not failed, not recorded is not success);
* serialization round-trips and stays deterministic apart from the
  explicitly permitted ``at`` runtime metadata;
* the event cap truncates explicitly, and a terminal event evicts the oldest
  non-terminal event instead of being silently dropped.
"""

from __future__ import annotations

import json

import pytest

from malguard.evidence.trace import (
    MAX_EVENT_DETAIL,
    MAX_TRACE_EVENTS,
    DecisionTrace,
    EventKind,
    TraceEvent,
    TraceStage,
)


def _record(trace: DecisionTrace, stage=TraceStage.ANALYSIS, kind=EventKind.INFO, **kw):
    trace.record(stage, kind, at="2026-01-01T00:00:00+00:00", **kw)
    return trace


class TestRecording:
    def test_events_are_recorded_in_order(self) -> None:
        trace = _record(DecisionTrace("a1"), TraceStage.SUBMITTED, EventKind.INFO)
        _record(trace, TraceStage.FEATURE_EXTRACTION, EventKind.COMPLETED)
        _record(trace, TraceStage.VERDICT, EventKind.COMPLETED)
        assert [e.stage for e in trace.events] == [
            TraceStage.SUBMITTED,
            TraceStage.FEATURE_EXTRACTION,
            TraceStage.VERDICT,
        ]

    def test_details_are_sanitised_and_deterministic(self) -> None:
        trace = _record(
            DecisionTrace("a1"),
            TraceStage.ML_PREDICTION,
            EventKind.COMPLETED,
            confidence=0.9123456,
            model_name="m",
            note="x" * 900,
            dropped=None,
        )
        event = trace.events[-1]
        # ``None`` details are dropped, not stored as fake values.
        assert "dropped" not in event.details
        assert len(event.details["note"]) <= MAX_EVENT_DETAIL
        assert event.details["confidence"] == 0.9123456
        # Keys sorted deterministically in the serialized form.
        serialized = event.as_dict()["details"]
        assert list(serialized) == sorted(serialized)

    def test_long_strings_are_bounded(self) -> None:
        trace = _record(
            DecisionTrace("a"), TraceStage.ANALYSIS, EventKind.INFO,
            reason="y" * 5000, summary="s" * 5000,
        )
        event = trace.events[-1]
        assert len(event.summary) <= MAX_EVENT_DETAIL
        assert len(event.details["reason"]) <= MAX_EVENT_DETAIL


class TestNoInvention:
    def test_not_run_is_not_completed(self) -> None:
        trace = DecisionTrace("a2")
        trace.stage_not_run(
            TraceStage.ML_PREDICTION, "analysis ended earlier", after_stage="x"
        )
        event = trace.events[-1]
        assert event.kind is EventKind.NOT_RUN
        assert event.stage is TraceStage.ML_PREDICTION
        assert event.details["reason"] == "analysis ended earlier"
        # The derived nature is explicit in the summary.
        assert "ended before this stage" in event.summary

    def test_no_events_exist_if_none_recorded(self) -> None:
        trace = DecisionTrace("a3")
        assert trace.events == ()

    def test_withheld_and_unavailable_are_distinct_kinds(self) -> None:
        withheld = TraceEvent(
            TraceStage.ML_PREDICTION, EventKind.WITHHELD, at="t"
        )
        unavailable = TraceEvent(
            TraceStage.ML_PREDICTION, EventKind.UNAVAILABLE, at="t"
        )
        assert withheld.kind is not unavailable.kind
        assert EventKind.WITHHELD.value == "withheld"
        assert EventKind.UNAVAILABLE.value == "unavailable"
        assert EventKind.NOT_RUN.value == "not_run"
        assert EventKind.FAILED.value == "failed"


class TestBounds:
    def test_cap_is_enforced_with_an_explicit_marker(self) -> None:
        trace = DecisionTrace("a4")
        for index in range(MAX_TRACE_EVENTS + 3):
            trace.record(
                TraceStage.ANALYSIS,
                EventKind.INFO,
                summary=f"e{index}",
                at="2026-01-01T00:00:00+00:00",
            )
        assert trace.truncated is True
        assert len(trace.events) == MAX_TRACE_EVENTS
        markers = [e for e in trace.events if e.kind is EventKind.TRUNCATED]
        assert len(markers) == 1
        assert "cap reached" in markers[0].summary

    def test_terminal_event_evicts_oldest_instead_of_being_dropped(self) -> None:
        trace = DecisionTrace("a5")
        for _ in range(MAX_TRACE_EVENTS):
            trace.record(
                TraceStage.ANALYSIS, EventKind.INFO, at="t"
            )
        # Exactly at capacity, nothing has been dropped yet.
        assert trace.truncated is False
        assert len(trace.events) == MAX_TRACE_EVENTS
        # One over-cap ordinary event: truncation becomes explicit.
        trace.record(TraceStage.ANALYSIS, EventKind.INFO, at="t")
        assert trace.truncated is True
        assert len(trace.events) == MAX_TRACE_EVENTS
        markers = [e for e in trace.events if e.kind is EventKind.TRUNCATED]
        assert len(markers) == 1
        # A terminal failure after the cap must survive truncation.
        trace.record(
            TraceStage.ANALYSIS,
            EventKind.FAILED,
            "terminal failure",
            at="2026-01-01T01:00:00+00:00",
            terminal=True,
        )
        assert len(trace.events) == MAX_TRACE_EVENTS
        terminal = [e for e in trace.events if e.kind is EventKind.FAILED]
        assert len(terminal) == 1
        assert "terminal failure" in terminal[0].summary

    def test_events_never_exceed_the_cap_across_kinds(self) -> None:
        trace = DecisionTrace("a6")
        kinds = (EventKind.INFO, EventKind.COMPLETED, EventKind.FAILED)
        for index in range(MAX_TRACE_EVENTS * 3):
            trace.record(
                TraceStage.ANALYSIS, kinds[index % 3], at="t"
            )
        assert len(trace.events) <= MAX_TRACE_EVENTS


class TestSerialization:
    def test_round_trip(self) -> None:
        trace = DecisionTrace("a7")
        trace.record(
            TraceStage.ML_PREDICTION,
            EventKind.WITHHELD,
            "refusal",
            ml_error="unsupported",
            at="2026-01-01T00:00:00+00:00",
        )
        rebuilt = DecisionTrace.from_dict(trace.as_dict())
        assert rebuilt is not None
        assert rebuilt.analysis_id == "a7"
        assert rebuilt.events[0].kind is EventKind.WITHHELD
        assert rebuilt.events[0].details["ml_error"] == "unsupported"

    def test_deterministic_dict_strips_runtime_metadata(self) -> None:
        first, second = DecisionTrace("a8"), DecisionTrace("a8")
        _record(first, TraceStage.SUBMITTED, EventKind.INFO, file_type="pdf")
        _record(second, TraceStage.SUBMITTED, EventKind.INFO, file_type="pdf")
        assert first.deterministic_dict() == second.deterministic_dict()
        assert first.deterministic_dict() == json.loads(json.dumps(first.deterministic_dict()))

    def test_absent_or_corrupt_input_is_never_fabricated(self) -> None:
        assert DecisionTrace.from_dict(None) is None
        assert DecisionTrace.from_dict("garbage") is None
        assert DecisionTrace.from_dict({"events": "not-a-list"}) is None

    def test_corrupt_events_are_dropped_not_invented(self) -> None:
        rebuilt = DecisionTrace.from_dict(
            {
                "analysis_id": "a9",
                "events": [
                    {"stage": "ml_prediction", "kind": "completed",
                     "at": "2026-01-01T00:00:00+00:00"},
                    {"bogus": True},
                ],
            }
        )
        assert rebuilt is not None
        assert len(rebuilt.events) == 1

    def test_empty_serialized_trace_round_trips(self) -> None:
        rebuilt = DecisionTrace.from_dict(DecisionTrace("a10").as_dict())
        assert rebuilt is not None
        assert rebuilt.events == ()


class TestFailureTrace:
    def test_failure_trace_records_one_observed_fact(self) -> None:
        cause = RuntimeError("worker rejected the job")
        trace = DecisionTrace.__new__(DecisionTrace)
        from malguard.evidence.trace import failure_trace

        trace = failure_trace("a11", cause, "analyzer_error")
        assert len(trace.events) == 1
        event = trace.events[-1]
        assert event.kind is EventKind.FAILED
        assert event.details["error_kind"] == "analyzer_error"
        assert "worker rejected" in event.details["reason"]

    @pytest.mark.parametrize(
        ("frames", "expected_count"),
        [(None, 1), ([], 1)],
    )
    def test_failure_trace_always_exists_for_a_failure(
        self, frames, expected_count
    ) -> None:
        from malguard.evidence.trace import failure_trace

        trace = failure_trace("a12", ValueError("boom"))
        assert len(trace.events) == expected_count
        assert trace.events[0].stage is TraceStage.ANALYSIS
