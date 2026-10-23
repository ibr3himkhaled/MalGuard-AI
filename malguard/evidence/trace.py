"""Decision trace (M11 WS-C).

A versioned, bounded, ordered record of how one analysis reached its result,
built by the executor from facts it actually observes. It never invents
history: an event exists only where the pipeline produced one, and stages the
analysis never reached are recorded as ``not_run`` with a reason *derived
from the observed failure*, never as completed.

Event kinds (stable identifiers, not free text):

* ``completed``    -- the stage ran and produced output.
* ``failed``       -- the stage ran and failed (with a recorded reason).
* ``withheld``     -- a component deliberately declined to produce output for
  a compatibility/policy reason (e.g. the model never covered this format,
  the candidate is inactive). Supported, honest, distinct from failure.
* ``unavailable``  -- an external capability was missing (worker died,
  inference raised unexpectedly).
* ``not_run``      -- the analysis ended before this stage (recorded only as
  derived-with-reason metadata on the failure path).
* ``info``         -- observed lifecycle facts without success/failure shape.
* ``truncated``    -- the trace cap marker itself.

Bounds: at most ``MAX_TRACE_EVENTS`` events, every string value at most
``MAX_EVENT_DETAIL`` characters. When the cap is reached, a single
``truncated`` marker is appended and further non-terminal events are dropped;
a terminal event (verdict / analysis failure) always makes room by dropping
the *oldest non-terminal* event instead, so critical terminal information is
never silently lost -- truncation is itself represented.

The trace observes the analysis; it does not change it. Nothing here can
alter a verdict, a risk score, or a model input.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from malguard.common.versions import version_supported
from malguard.evidence.identity import VALID, execution_identity_state

#: Version of the trace contract itself. The analysis result it describes is
#: *not* defined here and must not change with it.
TRACE_VERSION = "1"

#: Hard cap on recorded events, reached only by a runaway pipeline. Generous:
#: a real analysis emits fewer than ten.
MAX_TRACE_EVENTS = 64

#: Per-string bound for summaries and detail values.
MAX_EVENT_DETAIL = 300


class TraceStage(str, Enum):
    """Stable stage identifiers. New stages may be appended; never renamed."""

    ANALYSIS = "analysis"
    SUBMITTED = "submitted"
    WORKER_DISPATCH = "worker_dispatch"
    FEATURE_EXTRACTION = "feature_extraction"
    STRUCTURAL_VALIDATION = "structural_validation"
    EXTRACTION_PROVENANCE = "extraction_provenance"
    FEATURE_DIAGNOSTICS = "feature_diagnostics"
    ML_PREDICTION = "ml_prediction"
    RISK_ASSESSMENT = "risk_assessment"
    VERDICT = "verdict"


class EventKind(str, Enum):
    """What happened at a stage. See module docstring for exact meanings."""

    COMPLETED = "completed"
    FAILED = "failed"
    WITHHELD = "withheld"
    UNAVAILABLE = "unavailable"
    NOT_RUN = "not_run"
    INFO = "info"
    TRUNCATED = "truncated"


def _bound_text(value: str) -> str:
    """Clamp a string to the detail bound. Never raises."""
    return value if len(value) <= MAX_EVENT_DETAIL else value[:MAX_EVENT_DETAIL]


def _sanitise_detail(details: dict[str, Any]) -> dict[str, Any]:
    """Keep small, safe, deterministic detail values.

    Strings are clamped, numbers/booleans kept, ``None`` dropped, anything
    else stringified and clamped. Keys are sorted so serialization is stable.
    """
    clean: dict[str, Any] = {}
    for key in sorted(details):
        value = details[key]
        if value is None or key in clean:
            continue
        if isinstance(value, bool):
            clean[key] = value
        elif isinstance(value, (int, float)):
            clean[key] = value
        elif isinstance(value, str):
            clean[key] = _bound_text(value)
        else:
            clean[key] = _bound_text(str(value))
    return clean


@dataclass(frozen=True)
class TraceEvent:
    """One observed pipeline event."""

    stage: TraceStage
    kind: EventKind
    summary: str = ""
    details: dict[str, Any] = field(default_factory=dict)
    #: Wall-clock recording time: runtime metadata, explicitly permitted to
    #: vary between otherwise identical runs. Present for correlation, absent
    #: from determinism assertions.
    at: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.stage, TraceStage):
            object.__setattr__(self, "stage", TraceStage(self.stage))
        if not isinstance(self.kind, EventKind):
            object.__setattr__(self, "kind", EventKind(self.kind))

    def as_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "stage": self.stage.value,
            "kind": self.kind.value,
        }
        if self.summary:
            payload["summary"] = _bound_text(self.summary)
        if self.details:
            payload["details"] = _sanitise_detail(self.details)
        if self.at:
            payload["at"] = self.at
        return payload

    @classmethod
    def from_dict(cls, data: Any) -> TraceEvent | None:
        """Rebuild one event, or ``None`` for anything undecodable."""
        if not isinstance(data, dict):
            return None
        try:
            details = data.get("details")
            return cls(
                stage=TraceStage(str(data["stage"])),
                kind=EventKind(str(data["kind"])),
                summary=str(data.get("summary", "")),
                details=dict(details) if isinstance(details, dict) else {},
                at=data.get("at"),
            )
        except (KeyError, TypeError, ValueError):
            return None


class DecisionTrace:
    """Ordered event record for one analysis.

    Recording is append-only and deterministic for identical recorded inputs:
    the only field allowed to differ is ``at`` (runtime metadata). Serialized
    comparisons that must be deterministic should compare
    :meth:`deterministic_dict`, which strips timestamps.
    """

    def __init__(self, analysis_id: str) -> None:
        self.analysis_id = str(analysis_id)
        self.truncated = False
        self._events: list[TraceEvent] = []

    # ------------------------------------------------------------- recording

    def record(
        self,
        stage: TraceStage | str,
        kind: EventKind | str,
        summary: str = "",
        *,
        at: str | None = None,
        terminal: bool = False,
        **details: Any,
    ) -> None:
        """Append one event, enforcing bounds.

        Runtime ``at`` defaults to "now"; tests may pass a fixed value.
        ``terminal`` marks events whose content must survive truncation (a
        final verdict or an analysis failure): under the cap a terminal event
        evicts the oldest non-marker event instead of being dropped.

        Bounds: until the cap is reached events append in order; past the cap
        a single ``truncated`` marker is inserted, ``truncated`` is set, and
        non-terminal events are dropped.
        """
        if at is None:
            at = datetime.now(timezone.utc).isoformat()
        if kind is EventKind.TRUNCATED and self.truncated:
            return
        if len(self._events) < MAX_TRACE_EVENTS:
            event = TraceEvent(
                stage=TraceStage(stage),
                kind=EventKind(kind),
                summary=_bound_text(summary) if summary else "",
                details=_sanitise_detail(details),
                at=at,
            )
            self._events.append(event)
            if kind is EventKind.TRUNCATED:
                self.truncated = True
            return
        # Cap reached: make truncation explicit, then either keep the event
        # (terminal: evict the oldest non-marker event to make room) or drop
        # it, with the drop represented by the marker -- never silent.
        self._enforce_cap(at)
        if kind is EventKind.TRUNCATED or not terminal:
            return
        for index, existing in enumerate(self._events):
            if existing.kind is not EventKind.TRUNCATED:
                self._events[index] = TraceEvent(
                    stage=TraceStage(stage),
                    kind=EventKind(kind),
                    summary=_bound_text(summary) if summary else "",
                    details=_sanitise_detail(details),
                    at=at,
                )
                return

    def _enforce_cap(self, at: str) -> None:
        """Mark truncation and guarantee exactly one marker event.

        Called only when the list is already at the cap. If no marker exists,
        the oldest non-marker event is evicted to make room for it, inserted
        at the front so the marker reads as "everything before here is gone".
        """
        self.truncated = True
        for event in self._events:
            if event.kind is EventKind.TRUNCATED:
                return
        del self._events[0]
        self._events.insert(
            0,
            TraceEvent(
                stage=TraceStage.ANALYSIS,
                kind=EventKind.TRUNCATED,
                summary="trace event cap reached; earlier events dropped",
                at=at,
            ),
        )

    def mark_truncated(self, at: str | None = None) -> None:
        """Record the cap marker exactly once (idempotent)."""
        self.record(
            TraceStage.ANALYSIS,
            EventKind.TRUNCATED,
            summary="trace event cap reached",
            at=at,
        )

    # ------------------------------------------------------------- shorthand

    def stage_not_run(
        self,
        stage: TraceStage | str,
        reason: str,
        *,
        after_stage: str,
    ) -> None:
        """Record that an analysis ended before this stage, with the reason.

        This is *derived* metadata: the stage genuinely never ran, and the
        reason is the already-observed upstream failure it was skipped by.
        """
        self.record(
            stage,
            EventKind.NOT_RUN,
            "analysis ended before this stage",
            after_stage=after_stage,
            reason=reason,
        )

    # ------------------------------------------------------------- accessors

    @property
    def events(self) -> tuple[TraceEvent, ...]:
        return tuple(self._events)

    def deterministic_dict(self) -> dict[str, Any]:
        """Serialized form without runtime timestamps (order-stable)."""
        return {
            "trace_version": TRACE_VERSION,
            "analysis_id": self.analysis_id,
            "truncated": self.truncated,
            "events": [
                {k: v for k, v in event.as_dict().items() if k != "at"}
                for event in self._events
            ],
        }

    def as_dict(self) -> dict[str, Any]:
        return {
            "trace_version": TRACE_VERSION,
            "analysis_id": self.analysis_id,
            "truncated": self.truncated,
            "events": [event.as_dict() for event in self._events],
        }

    @classmethod
    def from_dict(cls, data: Any) -> DecisionTrace | None:
        """Rebuild a trace from :meth:`as_dict` output.

        ``None`` when absent or malformed: a lost trace is never fabricated
        into a completed-looking one. A trace that declares a *different*
        trace version is refused as well (M14 WS-F): its events cannot be
        read with this contract's semantics. A trace that declares no
        version is a legacy record and is read as before.
        """
        if not isinstance(data, dict):
            return None
        if not version_supported(data, "trace_version", TRACE_VERSION):
            return None
        # M15 WS-C: the trace's identity must be a well-formed identifier,
        # not whatever str() makes of a corrupted value -- coercing an int or
        # a mapping into an id would silently rename the execution the trace
        # belongs to. A record whose identity does not survive the identity
        # contract degrades to "not readable" (the checker reports it as
        # trace_unreadable) rather than being rebuilt under a forged id.
        if execution_identity_state(data.get("analysis_id")).state != VALID:
            return None
        try:
            trace = cls(data["analysis_id"])
        except (KeyError, TypeError, ValueError):
            return None
        truncated = bool(data.get("truncated", False))
        rebuilt: list[TraceEvent] = []
        # Bound the scan: a payload may declare far more events than the
        # cap allows, and rebuilding all of them would make the reader's
        # cost unbounded. Only the head is scanned, which is where the
        # events that fit under the cap live (M14 WS-K).
        raw_events = data.get("events", [])
        if not isinstance(raw_events, list):
            return None
        for raw in raw_events[:MAX_TRACE_EVENTS * 4]:
            event = TraceEvent.from_dict(raw)
            if event is not None:
                rebuilt.append(event)
        # The explicit flag decides; a merely full list is not evidence of
        # truncation, and inflating the flag would fabricate history.
        trace.truncated = truncated
        trace._events = rebuilt[:MAX_TRACE_EVENTS]
        return trace


def failure_trace(
    analysis_id: str, cause: BaseException, error_kind: str | None = None
) -> DecisionTrace:
    """A minimal honest trace for failures that happened before recording.

    Used by the executor when an exception escapes the pipeline construction
    itself; it records exactly one observed fact -- the failure -- and inherits
    no events it did not see.
    """
    trace = DecisionTrace(analysis_id)
    trace.record(
        TraceStage.ANALYSIS,
        EventKind.FAILED,
        "analysis failed before result construction",
        error_kind=error_kind,
        reason=_bound_text(str(cause)) or type(cause).__name__,
    )
    return trace
