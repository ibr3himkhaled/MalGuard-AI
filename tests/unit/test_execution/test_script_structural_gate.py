"""A script's text model is withheld unless its structure was verified.

The reference run scored a BAT/PowerShell upload even though structural
validation had never run. Only ``validated`` (the sole state with
``downstream_eligible``) may reach the script model; every other state keeps
its own named reason.
"""

from __future__ import annotations

from types import SimpleNamespace

from malguard.execution.executor import AnalysisExecutor


def _reason(file_type: str, structural: dict | None | object) -> str | None:
    outcome = SimpleNamespace(structural=structural)
    return AnalysisExecutor._structural_withhold_reason(file_type, outcome)


def test_validated_script_is_eligible() -> None:
    assert (
        _reason(
            "script",
            {"status": "validated", "complete": True, "downstream_eligible": True},
        )
        is None
    )


def test_not_checked_script_is_withheld_with_its_state() -> None:
    reason = _reason(
        "script",
        {"status": "not_checked", "complete": False, "downstream_eligible": False},
    )
    assert reason is not None
    assert "not_checked" in reason
    assert "downstream_eligible=False" in reason


def test_invalid_script_is_withheld() -> None:
    reason = _reason(
        "script",
        {"status": "invalid", "complete": True, "downstream_eligible": False},
    )
    assert reason is not None
    assert "invalid" in reason


def test_missing_structural_record_is_withheld() -> None:
    reason = _reason("script", None)
    assert reason is not None
    assert "not performed" in reason


def test_other_file_types_are_not_gated_here() -> None:
    assert _reason("pe", {"status": "not_checked"}) is None


def test_validated_pdf_is_eligible() -> None:
    assert (
        _reason(
            "pdf",
            {"status": "validated", "complete": True, "downstream_eligible": True},
        )
        is None
    )


def test_recorded_invalid_pdf_structure_withholds_ml() -> None:
    reason = _reason(
        "pdf",
        {"status": "invalid", "complete": True, "downstream_eligible": False},
    )
    assert reason is not None
    assert "pdf structural validation is invalid" in reason


def test_pdf_without_a_recorded_structural_result_keeps_historical_behaviour() -> None:
    # Older records predate the PDF validator; they are not retroactively
    # withheld. A recorded non-validated state is what gates inference.
    assert _reason("pdf", None) is None


def _structural_trace_kind(status: str):
    from malguard.evidence.trace import DecisionTrace
    from malguard.execution.contracts import WorkerOutcome
    from malguard.execution.executor import AnalysisExecutor

    trace = DecisionTrace("trace-structural-status")
    AnalysisExecutor._record_worker_stages(
        trace,
        WorkerOutcome(ok=True, structural={"status": status}),
    )
    events = [
        e for e in trace.events if e.stage.value == "structural_validation"
    ]
    assert len(events) == 1
    return events[0].kind


def test_not_checked_structural_state_is_not_a_completed_stage() -> None:
    assert _structural_trace_kind("not_checked").value == "withheld"
    assert _structural_trace_kind("unsupported").value == "unavailable"
    assert _structural_trace_kind("invalid").value == "failed"
    assert _structural_trace_kind("validated").value == "completed"
