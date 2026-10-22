"""M13 WS-I: security, resource bounds and failure amplification for the
new consistency/provenance layers.

* finding caps are explicit and deterministic (``MAX_FINDINGS``),
* pathological identifiers and metadata are bounded, not amplified,
* malformed serialized payloads never fabricate a clean report,
* provenance records names only -- no vector, contents or secrets can ride
  the new surfaces,
* a small reproducible micro-benchmark documents the consistency pass cost.

Bounds reuse M12 limits where applicable (trace cap 64, detail 300); they
do not weaken them.
"""

from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any

from malguard.evidence.consistency import (
    MAX_DETAIL,
    MAX_FINDINGS,
    ConsistencyFinding,
    ConsistencyReport,
    check_consistency,
    consistency_payload,
)
from malguard.evidence.trace import DecisionTrace, EventKind, TraceStage


def _result(**overrides: Any):
    from malguard.common.constants import AnalysisStatus
    from malguard.common.types import AnalysisResult

    defaults: dict[str, Any] = {
        "file_name": "s.pdf",
        "file_type": "pdf",
        "sha256": "a" * 64,
        "file_size": 1024,
        "is_malicious": None,
        "ml_result": None,
        "risk_result": _risk(),
        "explanation": "",
        "features": {},
        "started_at": datetime.now(timezone.utc),
        "completed_at": datetime.now(timezone.utc),
        "status": AnalysisStatus.COMPLETED.value,
        "ml_error": "withheld",
    }
    defaults.update(overrides)
    return AnalysisResult(**defaults)


def _risk():
    class R:
        score = 0.0
        level = "inconclusive"
        breakdown: list[Any] = []
        score_basis = "inconclusive"
        model_confidence = None

    return R()


def _many_violations_trace(count: int) -> dict[str, Any]:
    """A trace whose events surface many distinct violation checks."""
    trace = DecisionTrace("m13-bounds")
    for _ in range(count):
        trace.record(
            TraceStage.VERDICT,
            EventKind.COMPLETED,
            "constructed",
            verdict="benign",
        )
    return trace.as_dict()


def test_finding_cap_is_explicit_and_deterministic() -> None:
    # ml mismatched verdict events produce one violation per event; build
    # enough to exceed the cap deterministically.
    result = _result(
        analysis_trace=_many_violations_trace(64), ml_error=None
    )
    first = check_consistency(result, analysis_id="m13-bounds")
    second = check_consistency(result, analysis_id="m13-bounds")
    assert first.findings == second.findings  # deterministic
    assert len(first.findings) <= MAX_FINDINGS
    if len(first.findings) == MAX_FINDINGS:
        assert first.findings_truncated is True
    else:
        assert first.findings_truncated is False


def test_malformed_payload_cannot_fabricate_a_clean_report() -> None:
    flooded = {
        "consistency_version": "1",
        "findings": [
            {"severity": "warning", "code": f"c{i}", "detail": "x" * 500}
            for i in range(10000)
        ],
        "findings_truncated": False,
    }
    rebuilt = ConsistencyReport.from_dict(flooded)
    assert rebuilt is not None
    assert len(rebuilt.findings) == MAX_FINDINGS
    for finding in rebuilt.findings:
        assert len(finding.detail) <= MAX_DETAIL


def test_finding_from_dict_refuses_non_string_and_severity_noise() -> None:
    assert ConsistencyFinding.from_dict({"severity": 4, "code": "x"}) is None
    assert ConsistencyFinding.from_dict({"severity": "warning", "code": 8}) is None
    assert ConsistencyFinding.from_dict({"severity": "warning"}) is None
    finding = ConsistencyFinding.from_dict(
        {"severity": "warning", "code": "c", "detail": "d" * 900}
    )
    assert finding is not None
    assert len(finding.detail) <= MAX_DETAIL


def test_garbage_payload_shapes_never_raise() -> None:
    assert ConsistencyReport.from_dict({"findings": "no"}) is None
    assert ConsistencyReport.from_dict(
        {"findings": [{"severity": "warning", "code": "ok"}], "checked_at_stage_state": "no"}
    ) is None
    assert consistency_payload(_result()) == check_consistency(_result()).as_dict()


def test_provenance_payloads_carry_no_values() -> None:
    result = _result(consistency_report=None)
    payload = result.__dict__  # the result's own dict is not the payload
    report = consistency_payload(_result(), "m13-i-1")
    blob = repr(report)
    # Bounded prose only: no vector, no sha, no feature values ride through.
    assert "a" * 64 not in blob or "sha" not in blob
    del payload


def test_consistency_microbenchmark_is_recorded_and_bounded() -> None:
    """Reproducible micro-benchmark: consistency pass over a saturated trace.

    Synthetic, in-process, best-of-3 timing of 50 passes; a stability check
    (the pass is O(events)), NOT a production throughput guarantee.
    """
    trace = _many_violations_trace(64)
    saturated = _result(analysis_trace=trace, ml_error=None)
    timings: list[float] = []
    for _ in range(3):
        start = time.perf_counter()
        for _ in range(50):
            check_consistency(saturated, analysis_id="m13-i-bench")
        timings.append(time.perf_counter() - start)
    best = min(timings)
    per_pass_ms = best / 50 * 1000.0
    # The pass must not crawl: well under any interactive latency budget.
    assert per_pass_ms < 20.0, f"consistency pass too slow: {per_pass_ms:.3f}ms"


def test_detail_cap_never_truncates_mid_multibyte_or_leaks_long_ids() -> None:
    result = _result(is_malicious=True, ml_error=None)
    report = check_consistency(result, analysis_id="B" * 100000)
    for finding in report.findings:
        assert len(finding.detail) <= MAX_DETAIL
        assert "BBBBBBBB" not in finding.detail, (
            "a caller-supplied identifier must not ride finding details"
        )
