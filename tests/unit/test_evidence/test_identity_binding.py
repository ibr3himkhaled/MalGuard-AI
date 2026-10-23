"""WS-C + WS-E (M15): evidence bound to an execution, checked by the checker.

The decision trace and the evidence envelope are the two identity-bearing
records; the checker now validates the binding itself. Four findings exist,
each with a precise trigger and a non-trigger for legitimate behavior:

* ``missing_required_execution_identity`` (violation):
  a version-declaring record with no ``analysis_id``;
* ``legacy_identity_unavailable`` (warning): a record with neither a version
  declaration nor an identity -- legacy data, not tampering;
* ``invalid_execution_identity`` (violation): a present-but-malformed
  identity, never silently normalized into a different one;
* ``execution_identity_mismatch`` (violation): trace and envelope name
  different executions.

Nothing here changes any verdict or report shape beyond the additive
findings; the pre-existing codes (``stale_trace``, ``stale_evidence``,
``trace_unreadable``, ``evidence_unreadable``) keep their M13/M14 triggers.
"""

from __future__ import annotations

import uuid

from malguard.evidence.consistency import check_consistency
from malguard.evidence.envelope import AnalysisEvidence
from malguard.evidence.identity import execution_identity_state
from malguard.evidence.trace import DecisionTrace, failure_trace

_ID = "1d1a5f2a-0000-4000-8000-00000000m15x"


def _codes(report) -> list[str]:
    return [f.code for f in report.findings]


def _result(analysis_id: str, trace: dict | None, envelope: dict | None, **kw):
    """A minimal stand-in for a finished AnalysisResult (duck-typed, like the
    checker itself inspects)."""

    class _R:
        status = kw.get("status", "completed")
        ml_result = kw.get("ml_result", None)
        ml_error = kw.get("ml_error", "inference withheld: not covered")
        is_malicious = None
        features = kw.get("features", {})
        risk_result = type("_Rk", (), {"score": 0.0})()
        structural_validation = kw.get("structural_validation", None)
        extraction_provenance = kw.get("extraction_provenance", None)
        feature_diagnostics = None
        analysis_trace = trace
        analysis_evidence = envelope
        consistency_report = None
        verdict = "inconclusive"

    return _R()


def _trace_dict(analysis_id: str) -> dict:
    trace = DecisionTrace(analysis_id)
    return trace.as_dict()


def _envelope_dict(analysis_id: str) -> dict:
    envelope = AnalysisEvidence(analysis_id=analysis_id)
    return envelope.as_dict()


def _sectioned_envelope_dict(analysis_id: str) -> dict:
    """An envelope like the pipeline's: a structurally recorded section, so
    the M13 reference-comparison (``stale_evidence``) has a section to be
    about, and the identity-tagged payload is the shape it protects."""
    envelope = AnalysisEvidence(
        analysis_id=analysis_id,
        structural={
            "contract_version": "1.0.0",
            "file_type": "pdf",
            "status": "indeterminate",
            "complete": False,
            "checks": [],
        },
    )
    return envelope.as_dict()


def _ok_result(analysis_id: str, **kw):
    return _result(analysis_id, _trace_dict(analysis_id), _envelope_dict(analysis_id), **kw)


# ------------------------------------------------------ legitimate behavior


def test_matching_ids_produce_no_identity_findings() -> None:
    """The normal, honest shape: trace, envelope and the stored id agree.
    Nothing fires -- identity checks add no findings to a healthy record."""
    report = check_consistency(_ok_result(_ID), _ID)
    for code in (
        "missing_required_execution_identity",
        "legacy_identity_unavailable",
        "execution_identity_mismatch",
        "invalid_execution_identity",
        "stale_trace",
        "stale_evidence",
    ):
        assert code not in _codes(report)
    assert report.checked_at_stage_state["trace_identity_state"] == "valid"
    assert report.checked_at_stage_state["envelope_identity_state"] == "valid"


def test_identity_states_are_absent_friendly_when_records_are_missing() -> None:
    """A result with neither record reports no identity state at all rather
    than inventing one (the two fields stay empty -- identity absent)."""
    report = check_consistency(_result(_ID, None, None), None)
    assert report.checked_at_stage_state["trace_identity_state"] == ""
    assert report.checked_at_stage_state["envelope_identity_state"] == ""


def test_failed_execution_keeps_its_own_identity_without_findings() -> None:
    """A failed result carries the failure trace built for its own id: the
    identity survives the failure and provokes no identity finding."""
    trace = failure_trace(_ID, RuntimeError("analysis exploded")).as_dict()
    result = _result(_ID, trace, None, status="failed", ml_result=None, ml_error=None)
    result.features = {}
    report = check_consistency(result, _ID)
    codes = _codes(report)
    for code in (
        "invalid_execution_identity",
        "execution_identity_mismatch",
        "stale_trace",
    ):
        assert code not in codes
    assert report.checked_at_stage_state["trace_identity_state"] == "valid"


def test_partial_evidence_is_not_misclassified_as_corrupt() -> None:
    """A partial extraction (legitimate degradation) bound to its own
    execution provokes no identity finding -- partial is not stale."""
    envelope = AnalysisEvidence(analysis_id=_ID)
    result = _result(_ID, _trace_dict(_ID), envelope.as_dict(), features={})
    report = check_consistency(result, _ID)
    identity_codes = {
        "invalid_execution_identity",
        "execution_identity_mismatch",
        "missing_required_execution_identity",
        "legacy_identity_unavailable",
    }
    assert not identity_codes & set(_codes(report))


# ------------------------------------------------------------- the mismatch


def test_trace_envelope_disagreement_is_violation() -> None:
    """Trace says execution A, envelope says execution B: at least one of
    the two records does not belong to this analysis."""
    other = _sectioned_envelope_dict("99999999-aaaa-bbbb-cccc-dddddddddddd")
    report = check_consistency(_result(_ID, _trace_dict(_ID), other), _ID)
    assert "execution_identity_mismatch" in _codes(report)


def test_trace_envelope_agreement_does_not_need_a_reference() -> None:
    """Even with the stored reference unknown (analysis_id=None), two
    sibling records that agree about their execution are compatible."""
    report = check_consistency(_ok_result(_ID), None)
    assert "execution_identity_mismatch" not in _codes(report)


def test_one_wrong_record_reports_reference_and_sibling_violations() -> None:
    """When the envelope disagrees with both the reference id and the trace,
    two accurate statements hold at once: M13's ``stale_evidence`` names the
    reference contradiction, and M15's ``execution_identity_mismatch`` names
    the sibling contradiction. Neither hides a distinct one."""
    other = _sectioned_envelope_dict("99999999-aaaa-bbbb-cccc-dddddddddddd")
    report = check_consistency(_result(_ID, _trace_dict(_ID), other), _ID)
    codes = _codes(report)
    assert "stale_evidence" in codes
    assert "execution_identity_mismatch" in codes


def test_sibling_codes_fire_independently_of_the_reference() -> None:
    """Two sibling records disagreeing about their execution is reportable
    even when the checker has no reference id at all."""
    trace = _trace_dict(_ID)
    envelope = _envelope_dict("99999999-aaaa-bbbb-cccc-dddddddddddd")
    report = check_consistency(_result(_ID, trace, envelope), None)
    assert "execution_identity_mismatch" in _codes(report)


# ---------------------------------------------------- missing versus legacy


def test_version_declaring_record_without_identity_is_a_violation() -> None:
    """A trace that claims the contract (declares ``trace_version``) but
    carries no identity contradicts its own declaration."""
    trace = _trace_dict(_ID)
    trace.pop("analysis_id")
    report = check_consistency(_result(_ID, trace, None), _ID)
    assert "missing_required_execution_identity" in _codes(report)


def test_version_declaring_envelope_without_identity_is_a_violation() -> None:
    envelope = _envelope_dict(_ID)
    envelope.pop("analysis_id")
    report = check_consistency(_result(_ID, None, envelope), _ID)
    assert "missing_required_execution_identity" in _codes(report)


def test_record_with_neither_version_nor_identity_is_legacy_not_tampering() -> None:
    """Old or hand-written shapes get the documented legacy reading: a
    warning that the identity is unavailable, never an accusation."""
    report = check_consistency(
        _result(_ID, {"events": []}, {"sections": {}}), _ID
    )
    codes = _codes(report)
    assert "legacy_identity_unavailable" in codes
    assert "missing_required_execution_identity" not in codes


def test_legacy_record_states_are_reported_in_the_stage_state() -> None:
    report = check_consistency(
        _result(_ID, {"events": []}, {"sections": {}}), _ID
    )
    assert report.checked_at_stage_state["trace_identity_state"] == "missing"
    assert report.checked_at_stage_state["envelope_identity_state"] == "missing"


# ----------------------------------------------------------- malformed ids


def __malformed_cases():
    return [
        (12345, "type"),
        ("", "empty"),
        ("   ", "blank"),
        ("a" * 200, "oversized"),
        ("id\nbad", "control characters"),
    ]


def test_malformed_trace_identity_is_reported_not_normalized() -> None:
    """A malformed identity is named in the report and -- critically -- the
    serializer refuses to rebuild the record under a coerced id."""
    for raw, _desc in __malformed_cases():
        trace = _trace_dict(_ID)
        trace["analysis_id"] = raw
        report = check_consistency(_result(_ID, trace, None), _ID)
        assert "invalid_execution_identity" in _codes(report), raw
        assert report.checked_at_stage_state["trace_identity_state"] == "invalid"
        # No silent normalization: the value in the report's detail does not
        # appear as a "valid" string identity anywhere downstream.
        from malguard.evidence.trace import DecisionTrace as _DT

        assert _DT.from_dict(trace) is None


def test_non_string_identity_keeps_its_type_in_the_report() -> None:
    trace = _trace_dict(_ID)
    trace["analysis_id"] = {"forged": 1}
    report = check_consistency(_result(_ID, trace, None), _ID)
    finding = [f for f in report.findings if f.code == "invalid_execution_identity"][0]
    assert "expected a string" in finding.detail
    assert "forged" not in finding.detail


def test_malformed_envelope_identity_is_reported_not_normalized() -> None:
    for raw, _desc in __malformed_cases():
        envelope = _envelope_dict(_ID)
        envelope["analysis_id"] = raw
        report = check_consistency(_result(_ID, None, envelope), _ID)
        assert "invalid_execution_identity" in _codes(report), raw
        assert report.checked_at_stage_state["envelope_identity_state"] == "invalid"
        # The serializer refuses too: no envelope rewritten with a forged id.
        assert AnalysisEvidence.from_dict(envelope) is None


# ------------------------------------------------- serializer-side refusal


def test_trace_serializer_refuses_coerced_identity() -> None:
    """Before M15 a non-string analysis_id was str()-coerced and the trace
    rebuilt under that forged string. The refinement refuses instead; the
    identity that honest producers emit is unchanged."""
    data = _trace_dict(_ID)
    data["analysis_id"] = 987654
    assert DecisionTrace.from_dict(data) is None
    data2 = _trace_dict(_ID)
    data2["analysis_id"] = str(uuid.uuid4())
    rebuilt = DecisionTrace.from_dict(data2)
    assert rebuilt is not None and rebuilt.analysis_id == data2["analysis_id"]


def test_trace_serializer_still_reads_legacy_versionless_records_with_ids() -> None:
    """M14's version gate semantics are preserved: a record declaring no
    version is read as before -- and it is readable because it *has* a
    well-formed identity."""
    data = _trace_dict(_ID)
    data.pop("trace_version")
    rebuilt = DecisionTrace.from_dict(data)
    assert rebuilt is not None
    assert rebuilt.analysis_id == _ID


def test_envelope_serializer_refuses_coerced_identity() -> None:
    data = _envelope_dict(_ID)
    data["analysis_id"] = 5.5
    assert AnalysisEvidence.from_dict(data) is None


def test_identity_state_of_a_real_uuid_is_valid() -> None:
    value = str(uuid.uuid4())
    assert execution_identity_state(value).state == "valid"
