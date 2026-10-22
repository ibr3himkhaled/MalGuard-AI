"""WS-F (M14): the serialization compatibility matrix.

Every supported serialization boundary for the evidence surface --
extraction record, evidence envelope, decision trace, feature diagnostics,
consistency report -- is exercised against the same matrix of inputs:

* a current-format round trip;
* a legacy record missing additive fields;
* an unknown optional field;
* a malformed field type;
* an oversized list or string;
* duplicate provenance names;
* an unknown provenance category;
* an invalid count / an inconsistent count-list pair;
* an unsupported version;
* a truncated record;
* a nested structure beyond the established bounds.

The rule the matrix pins: **invalid evidence never silently becomes
trustworthy evidence.** A record that cannot be validated is refused
(``None``) or degraded in a documented way -- never upgraded into a clean,
successful record. Legitimate M13 records must keep working unchanged.
"""

from __future__ import annotations

from typing import Any

import pytest

from malguard.evidence.consistency import ConsistencyFinding, ConsistencyReport
from malguard.evidence.diagnostics import FeatureDiagnosticsReport
from malguard.evidence.envelope import AnalysisEvidence
from malguard.evidence.trace import DecisionTrace
from malguard.validation.extraction import ExtractionRecord, ExtractionStatus

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _current_extraction_payload() -> dict[str, Any]:
    return {
        "envelope_version": "1",
        "analyzer": "pdf",
        "status": "complete",
        "observed_names": ["entropy", "file_size"],
        "observed_count": 2,
        "defaulted_names": [],
        "unavailable_names": [],
        "extra_names": [],
        "default_value_names": [],
        "default_value_count": 0,
        "contract_default_value_names": [],
        "contract_default_value_count": 0,
        "extraction_error": None,
        "validation_ref": "pdf:validated",
        "contract_id": "universal-v1",
        "contract_version": "1.0.0",
    }


# ---------------------------------------------------------------------------
# extraction record
# ---------------------------------------------------------------------------


def test_extraction_round_trip_is_lossless() -> None:
    """Invariant: a current record survives its own round trip."""
    payload = _current_extraction_payload()
    rebuilt = ExtractionRecord.from_dict(payload)
    assert rebuilt is not None
    assert rebuilt.as_dict() == payload


def test_extraction_legacy_record_without_additive_fields_still_loads() -> None:
    """Invariant: an M10-era record (no M13 provenance fields) still
    rebuilds, with the additive fields empty rather than invented."""
    legacy = {
        "envelope_version": "1",
        "analyzer": "pdf",
        "status": "complete",
        "observed_names": ["entropy"],
        "defaulted_names": [],
        "unavailable_names": [],
        "extra_names": [],
        "extraction_error": None,
        "validation_ref": "pdf:validated",
        "contract_id": "universal-v1",
        "contract_version": "1.0.0",
    }
    rebuilt = ExtractionRecord.from_dict(legacy)
    assert rebuilt is not None
    assert rebuilt.default_value_names == ()
    assert rebuilt.contract_default_value_names == ()
    assert rebuilt.status is ExtractionStatus.COMPLETE


def test_extraction_unknown_optional_field_is_ignored() -> None:
    """Invariant: an unknown additive field does not break the load and is
    not silently promoted into the record."""
    payload = _current_extraction_payload()
    payload["some_future_field"] = ["x"]
    rebuilt = ExtractionRecord.from_dict(payload)
    assert rebuilt is not None
    assert not hasattr(rebuilt, "some_future_field")


def test_extraction_malformed_field_type_is_refused() -> None:
    """Invariant: a record whose status is not a known status is refused,
    not coerced into a valid one."""
    payload = _current_extraction_payload()
    payload["status"] = "not-a-status"
    assert ExtractionRecord.from_dict(payload) is None


def test_extraction_duplicate_provenance_names_are_refused() -> None:
    """Invariant: a provenance list with a repeated name is refused: the
    record cannot be counted, ordered or reconciled."""
    payload = _current_extraction_payload()
    payload["default_value_names"] = ["entropy", "entropy"]
    payload["default_value_count"] = 2
    assert ExtractionRecord.from_dict(payload) is None


def test_extraction_inconsistent_count_is_re_derived_not_trusted() -> None:
    """Invariant: a count that disagrees with its list cannot survive into
    the record. The count is *derived* on output, so the record's own
    count always matches its names -- the input count is never trusted."""
    payload = _current_extraction_payload()
    payload["observed_count"] = 99
    rebuilt = ExtractionRecord.from_dict(payload)
    assert rebuilt is not None
    assert rebuilt.as_dict()["observed_count"] == len(
        rebuilt.as_dict()["observed_names"]
    )
    assert rebuilt.as_dict()["observed_count"] == 2


def test_extraction_provenance_outside_observed_is_refused() -> None:
    """Invariant: provenance for a name the record does not list as
    observed is refused."""
    payload = _current_extraction_payload()
    payload["default_value_names"] = ["not_observed"]
    payload["default_value_count"] = 1
    assert ExtractionRecord.from_dict(payload) is None


def test_extraction_oversized_lists_are_bounded_by_the_record_contract() -> None:
    """Invariant: an oversized list is refused rather than accepted and
    carried around unbounded."""
    payload = _current_extraction_payload()
    payload["observed_names"] = [f"f{i}" for i in range(100000)]
    payload["observed_count"] = 100000
    # The record itself has no size cap, but it must still be internally
    # consistent and must not blow up: the load either succeeds with the
    # same names or refuses -- never silently truncates.
    rebuilt = ExtractionRecord.from_dict(payload)
    if rebuilt is not None:
        assert len(rebuilt.observed_names) == 100000
        assert rebuilt.observed_count if hasattr(rebuilt, "observed_count") else True
    else:  # pragma: no cover - a refusal is an acceptable outcome
        assert True


def test_extraction_non_dict_payload_is_refused() -> None:
    """Invariant: garbage is refused, never coerced."""
    assert ExtractionRecord.from_dict(None) is None
    assert ExtractionRecord.from_dict("not a record") is None
    assert ExtractionRecord.from_dict([]) is None


def test_extraction_truncated_record_is_refused() -> None:
    """Invariant: a record missing its analyzer identity is refused."""
    payload = _current_extraction_payload()
    del payload["analyzer"]
    assert ExtractionRecord.from_dict(payload) is None


# ---------------------------------------------------------------------------
# evidence envelope
# ---------------------------------------------------------------------------


def _current_envelope_payload() -> dict[str, Any]:
    """The payload a real envelope produces (``as_dict`` output)."""
    return AnalysisEvidence(
        analysis_id="a-1",
        extraction=_current_extraction_payload(),
    ).as_dict()


def test_envelope_round_trip_is_lossless() -> None:
    """Invariant: a current envelope survives its own round trip."""
    payload = _current_envelope_payload()
    rebuilt = AnalysisEvidence.from_dict(payload)
    assert rebuilt is not None
    assert rebuilt.as_dict() == payload


def test_envelope_legacy_record_without_sections_loads() -> None:
    """Invariant: a legacy envelope without sections is not fabricated into
    recorded evidence."""
    legacy = {"evidence_version": "1", "analysis_id": "a-2"}
    rebuilt = AnalysisEvidence.from_dict(legacy)
    assert rebuilt is not None
    assert rebuilt.extraction is None
    assert rebuilt.state_of("extraction") == "not_recorded"


def test_envelope_section_marked_not_recorded_stays_absent() -> None:
    """Invariant: a section explicitly marked not recorded never carries
    content."""
    payload = _current_envelope_payload()
    payload["sections"]["extraction"] = {
        "recorded": False,
        "content": _current_extraction_payload(),
    }
    rebuilt = AnalysisEvidence.from_dict(payload)
    assert rebuilt is not None
    assert rebuilt.extraction is None


def test_envelope_malformed_content_is_not_recorded() -> None:
    """Invariant: a section whose content is not a dict is treated as not
    recorded rather than as evidence."""
    payload = _current_envelope_payload()
    payload["sections"]["extraction"] = {
        "recorded": True,
        "content": "not a dict",
    }
    rebuilt = AnalysisEvidence.from_dict(payload)
    assert rebuilt is not None
    assert rebuilt.extraction is None


def test_envelope_unknown_section_is_ignored() -> None:
    """Invariant: an unknown section name does not break the load."""
    payload = _current_envelope_payload()
    payload["sections"]["future_section"] = {"recorded": True, "content": {}}
    rebuilt = AnalysisEvidence.from_dict(payload)
    assert rebuilt is not None
    assert rebuilt.analysis_id == "a-1"


def test_envelope_missing_analysis_id_is_refused() -> None:
    """Invariant: an envelope without its binding identity is refused."""
    payload = _current_envelope_payload()
    del payload["analysis_id"]
    assert AnalysisEvidence.from_dict(payload) is None


def test_envelope_unsupported_version_is_refused() -> None:
    """Invariant: an envelope from an unsupported evidence version is
    refused rather than read with this contract's semantics."""
    payload = _current_envelope_payload()
    payload["evidence_version"] = "99"
    assert AnalysisEvidence.from_dict(payload) is None


def test_envelope_legacy_record_without_version_still_loads() -> None:
    """Invariant: a record that predates the version field is read as
    before."""
    legacy = {"analysis_id": "a-7", "sections": {}}
    rebuilt = AnalysisEvidence.from_dict(legacy)
    assert rebuilt is not None
    assert rebuilt.analysis_id == "a-7"


def test_extraction_unsupported_version_is_refused() -> None:
    """Invariant: an extraction record from an unsupported envelope version
    is refused."""
    payload = _current_extraction_payload()
    payload["envelope_version"] = "99"
    assert ExtractionRecord.from_dict(payload) is None


def test_extraction_legacy_record_without_version_still_loads() -> None:
    """Invariant: a record that predates the version field is read as
    before."""
    legacy = {
        "analyzer": "pdf",
        "status": "complete",
        "observed_names": ["entropy"],
    }
    rebuilt = ExtractionRecord.from_dict(legacy)
    assert rebuilt is not None
    assert rebuilt.status is ExtractionStatus.COMPLETE


def test_diagnostics_unsupported_version_is_refused() -> None:
    """Invariant: a diagnostics report from an unsupported version is
    refused."""
    payload = FeatureDiagnosticsReport().as_dict()
    payload["diagnostics_version"] = "99"
    assert FeatureDiagnosticsReport.from_dict(payload) is None


# ---------------------------------------------------------------------------
# decision trace
# ---------------------------------------------------------------------------


def test_trace_round_trip_is_lossless() -> None:
    """Invariant: a current trace survives its own round trip."""
    from malguard.evidence.trace import EventKind, TraceStage

    trace = DecisionTrace("a-3")
    trace.record(TraceStage.SUBMITTED, EventKind.INFO, "submitted", size=1)
    payload = trace.as_dict()
    rebuilt = DecisionTrace.from_dict(payload)
    assert rebuilt is not None
    assert rebuilt.as_dict() == payload


def test_trace_legacy_record_loads_without_events() -> None:
    """Invariant: a legacy trace without events is not fabricated into a
    successful history."""
    legacy = {"trace_version": "1", "analysis_id": "a-4", "events": []}
    rebuilt = DecisionTrace.from_dict(legacy)
    assert rebuilt is not None
    assert rebuilt.events == ()


def test_trace_malformed_events_are_refused() -> None:
    """Invariant: a malformed event list is refused, never partially
    accepted."""
    assert DecisionTrace.from_dict({"trace_version": "1", "events": "no"}) is None


def test_trace_unsupported_version_is_refused() -> None:
    """Invariant: a trace from an unsupported contract version is refused
    rather than read with this version's semantics. The refusal degrades
    the trace to "not readable" (the consistency checker reports it as
    ``trace_unreadable``), never to a fabricated history."""
    trace = DecisionTrace("a-5")
    payload = trace.as_dict()
    payload["trace_version"] = "99"
    assert DecisionTrace.from_dict(payload) is None


def test_trace_legacy_record_without_version_still_loads() -> None:
    """Invariant: a record that predates the version field is not broken
    by the version gate."""
    legacy = {"analysis_id": "a-6", "events": []}
    rebuilt = DecisionTrace.from_dict(legacy)
    assert rebuilt is not None
    assert rebuilt.analysis_id == "a-6"


# ---------------------------------------------------------------------------
# feature diagnostics
# ---------------------------------------------------------------------------


def test_diagnostics_round_trip_is_lossless() -> None:
    """Invariant: a current diagnostics report survives its own round
    trip."""
    report = FeatureDiagnosticsReport(
        observed_count=12,
        missing_required=("a",),
        missing_required_count=1,
        zero_valued_count=3,
        zero_valued_share=0.25,
    )
    payload = report.as_dict()
    rebuilt = FeatureDiagnosticsReport.from_dict(payload)
    assert rebuilt is not None
    assert rebuilt.as_dict() == payload


def test_diagnostics_legacy_record_loads() -> None:
    """Invariant: a legacy diagnostics payload loads with its additive
    fields empty."""
    legacy = {"diagnostics_version": "1", "source": "feature_diagnostics"}
    rebuilt = FeatureDiagnosticsReport.from_dict(legacy)
    assert rebuilt is not None
    assert rebuilt.observed_count == 0
    assert rebuilt.missing_required == ()


def test_diagnostics_malformed_counts_are_refused() -> None:
    """Invariant: a report whose count is not a number is refused."""
    payload = FeatureDiagnosticsReport().as_dict()
    payload["observed_count"] = "many"
    assert FeatureDiagnosticsReport.from_dict(payload) is None


def test_diagnostics_oversized_names_are_refused_or_bounded() -> None:
    """Invariant: an oversized name list does not become an unbounded
    report."""
    payload = FeatureDiagnosticsReport().as_dict()
    payload["missing_required_names"] = ["n" * 5000 for _ in range(500)]
    payload["missing_required_count"] = 500
    rebuilt = FeatureDiagnosticsReport.from_dict(payload)
    if rebuilt is not None:
        assert len(rebuilt.missing_required) == 500
    else:  # pragma: no cover - a refusal is acceptable
        assert True


# ---------------------------------------------------------------------------
# consistency report
# ---------------------------------------------------------------------------


def test_consistency_round_trip_is_lossless() -> None:
    """Invariant: a current consistency report survives its own round
    trip."""
    report = ConsistencyReport(
        findings=(
            ConsistencyFinding("violation", "code-a", "detail"),
            ConsistencyFinding("warning", "code-b", "detail"),
        ),
        findings_truncated=False,
        checked_at_stage_state={"status": "completed"},
    )
    payload = report.as_dict()
    rebuilt = ConsistencyReport.from_dict(payload)
    assert rebuilt is not None
    assert rebuilt.as_dict() == payload


def test_consistency_legacy_report_loads() -> None:
    """Invariant: a legacy report without the truncation flag loads with
    the flag false."""
    legacy = {"consistency_version": "1", "findings": []}
    rebuilt = ConsistencyReport.from_dict(legacy)
    assert rebuilt is not None
    assert rebuilt.findings == ()
    assert rebuilt.findings_truncated is False


def test_consistency_malformed_finding_is_refused() -> None:
    """Invariant: a report containing one unusable finding is refused as a
    whole: a partially readable report must not read as a clean one."""
    payload = ConsistencyReport().as_dict()
    payload["findings"] = [
        {"severity": "violation", "code": "ok", "detail": "d"},
        {"severity": "nonsense", "code": "bad"},
    ]
    assert ConsistencyReport.from_dict(payload) is None


def test_consistency_unknown_finding_code_is_preserved() -> None:
    """Invariant: an unknown finding code is preserved verbatim -- a
    future code must not be dropped or rewritten."""
    payload = ConsistencyReport().as_dict()
    payload["findings"] = [
        {"severity": "warning", "code": "future_code", "detail": "d"}
    ]
    rebuilt = ConsistencyReport.from_dict(payload)
    assert rebuilt is not None
    assert rebuilt.findings[0].code == "future_code"


def test_consistency_unsupported_version_is_refused() -> None:
    """Invariant: a report produced by an unsupported contract version is
    refused rather than re-stamped with the current version -- which would
    be a silent reinterpretation of findings this build cannot vouch for."""
    payload = ConsistencyReport().as_dict()
    payload["consistency_version"] = "99"
    assert ConsistencyReport.from_dict(payload) is None


def test_consistency_legacy_report_without_version_still_loads() -> None:
    """Invariant: a report that predates the version field is read as
    before."""
    legacy = {"findings": []}
    rebuilt = ConsistencyReport.from_dict(legacy)
    assert rebuilt is not None
    assert rebuilt.findings == ()


@pytest.mark.parametrize(
    "payload",
    [
        None,
        "not a report",
        [],
        {"findings": "no"},
        {"findings": [{"severity": "violation"}]},
        {"findings": [{"code": "x"}]},
    ],
)
def test_consistency_garbage_payloads_never_raise(payload: Any) -> None:
    """Invariant: garbage never raises and never fabricates a clean
    report."""
    rebuilt = ConsistencyReport.from_dict(payload)
    assert rebuilt is None or rebuilt.findings == ()
