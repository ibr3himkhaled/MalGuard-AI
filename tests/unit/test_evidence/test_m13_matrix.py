"""M13 WS-H: adversarial failure-oriented integration matrix.

Compositions of the identified risks across the full pipeline that the
per-stage suites do not already synthesize. Scenario codes follow the M13
task list; scenarios fully covered elsewhere (A-E, F-K, L, M, U, Y, Z by the
M10/M11 suites and fixtures; O/Q/R/S by WS-C/WS-B) are referenced, not
re-run. Every case asserts a *contract property*: honest status, bounded
provenance, no stale cross-analysis data, no invention, no leaking payloads.

These are software-contract tests: no detection effectiveness is claimed.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import pytest

from malguard.evidence.consistency import ConsistencyReport, check_consistency
from malguard.ml.universal_features import flatten_features
from malguard.validation.extraction import ExtractionRecord, ExtractionStatus


def _result(**overrides: Any):
    from malguard.common.constants import AnalysisStatus
    from malguard.common.types import AnalysisResult

    defaults: dict[str, Any] = {
        "file_name": "sample.pdf",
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
        "ml_error": "withheld outside validated population",
    }
    defaults.update(overrides)
    return AnalysisResult(**defaults)


def _risk():
    class _R:
        score = 0.0
        level = "inconclusive"
        breakdown: list[Any] = []
        score_basis = "static analysis indicators only"
        model_confidence = None

    return _R()


def _codes(report: ConsistencyReport) -> list[str]:
    return [finding.code for finding in report.findings]


# --------------------------------------------------------------------------
# N+P: schema-shaped but policy-filled vector, honestly provenanced
# --------------------------------------------------------------------------


def test_scenario_NP_policy_filled_vector_is_named_not_normalized() -> None:
    """A malformed input can still produce schema-valid zeros (M9 channel).

    The vector itself is unchanged (inference-contract protection); what the
    provenance layer adds is *which* of those values are policy fills, and
    what the consistency layer requires is that the envelope never then
    claims COMPLETE.
    """
    collected: set[str] = set()
    vector = flatten_features({}, defaults_out=collected)
    # Non-empty raw record is what analysis would carry; begin with the
    # observed-vs-default split the extractor recorded.
    assert collected, "an empty raw record is policy-filled throughout"
    honest = {
        "envelope_version": "1",
        "status": "partial",
        "observed_names": sorted(vector),
        "defaulted_names": [],
        "unavailable_names": [],
        "default_value_names": sorted(collected)[:20],
        "contract_default_value_names": [],
    }
    # require-count truth: anything beyond the bounded first 20 stays unknown
    result = _result(
        features=vector,
        extraction_provenance=honest,
    )
    report = check_consistency(result)
    assert "extraction_overstated" not in _codes(report)
    assert "extraction_policy_fills" in _codes(report)
    assert "ml_withheld_static_only" in _codes(report)
    assert report.violation_count == 0


# --------------------------------------------------------------------------
# T: NaN / extreme values pass through extraction untouched by provenance
# --------------------------------------------------------------------------


def test_scenario_T_nonfinite_values_are_metadata_and_vector_neutral() -> None:
    raw = {"general": {"entropy": float("nan"), "size": 1e308}}
    without = flatten_features(raw)
    collected: set[str] = set()
    with_collector = flatten_features(raw, defaults_out=collected)
    assert without == with_collector
    # A present non-finite value is a (bad) measurement, not a policy fill:
    # nothing may be recorded as defaulted for *that* key. The remainder of
    # the (thin) raw record is policy-filled and honestly recorded.
    assert "entropy" not in collected
    assert collected <= set(without)
    # Provenance outputs are names only -- no NaN/inf can ride the record.
    from malguard.validation.extraction import build_extraction_record

    record = build_extraction_record(
        "pdf", without, default_value_names=["entropy"]
    )
    payload = record.as_dict()
    for value in payload.values():
        assert not isinstance(value, float)


# --------------------------------------------------------------------------
# W+X: corrupt trace / evidence payloads degrade to warnings, not success
# --------------------------------------------------------------------------


def test_scenario_WX_corrupt_observers_generate_warnings_not_success() -> None:
    result = _result(
        features={"entropy": 1.0},
        analysis_trace="not-a-dict",
        analysis_evidence=("also", "not-a-dict"),
        structural_validation={"status": "validated", "file_type": "pdf"},
    )
    report = check_consistency(result)
    assert "trace_unreadable" in _codes(report)
    assert "evidence_unreadable" in _codes(report)
    assert "trace_absent_for_completed" in _codes(report)
    assert report.violation_count == 0


def test_scenario_W_corrupt_trace_events_are_dropped_with_proof() -> None:
    trace = {
        "trace_version": "1",
        "analysis_id": "m13-t",
        "truncated": False,
        "events": ["garbage", {"stage": "nope", "kind": "nope"}],
    }
    result = _result(
        features={"entropy": 1.0}, analysis_trace=trace
    )
    report = check_consistency(result)
    codes = _codes(report)
    # Unreadable event entries are dropped by the trace contract; dropping
    # garbage never fabricates a contradiction, and no violation results.
    assert "stale_trace" not in codes
    assert "ml_completed_without_result" not in codes
    assert report.violation_count == 0


def test_scenario_W_corrupt_trace_payload_records_absence_not_failure() -> None:
    result = _result(
        features={"entropy": 1.0},
        analysis_trace="not-a-dict",
    )
    report = check_consistency(result)
    assert "trace_unreadable" in _codes(report)
    assert report.violation_count == 0


# --------------------------------------------------------------------------
# AD: legacy result without any provenance fields
# --------------------------------------------------------------------------


def test_scenario_AD_legacy_result_is_observably_and_differently_honest() -> None:
    legacy = _result(
        features={"entropy": 2.0},
        extraction_provenance=None,
        structural_validation=None,
    )
    report = check_consistency(legacy)
    assert "evidence_absent_for_completed" in _codes(report)
    assert report.violation_count == 0
    record = ExtractionRecord.from_dict(legacy.extraction_provenance)
    assert record is None, "absent provenance is absent, not fabricated"


# --------------------------------------------------------------------------
# AF: contradictory terminal status compositions
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("field_name", "value", "expected_code"),
    [
        ("ml_result", "present", "failed_with_inference"),
        ("features", "present", "failed_with_features"),
    ],
)
def test_scenario_AF_failed_terminal_rejects_success_wscopy(
    field_name: str, value: str, expected_code: str
) -> None:
    from malguard.common.constants import AnalysisStatus
    from malguard.common.types import MLResult

    overrides: dict[str, Any] = {
        "status": AnalysisStatus.FAILED.value,
        "ml_error": None,
    }
    if field_name == "ml_result":
        overrides["ml_result"] = MLResult(
            prediction=1,
            confidence=0.9,
            model_name="m",
            model_version="1",
            feature_importance={},
            feature_importance_kind="none",
            feature_importance_scope="global",
            feature_schema_id="s",
            schema_id="c",
        )
    else:
        overrides["features"] = {"entropy": 7.5}
    report = check_consistency(_result(**overrides))
    assert expected_code in _codes(report)


# --------------------------------------------------------------------------
# AG/AH: evaluation manifests with structural or label integrity failures
# (covered by tests/unit/test_eval/test_run_config_capture.py -- duplicate,
# unknown-label; here: the manifest poisoning vectors that are refused simply)
# --------------------------------------------------------------------------


def test_scenario_AH_manifest_refuses_unfamiliar_label_shape() -> None:
    raw = {
        "manifest_version": "1.0.0",
        "cases": [
            {
                "case_id": "x",
                "analysis_ref": "captured/x.json",
                "label": {"weaponized": True},  # absurd shape, refused hard
                "synthetic": True,
            }
        ],
    }
    with pytest.raises(ValueError):
        validate_manifest_from(raw)


def validate_manifest_from(raw: dict) -> list[Any]:
    from malguard.eval.manifest import validate_manifest

    return validate_manifest(raw)


def test_scenario_AG_manifest_refuses_version_drift() -> None:
    raw = {
        "manifest_version": "9.9.9",
        "cases": [
            {
                "case_id": "x",
                "analysis_ref": "captured/x.json",
                "label": "malicious",
                "synthetic": True,
            }
        ],
    }
    with pytest.raises(ValueError, match="manifest_version"):
        validate_manifest_from(raw)


def test_extraction_status_contract_is_complete_forfailures() -> None:
    with pytest.raises(ValueError, match="FAILED requires"):
        ExtractionRecord(
            analyzer="pdf",
            status=ExtractionStatus.FAILED,
            observed_names=(),
            extraction_error=None,
        )
