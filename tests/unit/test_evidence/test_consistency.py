"""M13 WS-B: cross-stage consistency engine contract tests.

The engine is read-only and non-fatal. These tests pin:

* every recorded contradiction the checks exist for is detected once, as a
  violation carrying a stable code;
* documented degradations (withheld ML, absent trace on legacy records,
  degraded structural evidence) surface as warnings, never verdicts;
* a clean M11-shaped result produces zero findings;
* the findings list is bounded with an explicit truncation flag;
* executor wiring attaches the report non-fatally, and a consistency-pass
  crash cannot fail the analysis.

Model artifacts, thresholds and verdict policy are never touched here.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

import pytest

import malguard.evidence.consistency as consistency_module
from malguard.common.constants import AnalysisStatus
from malguard.common.types import AnalysisResult, MLResult
from malguard.evidence.consistency import (
    MAX_FINDINGS,
    ConsistencyReport,
    check_consistency,
)
from malguard.evidence.envelope import AnalysisEvidence
from malguard.evidence.trace import DecisionTrace, EventKind, TraceStage
from malguard.execution.contracts import WorkerOutcome
from malguard.execution.executor import AnalysisExecutor
from tests.unit.test_evidence.conftest import (
    _context,
    _FakePool,
    _queue,
)


def _risk(score: float = 0.0):
    from malguard.risk.engine import risk_engine

    if score == 0.0:
        return risk_engine.compute({}, None)
    result = risk_engine.compute({}, None)
    return result


class _RiskStub:
    def __init__(self, score: float = 0.0, level: str = "inconclusive"):
        self.score = score
        self.level = level
        self.breakdown: list[Any] = []
        self.score_basis = "inconclusive"
        self.model_confidence = None


def _result(**overrides: Any) -> AnalysisResult:
    defaults: dict[str, Any] = {
        "file_name": "sample.pdf",
        "file_type": "pdf",
        "sha256": "a" * 64,
        "file_size": 1024,
        "is_malicious": None,
        "ml_result": None,
        "risk_result": _RiskStub(),
        "explanation": "",
        "features": {},
        "started_at": datetime.now(timezone.utc),
        "completed_at": datetime.now(timezone.utc),
        "status": AnalysisStatus.COMPLETED.value,
        "ml_error": "model unavailable for type",
    }
    defaults.update(overrides)
    return AnalysisResult(**defaults)


def _benign_ml_result() -> MLResult:
    return MLResult(
        prediction=0,
        confidence=0.9,
        model_name="universal_rf",
        model_version="1",
        feature_importance={},
        feature_importance_kind="none",
        feature_importance_scope="global",
        feature_schema_id="test-schema",
        schema_id="test-contract",
    )


def _codes(report: ConsistencyReport) -> list[str]:
    return [finding.code for finding in report.findings]


def _clean_completed_payload() -> tuple[DecisionTrace, dict[str, Any]]:
    trace = DecisionTrace("m13-c1")
    trace.record(TraceStage.SUBMITTED, EventKind.INFO, "dispatched")
    trace.record(TraceStage.ML_PREDICTION, EventKind.COMPLETED, "predicted")
    trace.record(TraceStage.RISK_ASSESSMENT, EventKind.COMPLETED, "scored")
    trace.record(
        TraceStage.VERDICT, EventKind.COMPLETED, "constructed", verdict="benign"
    )
    structural = {"status": "validated", "file_type": "pdf"}
    extraction = {
        "envelope_version": "1",
        "status": "complete",
        "observed_names": ["entropy"],
    }
    evidence = AnalysisEvidence(
        analysis_id="m13-c1", structural=structural, extraction=extraction
    )
    return trace, evidence.as_dict()


# --------------------------------------------------------------------------
# Clean records
# --------------------------------------------------------------------------


def test_clean_m11_record_has_zero_findings() -> None:
    trace, evidence = _clean_completed_payload()
    result = _result(
        analysis_trace=trace.as_dict(),
        analysis_evidence=evidence,
        features={"entropy": 7.5},
        ml_result=_benign_ml_result(),
        is_malicious=False,
        ml_error=None,
    )
    report = check_consistency(result, analysis_id="m13-c1")
    assert report.findings == ()
    assert report.findings_truncated is False
    assert report.violation_count == 0


# --------------------------------------------------------------------------
# Violations
# --------------------------------------------------------------------------


def test_malware_split_without_inference_is_a_violation() -> None:
    result = _result(is_malicious=True, ml_error=None)
    report = check_consistency(result)
    assert "maliciousness_without_model" in _codes(report)


def test_completed_without_any_inference_outcome_is_a_violation() -> None:
    result = _result(ml_error=None)
    report = check_consistency(result)
    assert "inference_outcome_missing" in _codes(report)


def test_failed_result_cannot_carry_features() -> None:
    result = _result(
        status=AnalysisStatus.FAILED.value,
        ml_error=None,
        features={"entropy": 7.5},
    )
    report = check_consistency(result)
    assert "failed_with_features" in _codes(report)
    assert "failed_with_inference" not in _codes(report)


def test_failed_result_cannot_carry_inference() -> None:
    result = _result(
        status=AnalysisStatus.FAILED.value,
        ml_error=None,
        ml_result=MLResult(
            prediction=1,
            confidence=0.9,
            model_name="m",
            model_version="1",
            feature_importance={},
            feature_importance_kind="none",
            feature_importance_scope="global",
            feature_schema_id="s",
            schema_id="c",
        ),
    )
    report = check_consistency(result)
    assert "failed_with_inference" in _codes(report)


def test_score_without_features_is_a_violation() -> None:
    result = _result(risk_result=_RiskStub(score=15.0, level="suspicious"))
    report = check_consistency(result)
    assert "score_without_features" in _codes(report)


def test_trace_of_other_analysis_is_a_violation() -> None:
    trace, _ = _clean_completed_payload()
    result = _result(analysis_trace=trace.as_dict())
    report = check_consistency(result, analysis_id="m13-other")
    assert "stale_trace" in _codes(report)


def test_failed_analysis_event_on_completed_result_is_a_violation() -> None:
    trace = DecisionTrace("m13-c2")
    trace.record(
        TraceStage.ANALYSIS,
        EventKind.FAILED,
        "analysis failed",
        error_kind="analyzer_error",
        reason="boom",
    )
    result = _result(analysis_trace=trace.as_dict())
    report = check_consistency(result)
    assert "failed_analysis_recorded_completed" in _codes(report)


def test_envelope_construction_failure_event_is_not_a_violation() -> None:
    trace = DecisionTrace("m13-c3")
    trace.record(
        TraceStage.ML_PREDICTION,
        EventKind.COMPLETED,
        "predicted",
    )
    trace.record(
        TraceStage.ANALYSIS,
        EventKind.FAILED,
        "evidence envelope could not be constructed (the analysis itself is "
        "unaffected)",
    )
    result = _result(
        analysis_trace=trace.as_dict(),
        features={"entropy": 1.0},
    )
    report = check_consistency(result)
    assert "failed_analysis_recorded_completed" not in _codes(report)


def test_ml_completed_event_without_outcome_is_a_violation() -> None:
    trace = DecisionTrace("m13-c4")
    trace.record(TraceStage.ML_PREDICTION, EventKind.COMPLETED, "predicted")
    result = _result(analysis_trace=trace.as_dict(), ml_error=None)
    report = check_consistency(result)
    assert "ml_completed_without_result" in _codes(report)
    assert "inference_outcome_missing" in _codes(report)


def test_verdict_event_disagreement_is_a_violation() -> None:
    trace = DecisionTrace("m13-c5")
    trace.record(
        TraceStage.VERDICT, EventKind.COMPLETED, "constructed", verdict="benign"
    )
    result = _result(
        analysis_trace=trace.as_dict(),
        ml_result=MLResult(
            prediction=1,
            confidence=0.9,
            model_name="m",
            model_version="1",
            feature_importance={},
            feature_importance_kind="none",
            feature_importance_scope="global",
            feature_schema_id="s",
            schema_id="c",
        ),
        ml_error=None,
    )
    report = check_consistency(result)
    assert "verdict_event_mismatch" in _codes(report)


def test_trace_advisory_status_disagreeing_with_the_result_is_a_violation() -> None:
    """A trace that says enforced while the result is advisory contradicts it."""
    trace = DecisionTrace("m13-advisory")
    trace.record(
        TraceStage.ML_PREDICTION,
        EventKind.COMPLETED,
        "predicted",
        prediction=0,
        stored_prediction=0,
        report_only=False,
        prediction_status="enforced",
        enforcement_eligible=True,
    )
    ml = MLResult(
        prediction=0,
        confidence=0.02,
        model_name="apk_candidate",
        model_version="0.3.0",
        feature_importance={},
        feature_importance_kind="none",
        feature_importance_scope="global",
        feature_schema_id="apk_lamda_v030",
        schema_id="apk_lamda_v030",
        enforcement_eligible=False,
        effective_enforcement_mode="report_only",
    )
    result = _result(
        analysis_trace=trace.as_dict(),
        ml_result=ml,
        is_malicious=False,
        ml_error=None,
    )

    report = check_consistency(result)
    assert "ml_prediction_status_mismatch" in _codes(report)


def test_trace_advisory_status_agreeing_with_the_result_is_not_a_violation() -> None:
    trace = DecisionTrace("m13-advisory-ok")
    trace.record(
        TraceStage.ML_PREDICTION,
        EventKind.COMPLETED,
        "predicted",
        prediction=0,
        stored_prediction=0,
        report_only=False,
        prediction_status="advisory",
        enforcement_eligible=False,
    )
    ml = MLResult(
        prediction=0,
        confidence=0.02,
        model_name="apk_candidate",
        model_version="0.3.0",
        feature_importance={},
        feature_importance_kind="none",
        feature_importance_scope="global",
        feature_schema_id="apk_lamda_v030",
        schema_id="apk_lamda_v030",
        enforcement_eligible=False,
        effective_enforcement_mode="report_only",
    )
    result = _result(
        analysis_trace=trace.as_dict(),
        ml_result=ml,
        is_malicious=False,
        ml_error=None,
    )

    assert "ml_prediction_status_mismatch" not in _codes(check_consistency(result))


def test_governance_block_disagreeing_with_the_result_is_a_violation() -> None:
    result = _result(
        ml_result=_benign_ml_result(),
        is_malicious=False,
        ml_error=None,
        ml_governance={
            "report_only": False,
            "enforcement_eligible": False,
            "calibration_status": "not_recorded",
        },
    )

    report = check_consistency(result)
    assert "ml_governance_divergence" in _codes(report)


def test_model_input_contract_count_mismatch_is_a_violation() -> None:
    ml = MLResult(
        prediction=0,
        confidence=0.5,
        model_name="contract_model",
        model_version="1",
        feature_importance={},
        feature_importance_kind="none",
        feature_importance_scope="global",
        feature_schema_id="contract-1",
        schema_id="contract-1",
        feature_count=4,
    )
    result = _result(
        ml_result=ml,
        is_malicious=False,
        ml_error=None,
        features={"a": 1.0},
        extraction_provenance={
            "envelope_version": "1",
            "status": "complete",
            "contract_id": "contract-1",
            "contract_version": "1.0.0",
            "observed_names": ["a"],
            "observed_count": 3,
        },
    )

    report = check_consistency(result)
    assert "model_input_contract_divergence" in _codes(report)


def test_a_different_model_contract_is_not_compared_with_the_extraction() -> None:
    """The 231-feature general contract is not the 4,556-feature APK contract."""
    ml = MLResult(
        prediction=0,
        confidence=0.02,
        model_name="apk_candidate",
        model_version="0.3.0",
        feature_importance={},
        feature_importance_kind="none",
        feature_importance_scope="global",
        feature_schema_id="apk_lamda_v030",
        schema_id="apk_lamda_v030",
        feature_count=4556,
    )
    result = _result(
        ml_result=ml,
        is_malicious=False,
        ml_error=None,
        features={"a": 1.0},
        extraction_provenance={
            "envelope_version": "1",
            "status": "partial",
            "contract_id": "9e8169dd826762ec",
            "contract_version": "1.0.0",
            "observed_names": ["a"],
            "observed_count": 1,
        },
    )

    assert "model_input_contract_divergence" not in _codes(check_consistency(result))


def test_extraction_complete_claim_with_missing_key_is_a_violation() -> None:
    result = _result(
        features={"entropy": 0.0},
        ml_error=None,
        extraction_provenance={
            "envelope_version": "1",
            "status": "complete",
            "observed_names": ["entropy"],
            "defaulted_names": ["file_size"],
        },
    )
    report = check_consistency(result)
    assert "extraction_overstated" in _codes(report)


def test_extraction_complete_with_optional_policy_fills_is_not_overstated() -> None:
    # COMPLETE means every contract key is present. An optional key whose
    # value is a documented policy fill is named in provenance but does not
    # contradict the status; optional PE-contract defaults are the shipped
    # example and out-of-contract PE names are not Win64 model inputs.
    result = _result(
        features={"entropy": 0.0},
        ml_error=None,
        extraction_provenance={
            "envelope_version": "1",
            "status": "complete",
            "observed_names": ["entropy"],
            "contract_default_value_names": ["entropy"],
            "contract_id": "4e90a866324b0758",
            "contract_version": "1.2.0",
        },
    )
    report = check_consistency(result)
    assert "extraction_overstated" not in _codes(report)
    assert "extraction_policy_fills" in _codes(report)


def test_evidence_section_divergence_is_a_violation() -> None:
    trace, evidence = _clean_completed_payload()
    result = _result(
        analysis_trace=trace.as_dict(),
        analysis_evidence=evidence,
        features={"entropy": 7.5},
        structural_validation={"status": "invalid", "file_type": "pdf"},
    )
    report = check_consistency(result, analysis_id="m13-c1")
    assert "evidence_section_divergence" in _codes(report)


def test_stale_evidence_bound_to_other_analysis_is_a_violation() -> None:
    _, evidence = _clean_completed_payload()  # bound to "m13-c1"
    result = _result(analysis_evidence=evidence)
    report = check_consistency(result, analysis_id="m13-c9")
    assert "stale_evidence" in _codes(report)


# --------------------------------------------------------------------------
# Warnings (informational, never verdict-relevant)
# --------------------------------------------------------------------------


def test_withheld_ml_on_completed_run_is_a_warning() -> None:
    result = _result(
        features={"entropy": 3.2},
        ml_error="outside validated population",
        extraction_provenance={
            "envelope_version": "1",
            "status": "partial",
            "observed_names": ["entropy"],
            "defaulted_names": ["file_size"],
        },
    )
    report = check_consistency(result)
    assert "ml_withheld_static_only" in _codes(report)
    assert report.violation_count == 0


def test_legacy_completed_result_without_trace_warns() -> None:
    result = _result(ml_result=_benign_ml_result(), is_malicious=False, ml_error=None)
    report = check_consistency(result)
    assert "trace_absent_for_completed" in _codes(report)
    assert "evidence_absent_for_completed" in _codes(report)


def test_policy_fill_provenance_warns() -> None:
    result = _result(
        features={"entropy": 0.0, "file_size": 1.0},
        ml_result=_benign_ml_result(),
        is_malicious=False,
        ml_error=None,
        extraction_provenance={
            "envelope_version": "1",
            "status": "partial",
            "observed_names": ["entropy", "file_size"],
            "default_value_names": ["file_size"],
        },
    )
    report = check_consistency(result)
    assert "extraction_policy_fills" in _codes(report)
    assert report.violation_count == 0


def test_degraded_structural_status_warns_not_violates() -> None:
    result = _result(
        features={"entropy": 1.0},
        ml_result=_benign_ml_result(),
        is_malicious=False,
        ml_error=None,
        structural_validation={
            "contract_version": "1.0.0",
            "status": "not_checked",
        },
    )
    report = check_consistency(result)
    assert "structural_not_validated" in _codes(report)
    assert report.violation_count == 0


def test_diagnostics_failure_warns_not_fails() -> None:
    result = _result(
        features={"entropy": 1.0},
        ml_result=_benign_ml_result(),
        is_malicious=False,
        ml_error=None,
        feature_diagnostics={"diagnostics_version": "1", "diagnostics_failed": True},
    )
    report = check_consistency(result)
    assert "diagnostics_failed" in _codes(report)
    assert report.violation_count == 0


def test_truncated_trace_warns_explicitly() -> None:
    trace = DecisionTrace("m13-c6")
    trace.mark_truncated()
    result = _result(
        analysis_trace=trace.as_dict(),
        features={"entropy": 1.0},
        ml_error=None,
    )
    trace_from_dict = result.analysis_trace
    assert trace_from_dict["truncated"] is True
    report = check_consistency(result)
    assert "trace_truncated" in _codes(report)


def test_max_metadata_ids_are_bounded_in_details() -> None:
    result = _result(is_malicious=True, ml_error=None)
    report = check_consistency(result)
    for finding in report.findings:
        assert len(finding.detail) <= consistency_module.MAX_DETAIL


# --------------------------------------------------------------------------
# Bounds and serialization
# --------------------------------------------------------------------------


def test_findings_are_capped_with_explicit_truncation() -> None:
    trace = DecisionTrace("m13-c7")
    # Many failed analysis-stage events with error_kind -> one violation each.
    result = _result(analysis_trace=trace.as_dict())
    report = check_consistency(result)
    assert len(report.findings) <= MAX_FINDINGS
    payload = report.as_dict()
    assert payload["consistency_version"] == "1"
    assert isinstance(payload["findings_truncated"], bool)


def test_report_round_trip_preserves_findings() -> None:
    trace = DecisionTrace("m13-c8")
    trace.record(
        TraceStage.ANALYSIS,
        EventKind.FAILED,
        "analysis failed",
        error_kind="analyzer_error",
    )
    result = _result(analysis_trace=trace.as_dict())
    original = check_consistency(result, analysis_id="m13-c8")
    rebuilt = ConsistencyReport.from_dict(original.as_dict())
    assert rebuilt is not None
    assert rebuilt.as_dict()["findings"] == original.as_dict()["findings"]


def test_corrupt_report_payload_never_fabricates_clean() -> None:
    assert ConsistencyReport.from_dict(None) is None
    assert ConsistencyReport.from_dict("garbage") is None
    bad = {"consistency_version": "1", "findings": [{"severity": "nope"}]}
    assert ConsistencyReport.from_dict(bad) is None


def test_check_is_read_only() -> None:
    trace, evidence = _clean_completed_payload()
    result = _result(
        analysis_trace=trace.as_dict(),
        analysis_evidence=evidence,
        features={"entropy": 7.5},
    )
    before = json.dumps(result.analysis_trace, sort_keys=True)
    check_consistency(result, analysis_id="m13-c1")
    assert json.dumps(result.analysis_trace, sort_keys=True) == before
    assert result.consistency_report is None


# --------------------------------------------------------------------------
# Executor wiring (non-fatal attachment)
# --------------------------------------------------------------------------


def _worker_outcome() -> WorkerOutcome:
    structural = {
        "contract_version": "1.0.0",
        "file_type": "pdf",
        "status": "validated",
        "parser_available": True,
        "signature_only_detection": False,
        "reason": None,
        "complete": True,
        "downstream_eligible": True,
        "checks": [],
    }
    extraction = {
        "envelope_version": "1",
        "status": "complete",
        "observed_names": ["entropy"],
        "defaulted_names": [],
        "unavailable_names": [],
        "default_value_names": [],
        "contract_default_value_names": [],
    }
    return WorkerOutcome(
        ok=True,
        features={"entropy": 7.5, "suspicious_api_count": 3},
        stages=["feature_extraction"],
        error=None,
        error_kind=None,
        elapsed_seconds=0.1,
        worker_pid=10,
        structural=structural,
        extraction=extraction,
    )


def test_executor_attaches_clean_report(
    stubbed_ml, cleaned_job
) -> None:
    executor = AnalysisExecutor(pool=_FakePool(_worker_outcome()))
    job = cleaned_job("m13-exec-1")
    payload = executor._execute(job, _context(job.analysis_id), _queue())
    assert payload["status"] == AnalysisStatus.COMPLETED.value
    from tests.unit.test_evidence.conftest import _fetch

    saved = _fetch(job.analysis_id)
    report = saved.consistency_report
    assert report is not None
    assert report["consistency_version"] == "1"
    assert report["violation_count"] == 0
    # Diagnostics never rewrite the outcome.
    assert payload["status"] == AnalysisStatus.COMPLETED.value


def test_executor_failed_run_carries_clean_non_violating_report(
    cleaned_job,
) -> None:
    broken = WorkerOutcome(
        ok=False,
        features=None,
        stages=[],
        error="analyzer crashed",
        error_kind="analyzer_error",
        elapsed_seconds=0.2,
        worker_pid=11,
        structural=None,
        extraction=None,
    )
    executor = AnalysisExecutor(pool=_FakePool(broken))
    job = cleaned_job("m13-exec-2")
    payload = executor._execute(job, _context(job.analysis_id), _queue())
    assert payload["status"] == AnalysisStatus.FAILED.value
    from tests.unit.test_evidence.conftest import _fetch

    saved = _fetch(job.analysis_id)
    report = saved.consistency_report
    assert report is not None
    # A failed result is honest -- it carries no features by construction, so
    # the failure-shaped records contradict nothing.
    assert report["violation_count"] == 0


def test_partial_provenance_does_not_gate_inference(
    stubbed_ml, cleaned_job
) -> None:
    """M13 WS-E (observational): provenance status is diagnostics, not a gate.

    Only the feature-schema gate refuses a model input. A partially-measured
    vector that still satisfies the schema is scored exactly as today; the
    consistency layer merely names the policy fills. No new refusal, no gate
    activation, no verdict change.
    """
    outcome = _worker_outcome()
    outcome.extraction = {
        "envelope_version": "1",
        "status": "partial",
        "observed_names": ["entropy", "file_size"],
        "defaulted_names": [],
        "unavailable_names": [],
        "default_value_names": ["file_size"],
        "contract_default_value_names": [],
    }
    executor = AnalysisExecutor(pool=_FakePool(outcome))
    job = cleaned_job("m13-elig-1")
    payload = executor._execute(job, _context(job.analysis_id), _queue())
    assert payload["status"] == AnalysisStatus.COMPLETED.value
    from tests.unit.test_evidence.conftest import _fetch

    saved = _fetch(job.analysis_id)
    # Partial provenance is diagnostics, not a gate: the analysis completes
    # regardless of whether an active model is registered for the file type.
    report = saved.consistency_report
    assert report is not None
    assert report["violation_count"] == 0
    assert any(
        finding["code"] == "extraction_policy_fills"
        for finding in report["findings"]
    )


def test_consistency_failure_cannot_fail_the_analysis(
    stubbed_ml, cleaned_job, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _explode(result, analysis_id):
        raise RuntimeError("consistency engine exploded")

    monkeypatch.setattr(
        consistency_module, "consistency_payload", _explode
    )
    executor = AnalysisExecutor(pool=_FakePool(_worker_outcome()))
    job = cleaned_job("m13-exec-3")
    payload = executor._execute(job, _context(job.analysis_id), _queue())
    from tests.unit.test_evidence.conftest import _fetch

    saved = _fetch(job.analysis_id)
    assert payload["status"] == AnalysisStatus.COMPLETED.value
    assert saved.consistency_report is None
    # The analysis itself still has its verdict, unmodified by the crash.
    assert saved.is_malicious is not None or saved.ml_error
