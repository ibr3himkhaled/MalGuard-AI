"""Analysis state consistency: language, completion and coverage (27 scenarios).

Every case is a controlled fixture or a synthetic record. No submitted script is
executed anywhere in this file: deobfuscation is a static decode, and the
end-to-end case feeds the executor a worker frame built from the same static
extractors the worker uses.

Scenario numbers refer to the task brief:
  1-7   language metadata
  8-14  completion-state semantics
  15-21 evidence coverage
  22-27 end-to-end consistency
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

import pytest
from pydantic import ValidationError

from malguard.analyzers.deobfuscation import DeobfuscationEngine
from malguard.analyzers.script.features import (
    detect_embedded_interpreters,
    extract_script_features,
)
from malguard.api.analysis_store import OBSERVABILITY_FIELDS, _observability_payload
from malguard.api.presentation import build_analysis_response
from malguard.api.schemas import AnalysisResponse
from malguard.common.types import AnalysisResult, MLResult, RiskFinding, RiskResult, Severity
from malguard.evidence.consistency import check_consistency
from malguard.execution import executor as executor_module
from malguard.execution.contracts import AnalysisJob, WorkerOutcome
from malguard.execution.executor import AnalysisExecutor, JobContext
from malguard.ml.script_features import detect_script_type
from malguard.risk.engine import RiskEngine
from malguard.security_intelligence.models import EngineStatus
from malguard.security_intelligence.risk_engine import ExtendedRiskEngine

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "scripts"
BATCH_SHA = "6e6c27fb068b41e3250b0c14b7d6dd46ea3faba486591717b84bcd14f445fd44"


def _deob(name: str):
    return DeobfuscationEngine().deobfuscate_file(
        FIXTURES / name, file_type="script", analysis_id="fixture"
    )


def _baseline() -> RiskResult:
    return RiskResult(
        score=30.0,
        level="medium",
        breakdown=[
            RiskFinding(
                factor_name="Suspicious API Imports",
                contribution=30.0,
                description="Import table matched suspicious indicators",
                severity=Severity.MEDIUM,
                category="behavioral",
            )
        ],
        score_basis="static",
    )


def _coverage(
    statuses: dict[str, str],
    *,
    extraction: str | None,
    structural: str | None,
    file_type: str | None = None,
    model_state: str | None = None,
    ml_inference_status: str | None = None,
):
    return ExtendedRiskEngine().assess(
        {},
        None,
        baseline_risk_result=_baseline(),
        engine_statuses=statuses,
        extraction=None if extraction is None else {"status": extraction},
        structural=None if structural is None else {"status": structural},
        file_type=file_type,
        model_state=model_state,
        ml_inference_status=ml_inference_status,
    )


def _result(**overrides) -> AnalysisResult:
    base = dict(
        file_name="system-optimization.bat",
        file_type="script",
        sha256=BATCH_SHA,
        file_size=10786,
        is_malicious=None,
        ml_result=None,
        risk_result=RiskEngine().compute({}, None),
        explanation="",
        features={},
        started_at=datetime(2026, 12, 16, tzinfo=timezone.utc),
        completed_at=datetime(2026, 12, 16, tzinfo=timezone.utc),
        status="completed",
    )
    base.update(overrides)
    return AnalysisResult(**base)


def _legacy_language_result(**overrides) -> AnalysisResult:
    return _result(
        ml_error=(
            "PowerShell AI inference skipped: unsupported_language "
            "(detected language: batch)"
        ),
        ml_governance={
            "inference": {
                "inference_status": "unsupported_language",
                "detected_language": "batch",
                "language_eligible": False,
            }
        },
        deobfuscation={
            "detected_language": "powershell",
            "status": "detected",
            "decoded": True,
            "decoded_usable_text": False,
            "decoded_size": 24,
            "techniques_applied": ["base64"],
            "extracted_strings_count": 0,
            "original_content_preserved": True,
            "layers": [{"source_location": "offset:140"}],
        },
        structural_validation={"status": "validated", "complete": True},
        extraction_provenance={
            "status": "partial",
            "defaulted_names": [],
            "default_value_names": [
                "dangerous_function_count",
                "has_download",
                "has_exec",
                "has_iex",
            ],
        },
        **overrides,
    )


def _si_coverage(coverage: dict, analysis_id: str = "state-fixture") -> dict:
    return {
        "analysis_id": analysis_id,
        "extended_risk": {"coverage": coverage},
    }


# ---------------------------------------------------------------- language 1-7


def test_01_pure_batch_is_batch_and_has_no_embedded_interpreter():
    payload = _deob("pure_batch.bat").to_dict()

    assert payload["primary_language"] == "batch"
    assert payload["detected_language"] == "batch"
    assert payload["embedded_interpreters"] == []
    assert payload["decoded_content_language"] is None


def test_02_batch_invoking_powershell_keeps_batch_primary():
    result = _deob("batch_with_powershell.bat")
    payload = result.to_dict()

    assert payload["primary_language"] == "batch"
    assert payload["embedded_interpreters"] == ["powershell"]
    assert payload["decoder_language"] == "powershell"
    assert payload["detected_language"] == "batch"


def test_03_pure_powershell_file_is_powershell():
    payload = _deob("pure_powershell.ps1").to_dict()

    assert payload["primary_language"] == "powershell"
    assert payload["embedded_interpreters"] == []
    assert payload["detected_language"] == "powershell"


def test_04_powershell_text_without_invocation_is_not_embedded():
    result = _deob("batch_powershell_text_only.bat")
    payload = result.to_dict()

    assert payload["primary_language"] == "batch"
    assert payload["embedded_interpreters"] == []
    assert payload["status"] == "not_detected"
    assert payload["decoded"] is False


def test_05_base64_usable_text_gets_a_decoded_content_language():
    result = DeobfuscationEngine().deobfuscate_content(
        '$payload = "V3JpdGUtSG9zdCAiZGVjb2RlZCBwYXlsb2FkIg=="\n',
        file_type="script",
        detected_language="powershell",
        primary_language="powershell",
    )
    payload = result.to_dict()

    assert payload["decoded"] is True
    assert payload["decoded_usable_text"] is True
    assert payload["decoded_content_language"] == "powershell"
    assert payload["decoded_content_language_reason"] == "usable_decoded_text"


def test_06_base64_unusable_bytes_get_no_language():
    result = DeobfuscationEngine().deobfuscate_content(
        '$blob = "AAEC//6AgZCRoKGwscDB0NHg4fA=="\n',
        file_type="script",
        detected_language="powershell",
        primary_language="powershell",
    )
    payload = result.to_dict()

    assert payload["decoded"] is True
    assert payload["decoded_usable_text"] is False
    assert payload["decoded_content_language"] is None
    assert payload["decoded_content_language_reason"] == "decoded_bytes_not_usable_text"


def test_07_unknown_language_is_not_invented():
    result = _deob("unknown_language.txt")
    payload = result.to_dict()

    assert payload["primary_language"] == "unknown"
    assert payload["embedded_interpreters"] == []
    assert payload["decoder_language"] is None


def test_07b_ml_routing_uses_the_same_primary_language():
    content = (FIXTURES / "batch_with_powershell.bat").read_bytes()
    detected, _score, _evidence = detect_script_type(content, "batch_with_powershell.bat")

    assert detected == _deob("batch_with_powershell.bat").to_dict()["primary_language"]


def test_07c_embedded_detector_ignores_comments_echo_and_strings():
    text = (FIXTURES / "batch_powershell_text_only.bat").read_text(encoding="utf-8")

    assert detect_embedded_interpreters(text, "batch") == []


# -------------------------------------------------------------- completion 8-14


def _coverage_3_of_3(
    extraction: str = "partial",
    structural: str = "validated",
    *,
    ml_status: str = "unsupported_language",
    model_state: str = "withheld",
) -> dict:
    return _coverage(
        {
            "yara": EngineStatus.COMPLETED_NO_FINDINGS.value,
            "ioc": EngineStatus.COMPLETED_WITH_FINDINGS.value,
            "deobfuscator": EngineStatus.COMPLETED_WITH_FINDINGS.value,
            "capa": EngineStatus.UNSUPPORTED_INPUT.value,
            "attck": EngineStatus.NOT_APPLICABLE.value,
            "misp": EngineStatus.NOT_CONFIGURED.value,
        },
        extraction=extraction,
        structural=structural,
        file_type="script",
        model_state=model_state,
        ml_inference_status=ml_status,
    ).coverage


def test_08_completed_with_complete_extraction_is_complete():
    coverage = _coverage_3_of_3(
        extraction="complete", ml_status="predicted", model_state="advisory"
    )
    response = build_analysis_response(
        "state-08",
        _result(
            ml_result=MLResult(
                prediction=0,
                confidence=0.1,
                model_name="script-model",
                model_version="1.0",
            ),
            structural_validation={"status": "validated", "complete": True},
            extraction_provenance={"status": "complete"},
            analysis_evidence={"security_intelligence": _si_coverage(coverage)},
        ),
    )

    assert response.completion.workflow_status == "completed"
    assert response.completion.static_extraction == "complete"
    assert response.completion.analysis_complete is True
    assert response.completion.ml_coverage == "executed"
    assert response.completion.overall_evidence_completeness == "complete"


def test_09_completed_with_partial_extraction_is_not_complete():
    coverage = _coverage_3_of_3(extraction="partial")
    response = build_analysis_response(
        "state-09",
        _result(
            extraction_provenance={"status": "partial"},
            structural_validation={"status": "validated", "complete": True},
            analysis_evidence={"security_intelligence": _si_coverage(coverage)},
            ml_governance={
                "inference": {
                    "inference_status": "unsupported_language",
                    "detected_language": "batch",
                }
            },
        ),
    )

    assert response.completion.workflow_status == "completed"
    assert response.completion.static_extraction == "partial"
    assert response.completion.analysis_complete is False
    assert response.completion.overall_evidence_completeness == "partial"
    assert response.status == "completed"


def test_10_static_analysis_with_ml_withheld_is_not_a_failure():
    coverage = _coverage_3_of_3()
    response = build_analysis_response(
        "state-10", _legacy_language_result(analysis_evidence={"security_intelligence": _si_coverage(coverage)})
    )

    assert response.completion.workflow_status == "completed"
    assert response.completion.ml_status == "unsupported_language"
    assert response.completion.ml_coverage == "withheld_unsupported_language"
    assert response.completion.overall_evidence_completeness == "partial"
    assert "policy-filled" in (response.completion.static_extraction_reason or "")
    assert response.static_analysis_status != "unavailable"


def test_11_worker_failure_keeps_completion_unknown():
    response = build_analysis_response(
        "state-11",
        _result(
            status="failed",
            error="worker rejected the job",
            completed_at=None,
            structural_validation=None,
            extraction_provenance=None,
        ),
    )

    assert response.completion.workflow_status == "failed"
    assert response.completion.overall_evidence_completeness == "unknown"
    assert response.completion.analysis_complete is False


def test_12_extraction_failure_is_not_reported_as_complete():
    coverage = _coverage_3_of_3(extraction="failed", structural="validated")
    response = build_analysis_response(
        "state-12",
        _result(
            extraction_provenance={"status": "failed", "extraction_error": "parse error"},
            structural_validation={"status": "validated", "complete": True},
            analysis_evidence={"security_intelligence": _si_coverage(coverage)},
        ),
    )

    assert response.completion.static_extraction == "failed"
    assert response.completion.analysis_complete is False
    assert response.completion.overall_evidence_completeness == "partial"


def test_13_unavailable_optional_engine_is_excluded_not_failed():
    coverage = _coverage(
        {
            "yara": EngineStatus.COMPLETED_NO_FINDINGS.value,
            "ioc": EngineStatus.COMPLETED_WITH_FINDINGS.value,
            "deobfuscator": EngineStatus.COMPLETED_WITH_FINDINGS.value,
            "capa": EngineStatus.UNSUPPORTED_INPUT.value,
            "attck": EngineStatus.NOT_APPLICABLE.value,
            "misp": EngineStatus.NOT_CONFIGURED.value,
        },
        extraction="partial",
        structural="validated",
        file_type="script",
    ).coverage

    assert coverage["engines_excluded"]["misp"] == EngineStatus.NOT_CONFIGURED.value
    assert coverage["engines_completed"] == 3
    assert coverage["engines_configured_total"] == 3
    assert coverage["engine_execution"] == "full"


def test_14_missing_evidence_payload_stays_unknown():
    response = build_analysis_response(
        "state-14",
        _result(analysis_evidence=None, extraction_provenance=None),
    )

    assert response.completion.overall_evidence_completeness == "unknown"
    assert response.completion.overall_evidence_completeness_basis


@pytest.mark.parametrize("workflow_status", ["queued", "processing", "failed"])
def test_14b_unfinished_workflow_never_reports_complete_evidence(
    workflow_status: str,
) -> None:
    coverage = _coverage_3_of_3(
        extraction="complete", ml_status="predicted", model_state="advisory"
    )
    response = build_analysis_response(
        f"state-14b-{workflow_status}",
        _result(
            status=workflow_status,
            completed_at=None,
            ml_result=MLResult(
                prediction=0,
                confidence=0.1,
                model_name="script-model",
                model_version="1.0",
            ),
            structural_validation={"status": "validated", "complete": True},
            extraction_provenance={"status": "complete"},
            analysis_evidence={"security_intelligence": _si_coverage(coverage)},
        ),
    )

    assert response.completion.workflow_status == workflow_status
    assert response.completion.overall_evidence_completeness == "partial"
    assert response.completion.analysis_complete is False
    assert response.completion.core_analysis.complete is False


# ----------------------------------------------------------------- coverage 15-21


def test_15_all_configured_engines_with_findings_are_full():
    coverage = _coverage(
        {
            "yara": EngineStatus.COMPLETED_WITH_FINDINGS.value,
            "ioc": EngineStatus.COMPLETED_WITH_FINDINGS.value,
            "deobfuscator": EngineStatus.COMPLETED_WITH_FINDINGS.value,
            "capa": EngineStatus.UNSUPPORTED_INPUT.value,
            "attck": EngineStatus.NOT_APPLICABLE.value,
            "misp": EngineStatus.NOT_CONFIGURED.value,
        },
        extraction="partial",
        structural="validated",
        file_type="script",
    ).coverage

    assert coverage["engine_execution"] == "full"
    assert coverage["engine_execution_ratio"] == 1.0
    assert coverage["engines_completed"] == 3
    assert coverage["engines_configured_total"] == 3
    assert "3" in coverage["engine_execution_meaning"]


def test_16_all_configured_engines_without_findings_are_full():
    coverage = _coverage(
        {
            "yara": EngineStatus.COMPLETED_NO_FINDINGS.value,
            "ioc": EngineStatus.COMPLETED_NO_FINDINGS.value,
            "deobfuscator": EngineStatus.COMPLETED_NO_FINDINGS.value,
            "capa": EngineStatus.UNSUPPORTED_INPUT.value,
            "attck": EngineStatus.NOT_APPLICABLE.value,
            "misp": EngineStatus.NOT_CONFIGURED.value,
        },
        extraction="complete",
        structural="validated",
        file_type="script",
    ).coverage

    assert coverage["engine_execution"] == "full"
    assert coverage["evidence_collection"] == "empty"


def test_17_failed_configured_engines_make_execution_partial():
    coverage = _coverage(
        {
            "yara": EngineStatus.COMPLETED_NO_FINDINGS.value,
            "ioc": EngineStatus.ERROR.value,
            "deobfuscator": EngineStatus.TIMEOUT.value,
            "capa": EngineStatus.UNSUPPORTED_INPUT.value,
            "attck": EngineStatus.NOT_APPLICABLE.value,
            "misp": EngineStatus.NOT_CONFIGURED.value,
        },
        extraction="complete",
        structural="validated",
        file_type="script",
    ).coverage

    assert coverage["engine_execution"] == "minimal"
    assert coverage["engines_completed"] == 1
    assert coverage["engines_configured_total"] == 3
    assert coverage["engine_execution_ratio"] == pytest.approx(1 / 3)
    assert coverage["analysis_complete"] is False


def test_18_unsupported_engine_is_not_a_success_or_failure():
    coverage = _coverage(
        {
            "yara": EngineStatus.COMPLETED_NO_FINDINGS.value,
            "ioc": EngineStatus.COMPLETED_NO_FINDINGS.value,
            "deobfuscator": EngineStatus.COMPLETED_NO_FINDINGS.value,
            "capa": EngineStatus.UNSUPPORTED_INPUT.value,
            "attck": EngineStatus.NOT_APPLICABLE.value,
            "misp": EngineStatus.NOT_CONFIGURED.value,
        },
        extraction="complete",
        structural="validated",
        file_type="script",
    ).coverage

    assert coverage["engines_excluded"]["capa"] == EngineStatus.UNSUPPORTED_INPUT.value
    assert coverage["engines_excluded_counts"]["unsupported_input"] == 1
    assert "capa" not in coverage["engine_states"] or coverage["engine_states"]["capa"] == "unsupported_input"
    assert coverage["engines_completed"] == 3


def test_19_unconfigured_integration_is_not_a_clean_result():
    coverage = _coverage(
        {
            "yara": EngineStatus.COMPLETED_NO_FINDINGS.value,
            "ioc": EngineStatus.COMPLETED_NO_FINDINGS.value,
            "capa": EngineStatus.UNSUPPORTED_INPUT.value,
            "attck": EngineStatus.NOT_APPLICABLE.value,
            "misp": EngineStatus.NOT_CONFIGURED.value,
        },
        extraction="partial",
        structural="validated",
        file_type="script",
    ).coverage

    assert coverage["engines_excluded"]["misp"] == EngineStatus.NOT_CONFIGURED.value
    assert coverage["analysis_complete"] is False


def test_20_full_engine_execution_does_not_imply_full_extraction():
    coverage = _coverage_3_of_3(extraction="partial")
    response = build_analysis_response(
        "state-20",
        _result(
            extraction_provenance={"status": "partial"},
            structural_validation={"status": "validated", "complete": True},
            analysis_evidence={"security_intelligence": _si_coverage(coverage)},
        ),
    )

    assert response.completion.engine_execution == "full"
    assert response.completion.static_extraction == "partial"
    assert response.completion.overall_evidence_completeness == "partial"


def test_21_ml_withheld_while_static_inspection_succeeds():
    coverage = _coverage_3_of_3()
    response = build_analysis_response(
        "state-21", _legacy_language_result(analysis_evidence={"security_intelligence": _si_coverage(coverage)})
    )

    assert response.completion.engine_execution == "full"
    assert response.completion.ml_coverage == "withheld_unsupported_language"
    assert response.completion.engine_execution_ratio == 1.0


# ------------------------------------------------------------- language metadata + schema 24


def test_24_api_presents_primary_language_and_legacy_deob_language_separately():
    coverage = _coverage_3_of_3()
    response = build_analysis_response(
        "state-24", _legacy_language_result(analysis_evidence={"security_intelligence": _si_coverage(coverage)})
    )

    assert response.language_metadata.primary_language == "batch"
    assert response.language_metadata.primary_language_source == "legacy_ml_routing_metadata"
    assert response.language_metadata.deobfuscation_detected_language == "powershell"
    assert "not" in response.language_metadata.deobfuscation_detected_language_meaning
    assert response.language_metadata.decoded_content_language is None
    assert response.deobfuscation["detected_language"] == "powershell"


def test_24b_schema_rejects_full_execution_with_incomplete_counts():
    response = build_analysis_response(
        "state-24b", _legacy_language_result()
    )
    payload = response.model_dump()
    payload["completion"]["engine_execution"] = "full"
    payload["completion"]["engines_completed"] = 2
    payload["completion"]["engines_configured_total"] = 3

    with pytest.raises(ValidationError):
        AnalysisResponse.model_validate(payload)


def test_24c_schema_rejects_complete_overall_with_partial_extraction():
    response = build_analysis_response("state-24c", _legacy_language_result())
    payload = response.model_dump()
    payload["completion"]["static_extraction"] = "partial"
    payload["completion"]["overall_evidence_completeness"] = "complete"

    with pytest.raises(ValidationError):
        AnalysisResponse.model_validate(payload)


def test_24d_schema_rejects_primary_language_listed_as_embedded():
    response = build_analysis_response("state-24d", _legacy_language_result())
    payload = response.model_dump()
    payload["language_metadata"]["primary_language"] = "batch"
    payload["language_metadata"]["embedded_interpreters"] = ["batch"]

    with pytest.raises(ValidationError):
        AnalysisResponse.model_validate(payload)


# ------------------------------------------------------------------ consistency 26


def _consistent_source(result: AnalysisResult) -> AnalysisResult:
    return result


def test_26_consistency_flags_primary_language_disagreement():
    result = _result(
        language_metadata={
            "primary_language": "batch",
            "primary_language_source": "script_content_classifier",
        },
        ml_governance={"inference": {"detected_language": "powershell"}},
        deobfuscation={"detected_language": "powershell"},
    )
    report = check_consistency(result, "state-26")

    assert any("language" in finding.code for finding in report.findings)


def test_26b_consistency_flags_coverage_completion_contradiction():
    coverage = dict(_coverage_3_of_3())
    coverage["engines_completed"] = 2
    result = _result(
        analysis_evidence={"security_intelligence": _si_coverage(coverage)},
        extraction_provenance={"status": "complete"},
        structural_validation={"status": "validated"},
    )
    report = check_consistency(result, "state-26b")

    assert any("coverage" in finding.code for finding in report.findings)


def test_26c_consistent_record_has_no_new_violations():
    coverage = _coverage_3_of_3()
    result = _legacy_language_result(
        analysis_evidence={"security_intelligence": _si_coverage(coverage)},
    )
    report = check_consistency(result, "state-26c")

    assert not [f for f in report.findings if "language" in f.code or "coverage" in f.code]


# ------------------------------------------------------------------- end to end 22-23/27


class _FixturePool:
    """Real WorkerPool shape, fed with statically extracted fixture data."""

    def __init__(self, outcome: WorkerOutcome) -> None:
        self.outcome = outcome
        self.calls: list[dict] = []

    def run_job(self, job, on_stage=None, *, op="run", enrich=False, inference=None):
        self.calls.append({"op": op, "enrich": enrich, "inference": inference})
        if on_stage is not None:
            on_stage("feature_extraction")
        return self.outcome


def _batch_worker_outcome(path: Path) -> WorkerOutcome:
    features = extract_script_features(path)
    deob = DeobfuscationEngine().deobfuscate_file(
        path, file_type="script", analysis_id="state-e2e"
    ).to_dict()
    outcome = WorkerOutcome(
        ok=True,
        features=features,
        stages=["feature_extraction"],
        error=None,
        error_kind=None,
        elapsed_seconds=0.01,
        worker_pid=4242,
        structural={"status": "validated", "complete": True, "downstream_eligible": True},
        extraction={
            "status": "partial",
            "analyzer": "script",
            "defaulted_names": [
                "dangerous_function_count",
                "has_download",
                "has_exec",
                "has_iex",
            ],
        },
    )
    outcome.enrichment = {"deobfuscation": deob, "ioc": {}, "capa": {}, "apk": None}
    return outcome


def _run_batch_through_executor(monkeypatch):
    path = FIXTURES / "system-optimization.bat"
    outcome = _batch_worker_outcome(path)
    executor = AnalysisExecutor(pool=_FixturePool(outcome))

    def _withhold(features, file_type, file_name, storage_path, *, worker_enrichment=None, apk_selection=None, detail_out=None):
        if detail_out is not None:
            detail_out.update(
                {
                    "inference_status": "unsupported_language",
                    "detected_language": "batch",
                    "language_eligible": False,
                }
            )
        return (
            None,
            "PowerShell AI inference skipped: unsupported_language (detected language: batch)",
            "withheld",
        )

    captured: dict[str, AnalysisResult] = {}

    monkeypatch.setattr(AnalysisExecutor, "_predict", staticmethod(_withhold))
    monkeypatch.setattr(
        executor_module.analysis_store,
        "save",
        lambda analysis_id, result, quarantined=False: captured.setdefault("result", result),
    )
    monkeypatch.setattr(
        executor_module, "_quarantine_if_malicious", lambda *args, **kwargs: False
    )
    job = AnalysisJob(
        analysis_id="state-e2e",
        storage_path=str(path),
        file_name=path.name,
        file_type="script",
        sha256=BATCH_SHA,
        file_size=path.stat().st_size,
    )
    context = JobContext(
        safe_name=path.name,
        file_hash=BATCH_SHA,
        size=path.stat().st_size,
        started_at=datetime.now(timezone.utc),
    )
    import queue

    executor._analyze(job, context, queue.SimpleQueue())
    return captured["result"]


def test_22_batch_fixture_rerun_reports_language_and_completion(monkeypatch):
    assert (
        hashlib.sha256((FIXTURES / "system-optimization.bat").read_bytes()).hexdigest()
        == BATCH_SHA
    )
    result = _run_batch_through_executor(monkeypatch)

    assert result.status == "completed"
    assert result.language_metadata["primary_language"] == "batch"
    assert result.language_metadata["embedded_interpreters"] == ["powershell"]
    assert result.language_metadata["decoded_content_language"] is None

    response = build_analysis_response("state-e2e", result)
    assert response.completion.workflow_status == "completed"
    assert response.completion.static_extraction == "partial"
    assert response.completion.analysis_complete is False
    assert response.completion.overall_evidence_completeness == "partial"
    assert response.completion.ml_status == "unsupported_language"
    assert response.completion.ml_coverage == "withheld_unsupported_language"


def test_23_language_metadata_is_persisted_in_observability(monkeypatch):
    result = _run_batch_through_executor(monkeypatch)

    assert "language_metadata" in OBSERVABILITY_FIELDS
    payload = _observability_payload(result)
    assert payload["language_metadata"]["primary_language"] == "batch"
    # Immutable evidence is not rewritten: the stored deobfuscation language
    # keeps whatever the engine selected, and presentation explains it.
    assert payload["deobfuscation"]["detected_language"] == "batch"


def test_26d_decision_trace_records_the_ml_withholding_reason(monkeypatch):
    result = _run_batch_through_executor(monkeypatch)
    events = result.analysis_trace["events"]
    ml_events = [event for event in events if event.get("stage") == "ml_prediction"]

    assert ml_events
    details = ml_events[-1]["details"]
    assert details.get("inference_status") == "unsupported_language"
    assert details.get("detected_language") == "batch"


def test_27_risk_score_and_verdict_are_unchanged(monkeypatch):
    result = _run_batch_through_executor(monkeypatch)
    response = build_analysis_response("state-e2e", result)

    assert response.risk_score == pytest.approx(35.3)
    assert response.risk_level == "medium"
    assert response.verdict == "inconclusive"
    factors = {item.factor_name: item.contribution for item in response.breakdown}
    assert factors["Encoded Payload"] == pytest.approx(15.0)
    assert factors["Obfuscation Indicators"] == pytest.approx(2.3)
    assert factors["Dangerous Cmdlets"] == pytest.approx(18.0)
    assert "no model prediction" in response.risk_score_basis
