"""Archive model-input provenance must describe the vector the model scored.

The reference archive analysis exposed a split-brain provenance record: the
generic archive analyzer's 17-name vector (with the dormant ``max_nested_depth``
feature policy-filled) supplied the extraction envelope, while diagnostics
described the dedicated 19-name TAR model vector. The result was
"19 of 19 measured, 0 policy-filled" beside "model input partial" and a
static-extraction policy-fill warning that belonged to a different vector.
"""

from __future__ import annotations

import io
import tarfile
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

from config.settings import settings
from malguard.analyzers.archive.features import extract_archive_features
from malguard.api.presentation import build_analysis_response
from malguard.api.schemas import AnalysisResponse
from malguard.common.analysis_state import build_completion
from malguard.common.types import (
    AnalysisResult,
    MLResult,
    RiskResult,
)
from malguard.evidence.consistency import check_consistency
from malguard.evidence.diagnostics import diagnose_features
from malguard.evidence.findings import build_finding_evidence
from malguard.execution import executor as executor_module
from malguard.execution import secondary_features
from malguard.execution.contracts import AnalysisJob, WorkerOutcome
from malguard.execution.executor import AnalysisExecutor, JobContext
from malguard.ml.archive_schemas import TAR_SCHEMA
from malguard.ml.archive_tar_features import extract_tar_features_with_status
from malguard.security_intelligence.explanations import SecurityExplainer
from malguard.security_intelligence.models import EngineStatus
from malguard.security_intelligence.risk_engine import ExtendedRiskEngine
from malguard.validation.extraction import build_extraction_record


def _tar_fixture(tmp_path: Path) -> Path:
    """Synthetic TAR with the reference layout (one directory, four files)."""
    path = tmp_path / "sample-3.tar"
    with tarfile.open(path, "w") as archive:
        directory = tarfile.TarInfo("sample-3")
        directory.type = tarfile.DIRTYPE
        archive.addfile(directory)
        for name, payload in (
            ("sample-3/sample-1.tiff", b"II*\x00" + b"A" * 64),
            ("sample-3/sample-4.jpg", b"\xff\xd8\xff" + b"B" * 32),
            ("sample-3/sample-5 (1).gif", b"GIF89a" + b"C" * 16),
            ("sample-3/sample-5.jpg", b"\xff\xd8\xff" + b"D" * 24),
        ):
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            archive.addfile(info, io.BytesIO(payload))
    return path


def _primary_archive_envelope(tmp_path: Path) -> dict:
    path = _tar_fixture(tmp_path)
    defaults: set[str] = set()
    features = extract_archive_features(path, defaults_out=defaults)
    assert defaults == {"max_nested_depth"}
    return build_extraction_record(
        "archive",
        features,
        default_value_names=defaults,
    ).as_dict()


def test_archive_model_input_provenance_is_complete_when_measured(tmp_path: Path) -> None:
    path = _tar_fixture(tmp_path)
    section = secondary_features._archive(path)

    provenance = section.get("extraction_provenance")
    assert isinstance(provenance, dict), "secondary archive must carry its own extraction envelope"
    assert provenance["status"] == "complete"
    assert provenance["contract_id"] == TAR_SCHEMA.schema_id
    assert provenance["observed_names"] == sorted(TAR_SCHEMA.feature_names)
    assert provenance["observed_count"] == len(TAR_SCHEMA.feature_names)
    assert provenance["default_value_names"] == []
    assert provenance["contract_default_value_names"] == []
    assert provenance["extraction_error"] is None


def test_truncated_archive_extraction_is_not_upgraded_to_complete(
    tmp_path: Path, monkeypatch
) -> None:
    path = _tar_fixture(tmp_path)
    monkeypatch.setattr(settings, "max_archive_entries", 2)
    section = secondary_features._archive(path)

    assert section["extraction"]["truncated"] is True
    assert section["extraction"]["reason"] == "max_archive_entries"
    provenance = section["extraction_provenance"]
    assert provenance["status"] == "partial"
    assert "max_archive_entries" in (provenance["extraction_error"] or "")


def test_archive_diagnostics_use_model_input_envelope_and_contract(tmp_path: Path) -> None:
    path = _tar_fixture(tmp_path)
    generic_defaults: set[str] = set()
    generic = extract_archive_features(path, defaults_out=generic_defaults)
    not_applicable: set[str] = set()
    extract_archive_features(
        path, defaults_out=generic_defaults, not_applicable_out=not_applicable
    )
    primary_envelope = build_extraction_record(
        "archive",
        generic,
        default_value_names=generic_defaults,
        not_applicable_names=not_applicable,
    ).as_dict()
    # A finished walk over a readable archive measured everything the format
    # can express; the nesting depth is a name no archive scan produces, so it
    # is not applicable rather than a missing measurement.
    assert primary_envelope["status"] == "complete"
    assert primary_envelope["default_value_names"] == []
    assert primary_envelope["not_applicable_names"] == ["max_nested_depth"]

    scored, status = extract_tar_features_with_status(path)
    assert status.readable and not status.truncated
    report = AnalysisExecutor._diagnose(
        generic,
        "archive",
        primary_envelope,
        SimpleNamespace(schema_id=TAR_SCHEMA.schema_id),
        worker_enrichment={
            "secondary": {
                "archive": {
                    "format": "tar",
                    "features": scored,
                    "extraction": status.to_dict(),
                    "extraction_provenance": secondary_features._archive(path)[
                        "extraction_provenance"
                    ],
                }
            }
        },
    )

    # The TAR model input is genuinely 19/19 measured; its status must be
    # complete even though the generic analyzer's separate vector has one
    # policy-filled dormant feature (max_nested_depth, outside TAR contract).
    assert report.contract_id == TAR_SCHEMA.schema_id
    assert report.observed_count == len(TAR_SCHEMA.feature_names)
    assert report.measured_count == len(TAR_SCHEMA.feature_names)
    assert report.policy_filled_count == 0
    assert report.model_input_status == "complete"
    assert report.warnings == ()
    assert report.extraction_error is None


def test_all_tar_features_are_reported_as_measured() -> None:
    vector = {name: 1.0 for name in TAR_SCHEMA.feature_names}
    envelope = build_extraction_record("tar", vector, contract=TAR_SCHEMA).as_dict()
    report = diagnose_features(vector, contract=TAR_SCHEMA, extraction=envelope)
    assert report.model_input_status == "complete"
    assert report.measured_count == len(TAR_SCHEMA.feature_names)
    assert report.observed_count == len(TAR_SCHEMA.feature_names)
    assert report.policy_filled_count == 0
    assert report.missing_required_count == 0
    assert report.unexpected_count == 0
    assert report.type_mismatch_count == 0
    assert report.warnings == ()


def test_missing_tar_feature_is_reported_and_never_counted_as_measured() -> None:
    missing = "tar_file_count"
    vector = {
        name: 1.0 for name in TAR_SCHEMA.feature_names if name != missing
    }
    envelope = build_extraction_record("tar", vector, contract=TAR_SCHEMA).as_dict()
    assert envelope["defaulted_names"] == [missing]
    report = diagnose_features(vector, contract=TAR_SCHEMA, extraction=envelope)
    assert report.model_input_status == "partial"
    assert report.missing_required_count == 1
    assert report.missing_required == (missing,)
    assert report.measured_count == len(TAR_SCHEMA.feature_names) - 1
    assert "missing_required_features" in report.warnings


def test_policy_filled_model_input_feature_is_counted_not_measured() -> None:
    vector = {name: 1.0 for name in TAR_SCHEMA.feature_names}
    vector["tar_file_count"] = 0.0
    envelope = build_extraction_record(
        "tar",
        vector,
        contract=TAR_SCHEMA,
        default_value_names=["tar_file_count"],
    ).as_dict()

    report = diagnose_features(vector, contract=TAR_SCHEMA, extraction=envelope)

    assert report.model_input_status == "partial"
    assert report.policy_filled_count == 1
    assert report.policy_filled == ("tar_file_count",)
    assert report.measured_count == len(TAR_SCHEMA.feature_names) - 1
    assert report.policy_filled_detail["tar_file_count"]["value"] == 0.0
    assert "policy_filled_features" in report.warnings


def test_policy_filled_feature_outside_model_contract_is_not_counted() -> None:
    vector = {name: 1.0 for name in TAR_SCHEMA.feature_names}
    primary_envelope = build_extraction_record(
        "archive",
        {**{name: 1.0 for name in TAR_SCHEMA.feature_names}, "max_nested_depth": 0.0},
        default_value_names=["max_nested_depth"],
    ).as_dict()

    report = diagnose_features(vector, contract=TAR_SCHEMA, extraction=primary_envelope)

    assert report.policy_filled_count == 0
    assert report.policy_filled == ()
    assert report.measured_count == len(TAR_SCHEMA.feature_names)
    assert "policy_filled_features" not in report.warnings


def test_multiple_policy_fills_unexpected_and_type_mismatch_are_distinct() -> None:
    names = list(TAR_SCHEMA.feature_names)
    vector = {name: 1.0 for name in names}
    vector[names[0]] = 0.0
    vector[names[1]] = "not-a-number"
    vector["surprise_extra"] = 7.0
    envelope = build_extraction_record(
        "tar",
        vector,
        contract=TAR_SCHEMA,
        default_value_names=[names[0], names[2]],
    ).as_dict()
    report = diagnose_features(vector, contract=TAR_SCHEMA, extraction=envelope)

    assert report.model_input_status == "partial"
    assert report.policy_filled_count == 2
    assert set(report.policy_filled) == {names[0], names[2]}
    assert report.type_mismatch_count == 1
    assert names[1] in report.type_mismatch_names
    assert report.unexpected_count == 1
    assert report.unexpected_names == ("surprise_extra",)
    assert report.measured_count == len(names) - 2
    assert {"policy_filled_features", "type_mismatches", "unexpected_feature_names"} <= set(
        report.warnings
    )


def test_archive_coverage_separates_static_extraction_from_model_input() -> None:
    primary = {
        "status": "partial",
        "default_value_names": ["max_nested_depth"],
    }
    model_input = {
        "status": "complete",
        "observed_names": list(TAR_SCHEMA.feature_names),
    }
    assessment = ExtendedRiskEngine().assess(
        features={},
        ml_result=None,
        engine_statuses={
            "yara": EngineStatus.SKIPPED_SIZE_LIMIT.value,
            "ioc": EngineStatus.COMPLETED_NO_FINDINGS.value,
            "capa": EngineStatus.UNSUPPORTED_INPUT.value,
            "attck": EngineStatus.NOT_APPLICABLE.value,
            "misp": EngineStatus.NOT_CONFIGURED.value,
        },
        baseline_risk_result=None,
        extraction=primary,
        model_input_extraction=model_input,
        file_type="archive",
        structural={"status": "validated"},
        model_state="advisory",
        ml_inference_status="predicted",
    )

    assert assessment.coverage["static_extraction"] == "partial"
    assert assessment.coverage["model_input"] == "complete"
    assert assessment.coverage["engine_execution"] == "partial"
    assert assessment.coverage["analysis_complete"] is False
    assert assessment.analysis_complete is False
    assert assessment.coverage["overall_evidence_completeness"] == "partial"


def test_archive_metadata_only_scope_is_never_marked_complete() -> None:
    statuses = {
        "yara": EngineStatus.COMPLETED_NO_FINDINGS.value,
        "ioc": EngineStatus.COMPLETED_NO_FINDINGS.value,
        "capa": EngineStatus.UNSUPPORTED_INPUT.value,
        "attck": EngineStatus.NOT_APPLICABLE.value,
        "misp": EngineStatus.NOT_CONFIGURED.value,
    }
    assessment = ExtendedRiskEngine().assess(
        features={},
        ml_result=None,
        engine_statuses=statuses,
        extraction={"status": "complete"},
        model_input_extraction={"status": "complete"},
        file_type="archive",
        structural={"status": "validated"},
        model_state="advisory",
        ml_inference_status="predicted",
    )
    coverage = assessment.coverage
    assert coverage["engine_execution"] == "full"
    assert coverage["static_extraction"] == "complete"
    assert coverage["model_input"] == "complete"
    assert coverage["structural_validation"] == "validated"
    # No member-walk verdict was recorded, so the archive cannot claim complete
    # inspection coverage. The reason now lives in the core-analysis basis,
    # which is the dimension that actually decides it.
    assert coverage["overall_evidence_completeness"] == "partial"
    assert coverage["analysis_complete"] is False
    assert "archive member contents" in coverage["core_analysis"]["basis"].lower()

    now = datetime.now(timezone.utc)
    result = AnalysisResult(
        file_name="sample.tar",
        file_type="archive",
        sha256="c" * 64,
        file_size=1024,
        is_malicious=None,
        ml_result=None,
        risk_result=RiskResult(score=0.0, level="low", score_basis="static"),
        explanation="static archive evidence",
        features={},
        started_at=now,
        completed_at=now,
        status="completed",
        structural_validation={"status": "validated", "complete": True},
        extraction_provenance={"status": "complete"},
        analysis_evidence={
            "security_intelligence": {"extended_risk": {"coverage": coverage}}
        },
        system_outcome="low_risk",
    )
    completion = build_completion(result, "predicted")
    assert completion["static_extraction"] == "complete"
    assert completion["engine_execution"] == "full"
    assert completion["overall_evidence_completeness"] == "partial"
    assert completion["analysis_complete"] is False
    assert "archive member contents" in completion["core_analysis"]["basis"].lower()


def test_archive_response_serialization_preserves_model_input_provenance(
    tmp_path: Path,
) -> None:
    path = _tar_fixture(tmp_path)
    generic_defaults: set[str] = set()
    generic_not_applicable: set[str] = set()
    generic = extract_archive_features(
        path,
        defaults_out=generic_defaults,
        not_applicable_out=generic_not_applicable,
    )
    primary_envelope = build_extraction_record(
        "archive",
        generic,
        default_value_names=generic_defaults,
        not_applicable_names=generic_not_applicable,
    ).as_dict()
    scored, status = extract_tar_features_with_status(path)
    section = secondary_features._archive(path)
    report = AnalysisExecutor._diagnose(
        generic,
        "archive",
        primary_envelope,
        SimpleNamespace(schema_id=TAR_SCHEMA.schema_id),
        worker_enrichment={"secondary": {"archive": section}},
    )
    assessment = ExtendedRiskEngine().assess(
        features=generic,
        ml_result=None,
        engine_statuses={
            "yara": EngineStatus.SKIPPED_SIZE_LIMIT.value,
            "ioc": EngineStatus.COMPLETED_NO_FINDINGS.value,
            "capa": EngineStatus.UNSUPPORTED_INPUT.value,
            "attck": EngineStatus.NOT_APPLICABLE.value,
            "misp": EngineStatus.NOT_CONFIGURED.value,
        },
        extraction=primary_envelope,
        model_input_extraction=section["extraction_provenance"],
        file_type="archive",
        structural={"status": "validated"},
        model_state="advisory",
        ml_inference_status="predicted",
    )
    now = datetime.now(timezone.utc)
    result = AnalysisResult(
        file_name=path.name,
        file_type="archive",
        sha256="b" * 64,
        file_size=path.stat().st_size,
        is_malicious=None,
        ml_result=MLResult(
            prediction=0,
            confidence=0.4570198424,
            model_name="tar_random_forest_unified_candidate",
            model_version="1.0.0",
            report_only=True,
            enforcement_eligible=False,
            effective_enforcement_mode="report_only",
            threshold=0.5,
            calibration_status="not_recorded",
        ),
        risk_result=RiskResult(
            score=0.0,
            level="low",
            score_basis="static analysis indicators only",
        ),
        explanation="static archive evidence",
        features=generic,
        started_at=now,
        completed_at=now,
        status="completed",
        structural_validation={
            "status": "validated",
            "complete": True,
            "file_type": "archive",
        },
        extraction_provenance=primary_envelope,
        feature_diagnostics=report.as_dict(),
        analysis_evidence={
            "evidence_version": "1",
            "analysis_id": "archive-response",
            "sections": {
                "extraction": {
                    "recorded": True,
                    "contract_version": "1",
                    "content": primary_envelope,
                },
                "diagnostics": {
                    "recorded": True,
                    "contract_version": "1",
                    "content": report.as_dict(),
                },
            },
            "security_intelligence": {
                "extended_risk": {"coverage": assessment.coverage}
            },
        },
        system_outcome="low_risk",
    )

    response = build_analysis_response("archive-response", result)
    restored = AnalysisResponse.model_validate(response.model_dump())

    assert restored.feature_diagnostics is not None
    assert restored.feature_diagnostics["model_input_status"] == "complete"
    assert restored.feature_diagnostics["measured_count"] == len(TAR_SCHEMA.feature_names)
    assert restored.feature_diagnostics["policy_filled_count"] == 0
    assert restored.completion is not None
    assert restored.completion.static_extraction == "complete"
    assert restored.completion.analysis_complete is False
    assert restored.completion.overall_evidence_completeness == "partial"
    # Nothing is missing, so there is no gap to explain; the nesting depth is
    # reported as not applicable instead of as a policy fill.
    assert restored.completion.static_extraction_reason is None
    assert restored.completion.static_extraction_not_applicable == ["max_nested_depth"]
    # The primary extraction envelope is still present and still honest.
    extraction_section = restored.evidence["sections"]["extraction"]["content"]
    assert extraction_section["status"] == "complete"
    assert extraction_section["default_value_names"] == []
    assert extraction_section["not_applicable_names"] == ["max_nested_depth"]


def test_consistency_flags_diagnostics_extraction_status_divergence_for_same_contract() -> None:
    vector = {name: 1.0 for name in TAR_SCHEMA.feature_names}
    extraction = build_extraction_record(
        "tar", vector, contract=TAR_SCHEMA
    ).as_dict()
    diagnostics = diagnose_features(vector, contract=TAR_SCHEMA, extraction=extraction).as_dict()
    diagnostics["model_input_status"] = "partial"
    result = SimpleNamespace(
        status="completed",
        ml_result=None,
        ml_error=None,
        is_malicious=None,
        features=vector,
        risk_result=ContinuousRisk(),
        structural_validation={"status": "validated"},
        extraction_provenance=extraction,
        analysis_trace=None,
        analysis_evidence=None,
        feature_diagnostics=diagnostics,
        deobfuscation=None,
        language_metadata=None,
        ml_governance=None,
    )

    report = check_consistency(result)

    assert "diagnostics_status_mismatch" in {f.code for f in report.findings}


class ContinuousRisk:
    score = 0.0
    level = "low"
    breakdown = ()


def test_archive_member_content_limitation_reaches_explanations_and_finding_evidence() -> None:
    from malguard.evidence.capabilities import ARCHIVE_MEMBER_CONTENT_LIMITATION

    explanation = SecurityExplainer().explain_findings(
        "a1",
        None,
        [],
        engine_statuses={"yara": EngineStatus.SKIPPED_SIZE_LIMIT.value},
        file_type="archive",
    )
    assert ARCHIVE_MEMBER_CONTENT_LIMITATION in explanation.limitations

    evidence = build_finding_evidence(
        breakdown=[],
        features={},
        pe_evidence=None,
        ml_result=None,
        file_type="archive",
        score_basis="static analysis indicators only",
    )
    assert ARCHIVE_MEMBER_CONTENT_LIMITATION in evidence["limitations"]


class _FakePool:
    def __init__(self, outcome: WorkerOutcome) -> None:
        self.outcome = outcome

    def run_job(self, job, on_stage=None, *, op="run", enrich=False, inference=None):
        if on_stage is not None:
            on_stage("feature_extraction")
        return self.outcome


def test_executor_wires_model_input_extraction_into_analysis_and_security_coverage(
    tmp_path: Path, monkeypatch
) -> None:
    import queue

    path = _tar_fixture(tmp_path)
    defaults: set[str] = set()
    not_applicable: set[str] = set()
    generic = extract_archive_features(
        path, defaults_out=defaults, not_applicable_out=not_applicable
    )
    section = secondary_features._archive(path)
    primary = build_extraction_record(
        "archive",
        generic,
        default_value_names=defaults,
        not_applicable_names=not_applicable,
    ).as_dict()
    outcome = WorkerOutcome(
        ok=True,
        features=generic,
        stages=["feature_extraction"],
        error=None,
        error_kind=None,
        elapsed_seconds=0.01,
        worker_pid=4242,
        structural={
            "status": "validated",
            "complete": True,
            "downstream_eligible": True,
        },
        extraction=primary,
    )
    outcome.enrichment = {
        "deobfuscation": None,
        "ioc": {},
        "capa": {},
        "apk": None,
        "secondary": {
            "archive": section,
            "fingerprints": [],
        },
    }
    executor = AnalysisExecutor(pool=_FakePool(outcome))
    captured_si: dict = {}

    def fake_analyze(**kwargs):
        captured_si.update(kwargs)
        return None

    monkeypatch.setattr(executor.security_intelligence, "analyze", fake_analyze)
    monkeypatch.setattr(
        AnalysisExecutor,
        "_predict",
        staticmethod(
            lambda *args, **kwargs: (
                MLResult(
                    prediction=0,
                    confidence=0.4570198424,
                    model_name="tar_random_forest_unified_candidate",
                    model_version="1.0.0",
                    report_only=True,
                    enforcement_eligible=False,
                    effective_enforcement_mode="report_only",
                    threshold=0.5,
                    calibration_status="not_recorded",
                ),
                None,
                "predicted",
            )
        ),
    )
    saved: dict = {}
    monkeypatch.setattr(
        executor_module.analysis_store,
        "save",
        lambda analysis_id, result, quarantined=False: saved.setdefault("result", result),
    )
    monkeypatch.setattr(
        executor_module, "_quarantine_if_malicious", lambda *args, **kwargs: False
    )
    job = AnalysisJob(
        analysis_id="archive-e2e",
        storage_path=str(path),
        file_name=path.name,
        file_type="archive",
        sha256="b" * 64,
        file_size=path.stat().st_size,
    )
    context = JobContext(
        safe_name=path.name,
        file_hash="b" * 64,
        size=path.stat().st_size,
        started_at=datetime.now(timezone.utc),
    )

    executor._analyze(job, context, queue.SimpleQueue())

    result = saved["result"]
    assert result.feature_diagnostics["model_input_status"] == "complete"
    assert result.feature_diagnostics["measured_count"] == len(TAR_SCHEMA.feature_names)
    assert result.feature_diagnostics["policy_filled_count"] == 0
    assert result.extraction_provenance["status"] == "complete"
    assert result.extraction_provenance["default_value_names"] == []
    assert result.extraction_provenance["not_applicable_names"] == ["max_nested_depth"]
    passed = captured_si["model_input_extraction"]
    assert passed["status"] == "complete"
    assert passed["observed_count"] == len(TAR_SCHEMA.feature_names)


def test_a_complete_archive_walk_reaches_the_api_as_complete(
    tmp_path: Path,
) -> None:
    """The regression: the response could not even be constructed.

    A completion that said core analysis complete while a hard-coded archive
    clause set analysis_complete False failed the response schema, and the API
    answered 500 for every archive. The page then rendered "Analysis not found".
    """
    path = _tar_fixture(tmp_path)
    generic_defaults: set[str] = set()
    generic_not_applicable: set[str] = set()
    generic = extract_archive_features(
        path,
        defaults_out=generic_defaults,
        not_applicable_out=generic_not_applicable,
    )
    record = build_extraction_record(
        "archive",
        generic,
        default_value_names=generic_defaults,
        not_applicable_names=generic_not_applicable,
    )
    # The bounded member walk rides on the extraction record, which is where
    # the coverage envelope reads it from.
    primary_envelope = {
        **record.as_dict(),
        "member_inspection": {"complete": True, "members_listed": 4, "members_inspected": 4},
    }
    assessment = ExtendedRiskEngine().assess(
        features=generic,
        ml_result=None,
        engine_statuses={
            "yara": EngineStatus.COMPLETED_NO_FINDINGS.value,
            "ioc": EngineStatus.COMPLETED_NO_FINDINGS.value,
            "capa": EngineStatus.UNSUPPORTED_INPUT.value,
            "attck": EngineStatus.NOT_APPLICABLE.value,
            "misp": EngineStatus.NOT_CONFIGURED.value,
        },
        extraction=primary_envelope,
        model_input_extraction=primary_envelope,
        file_type="archive",
        structural={"status": "validated"},
        model_state="advisory",
        # No model is compatible with this archive format in this build, which
        # is a coverage state rather than an inference that did not run.
        ml_inference_status="unsupported_language",
    )
    now = datetime.now(timezone.utc)
    result = AnalysisResult(
        file_name=path.name,
        file_type="archive",
        sha256="d" * 64,
        file_size=path.stat().st_size,
        is_malicious=None,
        ml_result=None,
        risk_result=RiskResult(score=0.0, level="low", score_basis="static"),
        explanation="static archive evidence",
        features=generic,
        started_at=now,
        completed_at=now,
        status="completed",
        structural_validation={"status": "validated", "complete": True},
        extraction_provenance=primary_envelope,
        analysis_evidence={
            "security_intelligence": {"extended_risk": {"coverage": assessment.coverage}}
        },
        system_outcome="low_risk",
    )

    response = build_analysis_response("archive-complete", result)
    restored = AnalysisResponse.model_validate(response.model_dump())

    assert restored.completion is not None
    assert restored.completion.core_analysis is not None
    assert restored.completion.core_analysis.complete is True
    assert restored.completion.analysis_complete is True
    assert restored.completion.static_extraction == "complete"
