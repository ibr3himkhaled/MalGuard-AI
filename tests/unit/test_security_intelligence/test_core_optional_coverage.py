"""Core analysis completeness is independent of optional enrichment coverage.

YARA, CAPA, MISP and the dependent ATT&CK mapping are optional enrichment.
Their availability, configuration, compatibility and failures must stay visible
in their own coverage structure without making the required core analysis
partial or turning an unavailable engine into a clean no-findings result.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from malguard.api.presentation import build_analysis_response
from malguard.api.schemas import AnalysisResponse
from malguard.common.analysis_state import build_completion
from malguard.common.types import AnalysisResult, MLResult, RiskResult
from malguard.evidence.consistency import check_consistency
from malguard.report.generator import ReportGenerator
from malguard.risk.engine import RiskEngine
from malguard.security_intelligence.models import (
    CORE_ENGINE_INVENTORY,
    ENGINE_INVENTORY,
    OPTIONAL_ENGINE_INVENTORY,
    EngineStatus,
    applicable_engines,
)
from malguard.security_intelligence.risk_engine import ExtendedRiskEngine


def _assess(
    statuses: dict[str, str],
    *,
    extraction: str | None = "complete",
    model_input: str | None = None,
    structural: str | None = "validated",
    file_type: str | None = "pe",
    ml_inference_status: str | None = "predicted",
    ml_inference_reason: str | None = None,
    model_state: str | None = "advisory",
):
    return ExtendedRiskEngine().assess(
        {},
        None,
        baseline_risk_result=RiskEngine().compute({}, None),
        engine_statuses=statuses,
        extraction=None if extraction is None else {"status": extraction},
        model_input_extraction=(
            None if model_input is None else {"status": model_input}
        ),
        structural=None if structural is None else {"status": structural},
        file_type=file_type,
        model_state=model_state,
        ml_inference_status=ml_inference_status,
        ml_inference_reason=ml_inference_reason,
    )


def _result_from_assessment(
    assessment,
    *,
    analysis_id: str = "core-optional",
    file_type: str = "pe",
    extraction_provenance: dict | None = None,
    ml_result: MLResult | None = None,
) -> AnalysisResult:
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc)
    return AnalysisResult(
        file_name="sample.bin",
        file_type=file_type,
        sha256="a" * 64,
        file_size=128,
        is_malicious=None,
        ml_result=ml_result,
        risk_result=RiskResult(score=0.0, level="low", breakdown=[]),
        explanation="",
        features={},
        started_at=now,
        completed_at=now,
        status="completed",
        structural_validation={"status": "validated", "complete": True},
        extraction_provenance=extraction_provenance or {"status": "complete"},
        analysis_evidence={
            "security_intelligence": {
                "analysis_id": analysis_id,
                "extended_risk": {
                    "coverage": assessment.coverage,
                    "analysis_complete": assessment.analysis_complete,
                },
            }
        },
    )


def test_engine_inventory_separates_core_from_optional_and_applies_deobfuscation() -> None:
    assert set(CORE_ENGINE_INVENTORY).isdisjoint(OPTIONAL_ENGINE_INVENTORY)
    assert set(ENGINE_INVENTORY) == set(CORE_ENGINE_INVENTORY) | set(
        OPTIONAL_ENGINE_INVENTORY
    )
    assert "deobfuscator" in applicable_engines("script")
    assert "deobfuscator" in applicable_engines("ooxml")
    assert "deobfuscator" in applicable_engines("legacy_office")
    assert "deobfuscator" not in applicable_engines("pe")


def test_optional_unavailability_does_not_make_core_partial() -> None:
    assessment = _assess(
        {
            "yara": EngineStatus.EXTERNAL_SERVICE_UNAVAILABLE.value,
            "ioc": EngineStatus.COMPLETED_NO_FINDINGS.value,
            "capa": EngineStatus.TIMEOUT.value,
            "attck": EngineStatus.SKIPPED_DEPENDENCY_FAILED.value,
            "misp": EngineStatus.ERROR.value,
        },
        file_type="pe",
    )

    coverage = assessment.coverage
    core = coverage["core_analysis"]
    optional = coverage["optional_enrichment"]

    assert core["status"] == "complete"
    assert core["complete"] is True
    assert core["label"] == "Analysis Complete"
    assert core["engine_states"] == {
        "ioc": EngineStatus.COMPLETED_NO_FINDINGS.value
    }
    assert core["engines_completed"] == 1
    assert core["engines_configured_total"] == 1
    assert coverage["analysis_complete"] is True
    assert assessment.analysis_complete is True

    # Optional failures stay visible and are never upgraded to no-findings.
    assert optional["status"] == "unavailable"
    assert optional["complete"] is False
    assert optional["engine_execution"] == "none"
    assert optional["engines_completed"] == 0
    assert optional["engines_configured_total"] == 4
    assert optional["engine_states"]["yara"] == EngineStatus.EXTERNAL_SERVICE_UNAVAILABLE.value
    assert optional["engine_states"]["capa"] == EngineStatus.TIMEOUT.value
    assert optional["engine_states"]["misp"] == EngineStatus.ERROR.value
    assert optional["engine_states"]["attck"] == EngineStatus.SKIPPED_DEPENDENCY_FAILED.value


def test_optional_partial_completion_does_not_make_core_partial() -> None:
    assessment = _assess(
        {
            "yara": EngineStatus.COMPLETED_WITH_FINDINGS.value,
            "ioc": EngineStatus.COMPLETED_NO_FINDINGS.value,
            "capa": EngineStatus.TIMEOUT.value,
            "attck": EngineStatus.SKIPPED_DEPENDENCY_FAILED.value,
            "misp": EngineStatus.DISABLED.value,
        },
        file_type="pe",
    )
    coverage = assessment.coverage

    assert coverage["core_analysis"]["status"] == "complete"
    assert coverage["analysis_complete"] is True
    optional = coverage["optional_enrichment"]
    assert optional["status"] == "partial"
    assert optional["complete"] is False
    assert optional["engine_execution"] == "minimal"
    assert optional["engines_completed"] == 1
    assert optional["engines_configured_total"] == 3
    assert optional["engine_states"]["yara"] == EngineStatus.COMPLETED_WITH_FINDINGS.value
    assert optional["engine_states"]["capa"] == EngineStatus.TIMEOUT.value
    assert optional["engines_excluded"]["misp"] == EngineStatus.DISABLED.value


def test_optional_excluded_engines_are_not_forced_complete() -> None:
    assessment = _assess(
        {
            "yara": EngineStatus.DISABLED.value,
            "ioc": EngineStatus.COMPLETED_NO_FINDINGS.value,
            "capa": EngineStatus.UNSUPPORTED_INPUT.value,
            "attck": EngineStatus.NOT_APPLICABLE.value,
            "misp": EngineStatus.NOT_CONFIGURED.value,
        },
        file_type="pdf",
    )
    coverage = assessment.coverage
    optional = coverage["optional_enrichment"]

    assert coverage["core_analysis"]["status"] == "complete"
    assert optional["status"] in {"not_configured", "disabled", "not_applicable"}
    assert optional["status"] != "complete"
    assert optional["complete"] is False
    assert optional["engines_configured_total"] == 0
    assert optional["engines_total"] == 4
    assert optional["engines_excluded"] == {
        "yara": EngineStatus.DISABLED.value,
        "capa": EngineStatus.UNSUPPORTED_INPUT.value,
        "attck": EngineStatus.NOT_APPLICABLE.value,
        "misp": EngineStatus.NOT_CONFIGURED.value,
    }


def test_core_engine_failure_makes_core_partial() -> None:
    assessment = _assess(
        {
            "yara": EngineStatus.COMPLETED_NO_FINDINGS.value,
            "ioc": EngineStatus.ERROR.value,
            "deobfuscator": EngineStatus.TIMEOUT.value,
            "capa": EngineStatus.UNSUPPORTED_INPUT.value,
            "attck": EngineStatus.NOT_APPLICABLE.value,
            "misp": EngineStatus.DISABLED.value,
        },
        file_type="script",
    )
    core = assessment.coverage["core_analysis"]

    assert core["status"] == "partial"
    assert core["complete"] is False
    assert assessment.analysis_complete is False
    assert core["engines_completed"] == 0
    assert core["engines_configured_total"] == 2
    reasons = " ".join(core["incomplete_reasons"])
    assert "ioc" in reasons and "error" in reasons
    assert "deobfuscator" in reasons and "timeout" in reasons


@pytest.mark.parametrize(
    ("overrides", "expected_status"),
    [
        ({"extraction": "partial"}, "partial"),
        ({"structural": "invalid"}, "partial"),
        ({"ml_inference_status": "inference_error", "model_state": "unavailable"}, "partial"),
        ({"ml_inference_status": "unavailable", "model_state": "unavailable"}, "partial"),
        (
            {
                "ml_inference_status": "withheld",
                "ml_inference_reason": "artifact_unavailable",
                "model_state": "withheld",
            },
            "partial",
        ),
        (
            {
                "ml_inference_status": "withheld",
                "ml_inference_reason": "candidate_inactive",
                "model_state": "withheld",
            },
            "complete",
        ),
        (
            {
                "ml_inference_status": "unsupported_language",
                "model_state": "withheld",
            },
            "complete",
        ),
    ],
)
def test_core_required_work_failures_remain_visible(overrides, expected_status) -> None:
    params = {
        "extraction": "complete",
        "structural": "validated",
        "ml_inference_status": "predicted",
        "model_state": "advisory",
        "ml_inference_reason": None,
    }
    params.update(overrides)
    assessment = _assess(
        {
            "yara": EngineStatus.DISABLED.value,
            "ioc": EngineStatus.COMPLETED_NO_FINDINGS.value,
            "capa": EngineStatus.UNSUPPORTED_INPUT.value,
            "attck": EngineStatus.NOT_APPLICABLE.value,
            "misp": EngineStatus.DISABLED.value,
        },
        file_type="pdf",
        **params,
    )
    core = assessment.coverage["core_analysis"]
    assert core["status"] == expected_status
    assert core["complete"] is (expected_status == "complete")
    assert assessment.analysis_complete is (expected_status == "complete")


def test_archive_metadata_only_scope_keeps_core_partial() -> None:
    assessment = _assess(
        {
            "yara": EngineStatus.SKIPPED_SIZE_LIMIT.value,
            "ioc": EngineStatus.COMPLETED_NO_FINDINGS.value,
            "capa": EngineStatus.UNSUPPORTED_INPUT.value,
            "attck": EngineStatus.NOT_APPLICABLE.value,
            "misp": EngineStatus.NOT_CONFIGURED.value,
        },
        file_type="archive",
    )
    core = assessment.coverage["core_analysis"]
    assert core["status"] == "partial"
    assert core["complete"] is False
    assert core["archive_metadata_only"] is True
    assert any("archive" in item for item in core["incomplete_reasons"])
    assert assessment.analysis_complete is False
    # Size-limit skip remains an optional incomplete engine, never a success.
    optional = assessment.coverage["optional_enrichment"]
    assert optional["engine_states"]["yara"] == EngineStatus.SKIPPED_SIZE_LIMIT.value
    assert optional["engines_completed"] == 0
    assert optional["engines_configured_total"] == 1


def test_completion_keeps_missing_ml_artifact_visible_from_governance() -> None:
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc)
    result = AnalysisResult(
        file_name="script.ps1",
        file_type="script",
        sha256="d" * 64,
        file_size=64,
        is_malicious=None,
        ml_result=None,
        risk_result=RiskResult(score=0.0, level="low", breakdown=[]),
        explanation="",
        features={},
        started_at=now,
        completed_at=now,
        status="completed",
        structural_validation={"status": "validated", "complete": True},
        extraction_provenance={"status": "complete"},
        ml_governance={
            "inference": {
                "inference_status": "withheld",
                "reason": "artifact_unavailable",
            }
        },
        analysis_evidence={
            "security_intelligence": {
                "extended_risk": {
                    "coverage": {
                        "engine_states": {
                            "ioc": EngineStatus.COMPLETED_NO_FINDINGS.value,
                            "deobfuscator": EngineStatus.COMPLETED_NO_FINDINGS.value,
                            "yara": EngineStatus.DISABLED.value,
                            "capa": EngineStatus.UNSUPPORTED_INPUT.value,
                            "attck": EngineStatus.NOT_APPLICABLE.value,
                            "misp": EngineStatus.DISABLED.value,
                        },
                        "ml_coverage": "withheld",
                        "static_extraction": "complete",
                        "structural_validation": "validated",
                    }
                }
            }
        },
    )
    completion = build_completion(result, "withheld")
    core = completion["core_analysis"]
    assert core["status"] == "partial"
    assert core["complete"] is False
    assert completion["analysis_complete"] is False
    assert "artifact_unavailable" in core["basis"]
    assert any("ml:" in reason for reason in core["incomplete_reasons"])


def test_completion_exposes_core_and_optional_with_separate_denominators() -> None:
    assessment = _assess(
        {
            "yara": EngineStatus.EXTERNAL_SERVICE_UNAVAILABLE.value,
            "ioc": EngineStatus.COMPLETED_NO_FINDINGS.value,
            "capa": EngineStatus.TIMEOUT.value,
            "attck": EngineStatus.SKIPPED_DEPENDENCY_FAILED.value,
            "misp": EngineStatus.DISABLED.value,
        },
        file_type="pe",
    )
    result = _result_from_assessment(
        assessment,
        ml_result=MLResult(
            prediction=0, confidence=0.1, model_name="model", model_version="1.0"
        ),
    )
    response = build_analysis_response("core-optional-api", result)
    completion = response.completion

    assert completion is not None
    assert completion.core_analysis is not None
    assert completion.core_analysis.status == "complete"
    assert completion.core_analysis.complete is True
    assert completion.core_analysis.label == "Analysis Complete"
    assert completion.core_analysis.engines_completed == 1
    assert completion.core_analysis.engines_configured_total == 1
    assert completion.analysis_complete is True
    assert completion.analysis_complete_meaning.lower().find("core") >= 0

    assert completion.optional_enrichment is not None
    assert completion.optional_enrichment.complete is False
    assert completion.optional_enrichment.engines_completed == 0
    assert completion.optional_enrichment.engines_configured_total == 3
    assert completion.optional_enrichment.engine_states == {
        "yara": EngineStatus.EXTERNAL_SERVICE_UNAVAILABLE.value,
        "capa": EngineStatus.TIMEOUT.value,
        "attck": EngineStatus.SKIPPED_DEPENDENCY_FAILED.value,
        "misp": EngineStatus.DISABLED.value,
    }

    payload = response.model_dump()
    assert payload["completion"]["core_analysis"]["status"] == "complete"
    assert payload["completion"]["optional_enrichment"]["status"] == "unavailable"
    restored = AnalysisResponse.model_validate(payload)
    assert restored.completion.core_analysis.status == "complete"
    assert restored.completion.analysis_complete is True


def test_completion_schema_rejects_core_and_optional_contradictions() -> None:
    assessment = _assess(
        {
            "yara": EngineStatus.EXTERNAL_SERVICE_UNAVAILABLE.value,
            "ioc": EngineStatus.COMPLETED_NO_FINDINGS.value,
            "capa": EngineStatus.TIMEOUT.value,
            "attck": EngineStatus.SKIPPED_DEPENDENCY_FAILED.value,
            "misp": EngineStatus.DISABLED.value,
        },
        file_type="pe",
    )
    result = _result_from_assessment(
        assessment,
        ml_result=MLResult(
            prediction=0, confidence=0.1, model_name="model", model_version="1.0"
        ),
    )
    response = build_analysis_response("core-optional-contradiction", result)
    payload = response.model_dump()

    bad = {**payload, "completion": {**payload["completion"]}}
    bad["completion"]["analysis_complete"] = False
    with pytest.raises(ValidationError):
        AnalysisResponse.model_validate(bad)

    bad = {**payload, "completion": {**payload["completion"]}}
    bad["completion"]["core_analysis"] = {
        **payload["completion"]["core_analysis"],
        "complete": False,
        "status": "partial",
    }
    with pytest.raises(ValidationError):
        AnalysisResponse.model_validate(bad)

    bad = {**payload, "completion": {**payload["completion"]}}
    bad["completion"]["optional_enrichment"] = {
        **payload["completion"]["optional_enrichment"],
        "engine_execution": "full",
        "engines_completed": 0,
        "engines_configured_total": 3,
    }
    with pytest.raises(ValidationError):
        AnalysisResponse.model_validate(bad)


def test_consistency_accepts_core_complete_with_optional_unavailable() -> None:
    assessment = _assess(
        {
            "yara": EngineStatus.EXTERNAL_SERVICE_UNAVAILABLE.value,
            "ioc": EngineStatus.COMPLETED_NO_FINDINGS.value,
            "capa": EngineStatus.TIMEOUT.value,
            "attck": EngineStatus.SKIPPED_DEPENDENCY_FAILED.value,
            "misp": EngineStatus.DISABLED.value,
        },
        file_type="pe",
    )
    result = _result_from_assessment(assessment)
    report = check_consistency(result, "core-optional-consistent")
    assert not [finding for finding in report.findings if "coverage" in finding.code]


def test_consistency_flags_core_completion_contradiction() -> None:
    assessment = _assess(
        {
            "yara": EngineStatus.EXTERNAL_SERVICE_UNAVAILABLE.value,
            "ioc": EngineStatus.COMPLETED_NO_FINDINGS.value,
            "capa": EngineStatus.TIMEOUT.value,
            "attck": EngineStatus.SKIPPED_DEPENDENCY_FAILED.value,
            "misp": EngineStatus.DISABLED.value,
        },
        file_type="pe",
    )
    broken = dict(assessment.coverage)
    broken["core_analysis"] = {
        **broken["core_analysis"],
        "status": "complete",
        "complete": False,
    }
    result = _result_from_assessment(assessment)
    result.analysis_evidence = {
        "security_intelligence": {
            "extended_risk": {"coverage": broken, "analysis_complete": True}
        }
    }
    report = check_consistency(result, "core-optional-contradiction")
    assert any("coverage" in finding.code for finding in report.findings)


def test_report_separates_core_and_optional_coverage() -> None:
    assessment = _assess(
        {
            "yara": EngineStatus.EXTERNAL_SERVICE_UNAVAILABLE.value,
            "ioc": EngineStatus.COMPLETED_NO_FINDINGS.value,
            "capa": EngineStatus.TIMEOUT.value,
            "attck": EngineStatus.SKIPPED_DEPENDENCY_FAILED.value,
            "misp": EngineStatus.DISABLED.value,
        },
        file_type="pe",
    )
    result = _result_from_assessment(
        assessment,
        ml_result=MLResult(
            prediction=0, confidence=0.1, model_name="model", model_version="1.0"
        ),
    )
    story = ReportGenerator()._completion_section(result)
    text = "\n".join(
        item.getPlainText() for item in story if hasattr(item, "getPlainText")
    )
    assert "Core analysis: complete" in text
    assert "Analysis Complete" in text
    assert "Optional enrichment: unavailable" in text
    assert "yara=external_service_unavailable" in text
    assert "capa=timeout" in text
    assert "misp=disabled" in text
    assert "0 of 3 applicable and configured optional engines completed" in text
    assert "Legacy combined engine execution" not in text


def test_build_completion_legacy_archive_without_new_structures_stays_honest() -> None:
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc)
    result = AnalysisResult(
        file_name="sample.tar",
        file_type="archive",
        sha256="b" * 64,
        file_size=1024,
        is_malicious=None,
        ml_result=None,
        risk_result=RiskResult(score=0.0, level="low", breakdown=[]),
        explanation="",
        features={},
        started_at=now,
        completed_at=now,
        status="completed",
        structural_validation={"status": "validated", "complete": True},
        extraction_provenance={"status": "complete"},
        analysis_evidence={
            "security_intelligence": {
                "extended_risk": {
                    "coverage": {
                        "engines_completed": 2,
                        "engines_configured_total": 2,
                        "engines_total": 5,
                        "engine_execution": "full",
                        "engine_execution_ratio": 1.0,
                        "engine_states": {
                            "yara": EngineStatus.COMPLETED_NO_FINDINGS.value,
                            "ioc": EngineStatus.COMPLETED_NO_FINDINGS.value,
                        },
                    }
                }
            }
        },
    )
    completion = build_completion(result, None)
    assert completion["core_analysis"]["status"] == "partial"
    assert completion["core_analysis"]["complete"] is False
    assert completion["analysis_complete"] is False
    assert completion["optional_enrichment"]["engines_completed"] == 1
    assert completion["optional_enrichment"]["engines_configured_total"] == 1

@pytest.mark.parametrize(
    "file_type",
    [
        "pe",
        "apk",
        "pdf",
        "script",
        "archive",
        "ooxml",
        "legacy_office",
        "elf",
        "msi",
    ],
)
def test_core_completeness_is_independent_of_optional_engines_for_all_analyzers(
    file_type: str,
) -> None:
    statuses = {
        name: EngineStatus.COMPLETED_NO_FINDINGS.value
        for name in applicable_engines(file_type)
    }

    assessment = _assess(statuses, file_type=file_type)
    core = assessment.coverage["core_analysis"]
    if file_type == "archive":
        # Archive processing remains metadata-only, not recursive member analysis.
        assert core["status"] == "partial"
        assert core["complete"] is False
    else:
        assert core["status"] == "complete"
        assert core["complete"] is True

    extraction_gap = _assess(
        statuses, file_type=file_type, extraction="partial"
    ).coverage["core_analysis"]
    assert extraction_gap["status"] == "partial"
    assert extraction_gap["complete"] is False

    validation_gap = _assess(
        statuses, file_type=file_type, structural="indeterminate"
    ).coverage["core_analysis"]
    assert validation_gap["status"] == "partial"
    assert validation_gap["complete"] is False

