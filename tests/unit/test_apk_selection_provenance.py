"""APK model selection is persisted, not inferred from the executor's history.

The APK worker loads exactly the artifact the central selection resolved. The
selection layer's answer is a separate fact from what executed, so it has to
survive into the observability payload and the API response even when the
prediction is withheld.
"""

from __future__ import annotations

from datetime import datetime, timezone

from malguard.api.presentation import build_analysis_response
from malguard.common.types import AnalysisResult, MLResult, RiskResult
from malguard.execution.executor import _ml_governance

APK_MODEL = "apk_candidate"


def _resolution() -> dict[str, object]:
    """The shape ``resolve_for_inference('apk')`` returns."""
    return {
        "model_name": APK_MODEL,
        "model_version": "0.3.0",
        "target_analyzer": "apk",
        "artifact_sha256": "b" * 64,
        "artifact_path": "/models/apk_candidate_v0.3.0.joblib",
        "sidecar_path": "",
        "schema_id": None,
        "algorithm": "xgboost",
        "evidence_class": "C",
        "enforcement_mode": "full_enforcement",
        "configured_enforcement_mode": "full_enforcement",
        "effective_enforcement_mode": "report_only",
        "enforcement_eligible": False,
        "enforcement_reason": "model is experimental",
        "selection_policy_version": "1",
        "selection_reason": "only active candidate on the route",
        "selection_tier": "provisional",
        "selection_status": "degraded",
        "comparison_status": "not_comparable",
        "quality_gate_failures": ["no_holdout_comparison"],
        "is_active": True,
    }


def _ml() -> MLResult:
    return MLResult(
        prediction=0,
        confidence=0.020618,
        model_name=APK_MODEL,
        model_version="0.3.0",
        feature_importance={},
        feature_importance_kind="none",
        feature_importance_scope="global",
        feature_schema_id="apk_lamda_v030",
        schema_id="apk_lamda_v030",
        threshold=0.25,
        threshold_source="sidecar.threshold",
        calibration_status="not_recorded",
        enforcement_eligible=False,
        enforcement_reason="model is experimental",
        configured_enforcement_mode="full_enforcement",
        effective_enforcement_mode="report_only",
        experimental=True,
    )


def _result(**overrides) -> AnalysisResult:
    defaults = {
        "file_name": "Vortix.apk",
        "file_type": "apk",
        "sha256": "a" * 64,
        "file_size": 1024,
        "is_malicious": False,
        "ml_result": _ml(),
        "risk_result": RiskResult(score=25.0, level="low", breakdown=[]),
        "explanation": "",
        "features": {"f": 1.0},
        "started_at": datetime.now(timezone.utc),
        "completed_at": datetime.now(timezone.utc),
        "status": "completed",
    }
    defaults.update(overrides)
    return AnalysisResult(**defaults)


def test_apk_resolution_is_normalized_into_selection_provenance() -> None:
    governance = _ml_governance(None, _resolution())

    assert governance is not None
    selection = governance["selection"]
    assert selection["route"] == "apk"
    assert selection["selected_model"] == APK_MODEL
    assert selection["selected_version"] == "0.3.0"
    assert selection["selection_status"] == "degraded"
    assert selection["quality_gate_failures"] == ["no_holdout_comparison"]
    assert selection["reason"] == "only active candidate on the route"


def test_apk_response_reports_the_selection_and_its_evidence_state() -> None:
    result = _result(ml_governance={"selection": _ml_governance(None, _resolution())["selection"]})

    response = build_analysis_response("apk-selection", result)

    assert response.ml_selected_model == APK_MODEL
    assert response.ml_selected_version == "0.3.0"
    assert response.ml_selection_route == "apk"
    assert response.ml_selection_status == "Degraded (provisional)"
    assert response.ml_selection_reason == "only active candidate on the route"


def test_withheld_apk_still_reports_which_candidate_was_selected() -> None:
    result = _result(
        ml_result=None,
        ml_error="inference withheld",
        ml_governance={"selection": _ml_governance(None, _resolution())["selection"]},
    )

    response = build_analysis_response("apk-withheld", result)

    assert response.ml_selected_model == APK_MODEL
    assert response.model_name is None
