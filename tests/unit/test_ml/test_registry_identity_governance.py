"""One model identity must not mean two governance answers.

The executor checks the production registry before the experimental one. If the
same name/version exists in both with contradictory governance, that ordering
would silently select one record. These tests pin the fail-closed rule: a
conflict makes the identity ambiguous, not enforceable.
"""

from __future__ import annotations

from datetime import datetime, timezone

from malguard.common.types import AnalysisResult, MLResult, RiskResult
from malguard.ml.registry.model_registry import ModelRecord

NAME = "shared_candidate"
VERSION = "1.0.0"


def _record(**sidecar) -> ModelRecord:
    return ModelRecord(
        name=NAME,
        version=VERSION,
        model_type="xgboost",
        target_analyzer="pe",
        model=object(),
        feature_names=[],
        provenance={},
        sidecar=sidecar,
    )


class _Registry:
    def __init__(self, record: ModelRecord | None) -> None:
        self.record = record

    def load(self, name: str, version: str):
        return self.record


class _Engine:
    def __init__(self, record: ModelRecord | None) -> None:
        self.registry = _Registry(record)


class _DualService:
    """Production engine plus the experimental one the executor probes."""

    def __init__(
        self, production: ModelRecord | None, experimental: ModelRecord | None
    ) -> None:
        self.engine = _Engine(production)
        self._experimental_engine = _Engine(experimental)

    def _experimental(self) -> _Engine:
        return self._experimental_engine


def _executor(production: ModelRecord | None, experimental: ModelRecord | None):
    from malguard.execution.executor import AnalysisExecutor

    executor = AnalysisExecutor.__new__(AnalysisExecutor)
    executor.inference_service = _DualService(production, experimental)
    return executor


def _governed(
    production: ModelRecord | None, experimental: ModelRecord | None
) -> MLResult:
    result = MLResult(
        prediction=1,
        confidence=0.93,
        model_name=NAME,
        model_version=VERSION,
    )
    return _executor(production, experimental)._govern_ml_result(result)


def _analysis(ml: MLResult) -> AnalysisResult:
    return AnalysisResult(
        file_name="sample.exe",
        file_type="pe",
        sha256="0" * 64,
        file_size=1,
        is_malicious=(ml.prediction == 1) if ml.enforcement_eligible else None,
        ml_result=ml,
        risk_result=RiskResult(score=29.9, level="medium"),
        explanation="",
        features={},
        started_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc),
    )


def test_an_approved_production_record_cannot_hide_a_report_only_experiment() -> None:
    governed = _governed(
        _record(is_active=True, experimental=False, enforcement_approved=True),
        _record(is_active=True, report_only=True),
    )

    assert governed.enforcement_eligible is False
    assert governed.effective_enforcement_mode == "report_only"
    assert "registry_identity_ambiguous" in governed.enforcement_reason


def test_a_report_only_production_record_and_an_approved_experiment_are_ambiguous() -> None:
    governed = _governed(
        _record(is_active=True, report_only=True),
        _record(is_active=True, experimental=False, enforcement_approved=True),
    )

    assert governed.enforcement_eligible is False
    assert governed.effective_enforcement_mode == "report_only"
    assert "registry_identity_ambiguous" in governed.enforcement_reason


def test_conflicting_maturity_is_ambiguous() -> None:
    governed = _governed(
        _record(is_active=True, experimental=False),
        _record(is_active=True, experimental=True),
    )

    assert governed.enforcement_eligible is False
    assert "registry_identity_ambiguous" in governed.enforcement_reason


def test_conflicting_configured_modes_are_ambiguous_even_when_both_are_advisory() -> None:
    governed = _governed(
        _record(
            is_active=True,
            experimental=True,
            activation_policy={"mode": "full_enforcement"},
        ),
        _record(
            is_active=True,
            experimental=True,
            activation_policy={"mode": "report_only"},
        ),
    )

    assert governed.enforcement_eligible is False
    assert "registry_identity_ambiguous" in governed.enforcement_reason


def test_equivalent_duplicate_metadata_keeps_the_existing_resolution() -> None:
    governed = _governed(
        _record(is_active=True, experimental=True),
        _record(is_active=True, experimental=True),
    )

    # Both records agree, so production still wins; the answer is advisory for
    # the ordinary experimental reason, not because the identity is ambiguous.
    assert governed.enforcement_eligible is False
    assert "registry_identity_ambiguous" not in governed.enforcement_reason
    assert "experimental" in governed.enforcement_reason


def test_equivalent_duplicate_approvals_keep_the_existing_resolution() -> None:
    governed = _governed(
        _record(is_active=True, experimental=False, enforcement_approved=True),
        _record(is_active=True, experimental=False, enforcement_approved=True),
    )

    assert governed.enforcement_eligible is True
    assert governed.effective_enforcement_mode == "full_enforcement"


def test_a_unique_production_record_still_resolves() -> None:
    governed = _governed(
        _record(is_active=True, experimental=False, enforcement_approved=True),
        None,
    )

    assert governed.enforcement_eligible is True
    assert governed.effective_enforcement_mode == "full_enforcement"


def test_a_unique_experimental_record_still_resolves() -> None:
    governed = _governed(
        None,
        _record(is_active=True, experimental=True),
    )

    assert governed.enforcement_eligible is False
    assert governed.effective_enforcement_mode == "report_only"
    assert "registry_identity_ambiguous" not in governed.enforcement_reason


def test_an_ambiguous_identity_keeps_the_prediction_but_not_a_verdict() -> None:
    from malguard.api.presentation import build_analysis_response

    governed = _governed(
        _record(is_active=True, experimental=False, enforcement_approved=True),
        _record(is_active=True, report_only=True),
    )

    assert governed.prediction == 1
    assert governed.confidence == 0.93

    result = _analysis(governed)
    # Evidence-derived (medium static risk); the ambiguous prediction is kept
    # but never becomes the verdict.
    assert result.verdict == "suspicious"
    assert result.verdict != "malicious"
    assert result.is_malicious is None
    assert "registry_identity_ambiguous" in result.verdict_reason

    response = build_analysis_response("ambiguous-id", result)
    assert response.ml_prediction == 1
    assert response.ml_enforcement_eligible is False
    assert "registry_identity_ambiguous" in response.ml_enforcement_reason
    assert response.verdict == "suspicious"
    assert response.is_malicious is None


def test_an_ambiguous_identity_is_withheld_by_the_prediction_boundary() -> None:
    """The predictor must not return a scored result for an ambiguous identity.

    ``_govern_ml_result`` annotates the reason; the executor's prediction
    boundary then discards the result entirely, so no probability and no SHAP
    explanation is ever presented.
    """
    from malguard.execution.executor import AnalysisExecutor

    governed = _governed(
        _record(is_active=True, experimental=False, enforcement_approved=True),
        _record(is_active=True, report_only=True),
    )

    assert AnalysisExecutor._withhold_ambiguous_identity(governed) is None
    assert AnalysisExecutor._withhold_ambiguous_identity(
        _governed(_record(is_active=True, report_only=True), None)
    ) is not None


def test_a_different_artifact_reusing_the_identity_does_not_make_it_ambiguous() -> None:
    """Production first; a different digest is a different candidate."""
    production = ModelRecord(
        name=NAME,
        version=VERSION,
        model_type="lightgbm",
        target_analyzer="pe",
        model=object(),
        feature_names=[],
        provenance={"artifact_sha256": "a" * 64},
        sidecar={
            "is_active": True,
            "experimental": False,
            "enforcement_approved": True,
        },
    )
    experimental = ModelRecord(
        name=NAME,
        version=VERSION,
        model_type="lightgbm",
        target_analyzer="pe",
        model=object(),
        feature_names=[],
        provenance={"artifact_sha256": "b" * 64},
        sidecar={"is_active": False, "report_only": True},
    )

    governed = _executor(production, experimental)._govern_ml_result(
        MLResult(
            prediction=1,
            confidence=0.93,
            model_name=NAME,
            model_version=VERSION,
        )
    )

    assert "registry_identity_ambiguous" not in governed.enforcement_reason
    assert governed.enforcement_eligible is True


def test_an_unknown_digest_still_fails_closed_as_ambiguous() -> None:
    production = ModelRecord(
        name=NAME,
        version=VERSION,
        model_type="lightgbm",
        target_analyzer="pe",
        model=object(),
        feature_names=[],
        provenance={"artifact_sha256": "a" * 64},
        sidecar={
            "is_active": True,
            "experimental": False,
            "enforcement_approved": True,
        },
    )
    experimental = ModelRecord(
        name=NAME,
        version=VERSION,
        model_type="lightgbm",
        target_analyzer="pe",
        model=object(),
        feature_names=[],
        provenance={},
        sidecar={"is_active": True, "report_only": True},
    )

    governed = _executor(production, experimental)._govern_ml_result(
        MLResult(
            prediction=1,
            confidence=0.93,
            model_name=NAME,
            model_version=VERSION,
        )
    )

    assert "registry_identity_ambiguous" in governed.enforcement_reason
    assert governed.enforcement_eligible is False
