"""Threshold loading and enforcement governance.

The PE candidate declares its own frozen threshold and is experimental. Serving
must read that exact value, never fall back to 0.5 silently, and must not let an
experimental prediction become a terminal system verdict.
"""

from __future__ import annotations

import json
import math
from datetime import datetime, timezone
from pathlib import Path

import pytest

from malguard.common.types import AnalysisResult, MLResult, RiskResult
from malguard.ml.enforcement import apply_decision, decide_enforcement
from malguard.ml.inference import InferenceService
from malguard.ml.registry.model_registry import ModelRecord
from malguard.ml.threshold import ThresholdConfigurationError, resolve_threshold
from tests.conftest import requires_model_artifacts

REPO = Path(__file__).resolve().parents[3]
WIN32_SIDECAR = REPO / "models" / "win32_candidate_v0.3.0.json"


def _ml(**overrides) -> MLResult:
    values = {
        "prediction": 0,
        "confidence": 0.148674,
        "model_name": "win32_candidate",
        "model_version": "0.3.0",
        "enforcement_eligible": False,
        "enforcement_reason": "experimental, no approval",
    }
    values.update(overrides)
    return MLResult(**values)


def _result(
    ml: MLResult | None,
    *,
    stored_verdict: str | None = None,
    risk_level: str = "medium",
    risk_score: float = 29.9,
) -> AnalysisResult:
    return AnalysisResult(
        file_name="TreeSize.exe",
        file_type="pe",
        sha256="0" * 64,
        file_size=1,
        is_malicious=None,
        ml_result=ml,
        risk_result=RiskResult(score=risk_score, level=risk_level),
        explanation="",
        features={},
        started_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc),
        stored_verdict=stored_verdict,
    )


# ---------------------------------------------------------------- threshold


@requires_model_artifacts("models/win32_candidate_v0.3.0.json")
def test_the_real_pe_sidecar_threshold_is_read_exactly() -> None:
    sidecar = json.loads(WIN32_SIDECAR.read_text(encoding="utf-8-sig"))
    declaration = resolve_threshold(sidecar)
    assert declaration.value == 0.4173818315437171
    assert declaration.source == "sidecar.threshold"
    assert declaration.is_explicit


def test_a_legacy_provenance_threshold_is_still_read() -> None:
    declaration = resolve_threshold({"provenance": {"threshold": 0.25}})
    assert declaration.value == 0.25
    assert declaration.source == "provenance.threshold"


def test_no_declaration_is_explicitly_the_estimator_default() -> None:
    declaration = resolve_threshold({"provenance": {}})
    assert declaration.value is None
    assert declaration.source == "estimator_default"


@pytest.mark.parametrize(
    "value",
    [
        0,
        1,
        0.0,
        1.0,
        -0.01,
        1.01,
        math.nan,
        math.inf,
        -math.inf,
        True,
        False,
        "0.42",
        [0.42],
    ],
)
def test_an_invalid_declared_threshold_is_rejected_not_replaced(value) -> None:
    with pytest.raises(ThresholdConfigurationError):
        resolve_threshold({"threshold": value})


def test_an_explicit_null_threshold_is_a_legacy_declaration() -> None:
    declaration = resolve_threshold({"threshold": None})
    assert declaration.source == "estimator_default"


class _Registry:
    def __init__(self, record: ModelRecord) -> None:
        self.record = record

    def load(self, name: str, version: str) -> ModelRecord:
        return self.record


class _Engine:
    def __init__(self, record: ModelRecord) -> None:
        self.registry = _Registry(record)


def _pe_record() -> ModelRecord:
    return ModelRecord(
        name="win32_candidate",
        version="0.3.0",
        model_type="xgboost",
        target_analyzer="pe",
        # No native threshold: the sidecar value is the decision rule.
        model=object(),
        feature_names=[],
        provenance={},
        sidecar={
            "is_active": True,
            "experimental": True,
            "threshold": 0.4173818315437171,
        },
    )


def test_the_sidecar_threshold_decides_a_probability_the_default_would_not() -> None:
    result = MLResult(
        prediction=0,  # estimator default 0.5 would keep this at benign
        confidence=0.44,
        model_name="win32_candidate",
        model_version="0.3.0",
    )

    applied = InferenceService._apply_sidecar_threshold(
        _Engine(_pe_record()), "win32_candidate", "0.3.0", result
    )

    assert applied.threshold == 0.4173818315437171
    assert applied.threshold_source == "sidecar.threshold"
    assert applied.prediction == 1
    # The model's own answer survives, but it is advisory.
    assert applied.enforcement_eligible is False


# --------------------------------------------------------------- enforcement


@requires_model_artifacts("models/win32_candidate_v0.3.0.json")
def test_the_pe_candidate_is_advisory_despite_is_active_and_full_enforcement() -> None:
    sidecar = json.loads(WIN32_SIDECAR.read_text(encoding="utf-8-sig"))
    decision = decide_enforcement(sidecar)
    assert decision.configured_mode == "full_enforcement"
    assert decision.effective_mode == "report_only"
    assert decision.enforceable is False
    assert "experimental" in decision.reason
    assert decision.approved is False


def test_explicit_approval_allows_enforcement() -> None:
    decision = decide_enforcement(
        {
            "is_active": True,
            "experimental": True,
            "enforcement_approved": True,
        }
    )
    assert decision.enforceable is True


def test_activation_eligibility_alone_is_not_approval() -> None:
    decision = decide_enforcement(
        {
            "is_active": True,
            "experimental": True,
            "activation": {"eligible": True, "is_active": True},
        }
    )
    assert decision.enforceable is False


def test_report_only_wins_over_a_contradictory_full_enforcement_mode() -> None:
    decision = decide_enforcement(
        {
            "is_active": True,
            "report_only": True,
            "activation_policy": {"mode": "full_enforcement"},
        }
    )
    assert decision.enforceable is False
    assert "contradictory" in decision.reason


def test_an_unknown_mode_fails_closed() -> None:
    decision = decide_enforcement(
        {"is_active": True, "activation_policy": {"mode": "yolo"}}
    )
    assert decision.enforceable is False
    assert "unknown" in decision.reason


def test_an_inactive_approved_model_is_still_report_only() -> None:
    decision = decide_enforcement(
        {"is_active": False, "enforcement_approved": True}
    )
    assert decision.enforceable is False
    assert "not active" in decision.reason


def test_the_maturity_gate_applies_to_every_format() -> None:
    sidecar = {"is_active": True, "experimental": True, "threshold": 0.5}
    for target in ("pe", "pdf", "apk", "script", "elf", "ooxml", "archive", "msi"):
        record = ModelRecord(
            name=f"{target}_candidate",
            version="0.1.0",
            model_type="xgboost",
            target_analyzer=target,
            model=object(),
            feature_names=[],
            provenance={},
            sidecar=sidecar,
        )
        assert record.enforcement.enforceable is False, target
        assert record.enforcement.effective_mode == "report_only", target


def test_missing_governance_metadata_fails_closed() -> None:
    decision = decide_enforcement({"is_active": True, "threshold": 0.5})
    assert decision.enforceable is False
    assert decision.effective_mode == "report_only"
    assert "no governance metadata" in decision.reason


def test_apply_decision_marks_an_advisory_prediction_without_erasing_it() -> None:
    ml = MLResult(
        prediction=1,
        confidence=0.93,
        model_name="pdf_candidate",
        model_version="0.3.0",
    )
    decision = decide_enforcement(
        {"is_active": True, "experimental": True, "threshold": 0.5}
    )

    applied = apply_decision(ml, decision)

    assert applied is ml
    assert applied.prediction == 1
    assert applied.confidence == 0.93
    assert applied.enforcement_eligible is False
    assert applied.effective_enforcement_mode == "report_only"
    assert applied.configured_enforcement_mode == "full_enforcement"
    assert applied.experimental is True
    assert applied.enforcement_reason == decision.reason


# ------------------------------------------------------------------ verdict


def test_an_advisory_benign_prediction_does_not_become_benign() -> None:
    result = _result(_ml(prediction=0))
    # The medium static risk stands on its own; the advisory model neither
    # clears it nor is consulted to decide it.
    assert result.verdict == "suspicious"
    assert result.verdict != "benign"
    assert result.ml_result is not None
    assert result.ml_result.prediction == 0
    assert result.verdict_reason


def test_an_advisory_malicious_prediction_does_not_become_malicious() -> None:
    result = _result(_ml(prediction=1))
    # Evidence-derived outcome (medium static risk), never the model opinion.
    assert result.verdict == "suspicious"
    assert result.verdict != "malicious"
    assert result.ml_result is not None
    assert result.ml_result.prediction == 1


def test_an_enforced_prediction_is_governed_by_evidence() -> None:
    # An enforced malicious answer is terminal; an enforced benign answer
    # still cannot clear measured medium-risk static evidence.
    assert _result(_ml(prediction=1, enforcement_eligible=True)).verdict == "malicious"
    assert _result(_ml(prediction=0, enforcement_eligible=True)).verdict == "suspicious"
    assert (
        _result(
            _ml(prediction=0, enforcement_eligible=True),
            risk_level="low",
            risk_score=5.0,
        ).verdict
        == "benign"
    )


def test_a_stored_inconclusive_verdict_survives_a_reload() -> None:
    result = _result(_ml(prediction=1), stored_verdict="inconclusive")
    assert result.verdict == "inconclusive"


def test_governance_and_verdict_survive_a_database_reload() -> None:
    from uuid import uuid4

    from malguard.api.analysis_store import AnalysisStore, analysis_store

    analysis_id = str(uuid4())
    ml = _ml(
        prediction=1,
        threshold=0.4173818315437171,
        threshold_source="sidecar.threshold",
        calibration_status="not_recorded",
        configured_enforcement_mode="full_enforcement",
        effective_enforcement_mode="report_only",
        experimental=True,
    )
    result = _result(ml)
    # The executor persists exactly this dictionary next to the row.
    result.ml_governance = {
        "threshold": ml.threshold,
        "threshold_source": ml.threshold_source,
        "calibration_status": ml.calibration_status,
        "enforcement_eligible": ml.enforcement_eligible,
        "enforcement_reason": ml.enforcement_reason,
        "configured_enforcement_mode": ml.configured_enforcement_mode,
        "effective_enforcement_mode": ml.effective_enforcement_mode,
        "experimental": ml.experimental,
    }
    analysis_store.create(
        analysis_id,
        file_name=result.file_name,
        file_type=result.file_type,
        sha256=result.sha256,
        file_size=result.file_size,
    )
    analysis_store.save(analysis_id, result)

    restored = AnalysisStore().get(analysis_id)
    assert restored is not None
    # The stored system verdict is what was decided at analysis time, not a
    # verdict re-derived from the persisted advisory prediction on read.
    assert restored.verdict == "suspicious"
    assert restored.ml_result is not None
    assert restored.ml_result.prediction == 1
    assert restored.ml_result.threshold == 0.4173818315437171
    assert restored.ml_result.threshold_source == "sidecar.threshold"
    assert restored.ml_result.enforcement_eligible is False
    assert restored.ml_result.effective_enforcement_mode == "report_only"
    assert restored.ml_result.experimental is True


def test_incomplete_governance_metadata_cannot_redecide_the_stored_outcome() -> None:
    """A reload with an incomplete governance dictionary is still governed by
    the outcome recorded at analysis time: the advisory prediction stays
    visible, but no reconstructed eligibility can turn low risk into benign."""
    from uuid import uuid4

    from malguard.api.analysis_store import AnalysisStore, analysis_store

    analysis_id = str(uuid4())
    result = _result(_ml(prediction=0, confidence=0.02), risk_level="low", risk_score=5.0)
    # Missing threshold, eligibility and maturity keys: exactly the legacy /
    # truncated shape a partially written sidecar produces.
    result.ml_governance = {"effective_enforcement_mode": "report_only"}
    analysis_store.create(
        analysis_id,
        file_name=result.file_name,
        file_type=result.file_type,
        sha256=result.sha256,
        file_size=result.file_size,
    )
    analysis_store.save(analysis_id, result)

    restored = AnalysisStore().get(analysis_id)
    assert restored is not None
    assert restored.verdict == "low_risk"
    assert restored.verdict != "benign"
    assert restored.ml_result is not None
    assert restored.ml_result.prediction == 0
    assert restored.ml_result.effective_enforcement_mode == "report_only"


def test_the_api_response_exposes_threshold_and_enforcement_separately() -> None:
    from malguard.api.presentation import build_analysis_response

    ml = _ml(
        prediction=0,
        threshold=0.4173818315437171,
        threshold_source="sidecar.threshold",
        calibration_status="not_recorded",
    )
    response = build_analysis_response("analysis-id", _result(ml))

    assert response.ml_prediction == 0
    assert response.ml_threshold == 0.4173818315437171
    assert response.ml_threshold_source == "sidecar.threshold"
    assert response.ml_calibration_status == "not_recorded"
    assert response.ml_enforcement_eligible is False
    assert response.ml_configured_enforcement_mode == ""
    assert response.verdict == "suspicious"
    assert response.verdict_reason


# ------------------------------------------------- executor verdict boundary


class _Registry:
    def __init__(self, record=None) -> None:
        self.record = record

    def load(self, name: str, version: str):
        return self.record


class _Engine:
    def __init__(self, record=None) -> None:
        self.registry = _Registry(record)


class _Service:
    def __init__(self, record=None) -> None:
        self.engine = _Engine(record)

    def _experimental(self):
        raise RuntimeError("no experimental registry in this test")


class _Record:
    def __init__(self, decision) -> None:
        self.enforcement = decision


def _executor(record=None):
    from malguard.execution.executor import AnalysisExecutor

    executor = AnalysisExecutor.__new__(AnalysisExecutor)
    executor.inference_service = _Service(record)
    return executor


def test_the_executor_boundary_governs_a_bare_result_that_looked_enforceable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    executor = _executor(record=None)
    bare = MLResult(
        prediction=1,
        confidence=0.93,
        model_name="pdf_candidate",
        model_version="0.3.0",
    )
    # A default MLResult claims enforcement; the boundary must override it.
    assert bare.enforcement_eligible is True
    monkeypatch.setattr(
        executor, "_predict_impl", lambda *a, **k: (bare, None, "predicted")
    )

    governed, error, outcome = executor._predict({}, "pdf", "sample.pdf")

    assert governed is bare
    assert governed.prediction == 1
    assert governed.confidence == 0.93
    assert governed.enforcement_eligible is False
    assert governed.effective_enforcement_mode == "report_only"
    assert governed.governance_applied is True
    assert "no governance metadata" in governed.enforcement_reason
    assert error is None
    assert outcome == "predicted"


def test_an_approved_record_is_enforced_through_the_executor_boundary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    decision = decide_enforcement(
        {
            "is_active": True,
            "experimental": False,
            "enforcement_approved": True,
            "threshold": 0.5,
        }
    )
    executor = _executor(record=_Record(decision))
    bare = MLResult(
        prediction=0,
        confidence=0.12,
        model_name="pdf_candidate",
        model_version="0.3.0",
    )
    monkeypatch.setattr(
        executor, "_predict_impl", lambda *a, **k: (bare, None, "predicted")
    )

    governed, _, _ = executor._predict({}, "pdf", "sample.pdf")

    assert governed.enforcement_eligible is True
    assert governed.effective_enforcement_mode == "full_enforcement"
    assert governed.enforcement_reason == "explicit enforcement approval recorded"


def test_a_bare_dedicated_service_result_is_made_advisory_by_its_sidecar() -> None:
    executor = _executor()
    bare = MLResult(
        prediction=0,
        confidence=0.05,
        model_name="powershell_candidate",
        model_version="0.1.0",
    )

    governed = executor._govern_ml_result(
        bare,
        sidecar={"is_active": True, "experimental": True, "threshold": 0.46},
    )

    assert governed.prediction == 0
    assert governed.enforcement_eligible is False
    assert governed.experimental is True
    assert governed.governance_applied is True


def test_the_apk_result_carries_its_verified_sidecar_to_the_boundary() -> None:
    from malguard.mobile.apk_inference import ApkInferenceResult

    sidecar = {"is_active": True, "experimental": True, "threshold": 0.25}
    result = ApkInferenceResult(
        file_name="sample.apk",
        sha256="0" * 64,
        package_name=None,
        version_name=None,
        version_code=None,
        model="apk_candidate_v0.3.0",
        model_version="0.3.0",
        status="completed",
        prediction="Suspicious",
        probability=0.9,
        governance=sidecar,
    )

    assert result.as_dict()["governance"] == sidecar
