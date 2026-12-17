"""The 13 required PE risk scenarios, as controlled inputs (never executed).

Each scenario pins the context distinction that matters: a signature or an
installer-shaped overlay must never erase independent evidence, and an
unrecognised/unverifiable state must stay that way rather than being guessed.
"""

from __future__ import annotations

from dataclasses import dataclass

from malguard.common.types import RiskResult
from malguard.ml.explainability.local_explanation import LocalExplanation
from malguard.risk.engine import RiskEngine
from malguard.security_intelligence.capa import runner as runner_module
from malguard.security_intelligence.capa.runner import CapaRunner, CapaStatus
from malguard.security_intelligence.explanations import ModelExplainer
from malguard.security_intelligence.risk_engine import ExtendedRiskEngine

VALID = {
    "signature_integrity": "valid",
    "signature_reason": "successful",
    "signer_name": "Example Publisher",
}
UNSIGNED = {
    "signature_integrity": "not_applicable",
    "signature_reason": "not_applicable",
    "signer_name": None,
}


def _engine():
    return RiskEngine()


def _layout(*, container, ratio=0.6):
    return {
        "sections": [{"name": ".text", "offset": 1024, "size": 2048, "entropy": 6.0}],
        "overlay": {
            "offset": 4096,
            "size": 8192,
            "size_ratio": ratio,
            "entropy": 7.95,
            "container": container,
        },
    }


def _entropy(result):
    return next(f for f in result.breakdown if f.factor_name == "High Entropy")


def test_01_signed_installer_with_high_entropy_is_explained_not_exempted() -> None:
    result = _engine().compute(
        {"entropy": 7.9}, None,
        pe_evidence={"authenticode": VALID, "pe_layout": _layout(container="7z")},
    )
    text = _entropy(result).description
    assert "signature verifies" in text and "7z" in text
    assert _entropy(result).contribution > 0


def test_02_signed_app_with_generic_api_imports_keeps_import_wording() -> None:
    result = _engine().compute(
        {"suspicious_api_count": 2}, None, pe_evidence={"authenticode": VALID}
    )
    factor = next(f for f in result.breakdown if f.factor_name == "Suspicious API Imports")
    assert "not observed" in factor.description
    assert factor.contribution > 0


def test_03_signature_never_cancels_independent_suspicious_evidence() -> None:
    result = _engine().compute(
        {"entropy": 7.9, "suspicious_api_count": 6},
        None,
        pe_evidence={"authenticode": VALID},
    )
    names = {f.factor_name for f in result.breakdown}
    assert {"High Entropy", "Suspicious API Imports"} <= names
    assert result.score >= 30.0


def test_04_unsigned_high_entropy_says_unsigned() -> None:
    result = _engine().compute(
        {"entropy": 7.9}, None, pe_evidence={"authenticode": UNSIGNED}
    )
    assert "No Authenticode signature" in _entropy(result).description


def test_05_unsigned_suspicious_imports_are_scored_as_imports() -> None:
    result = _engine().compute({"suspicious_api_count": 4}, None)
    assert any(f.factor_name == "Suspicious API Imports" for f in result.breakdown)
    assert result.score > 0


def test_06_invalid_signature_is_stated_as_not_verifying() -> None:
    invalid = {
        "signature_integrity": "invalid",
        "signature_reason": "invalid_digest",
        "signer_name": "X",
    }
    result = _engine().compute(
        {"entropy": 7.9}, None, pe_evidence={"authenticode": invalid}
    )
    text = _entropy(result).description
    assert "does NOT verify" in text and "signature verifies" not in text


def test_07_valid_signature_from_any_publisher_is_context_only() -> None:
    other = dict(VALID, signer_name="Different Trusted Publisher")
    result = _engine().compute(
        {"entropy": 7.9}, None, pe_evidence={"authenticode": other}
    )
    text = _entropy(result).description
    assert "Different Trusted Publisher" in text
    assert _entropy(result).contribution == 19.0  # (7.9-6)/2*20


def test_08_compressed_overlay_with_installer_structure_is_recognised() -> None:
    result = _engine().compute(
        {"entropy": 7.9},
        None,
        pe_evidence={"pe_layout": _layout(container="cab")},
    )
    assert "recognizable cab container" in _entropy(result).description


def test_09_large_overlay_without_metadata_stays_unexplained() -> None:
    result = _engine().compute(
        {"entropy": 7.9},
        None,
        pe_evidence={"pe_layout": _layout(container=None, ratio=0.7)},
    )
    assert "no installer/archive container was recognized" in _entropy(result).description


class _Proc:
    pid = 1

    def __init__(self, returncode: int, stdout: str = "", stderr: str = "") -> None:
        self.returncode = returncode
        self._out = stdout
        self._err = stderr
        self.stdout = None

    def communicate(self, timeout=None):
        return self._out, self._err


def test_10_capa_execution_failure_stays_visible(monkeypatch) -> None:
    monkeypatch.setattr(
        runner_module.subprocess, "Popen",
        lambda *a, **k: _Proc(2, stderr="rule load failed"),
    )
    result = CapaRunner(capa_binary=__file__, rules_dir=None)._execute_capa(
        "C:/samples/sample.exe"
    )
    assert result.status is CapaStatus.ERROR
    assert result.error == "capa exited with code 2"
    assert result.diagnostics["exit_code"] == 2
    assert "rule load failed" in result.diagnostics["stderr_excerpt"]


def test_11_capa_success_exposes_attack_references(monkeypatch) -> None:
    payload = (
        '{"meta": {"version": "10.0.0"}, "rules": {"r": {"meta": {"name": "n",'
        ' "attack": [{"id": "T1059"}]}, "matches": [1]}}}'
    )
    monkeypatch.setattr(
        runner_module.subprocess, "Popen", lambda *a, **k: _Proc(0, stdout=payload)
    )
    result = CapaRunner(capa_binary=__file__, rules_dir=None)._execute_capa(
        "C:/samples/sample.exe"
    )
    assert result.status is CapaStatus.COMPLETED_WITH_FINDINGS
    assert result.matches[0].attck_references == ["T1059"]
    assert result.diagnostics["exit_code"] == 0


def test_12_complete_features_with_advisory_ml_keep_static_score() -> None:
    result = _engine().compute(
        {"entropy": 7.0, "suspicious_api_count": 2},
        _AdvisoryML(prediction=1, confidence=0.9),
    )
    assert "advisory" in result.score_basis
    assert not any(f.evidence == "model_signal" for f in result.breakdown)


def test_13_verified_shap_explanation_with_report_only_governance() -> None:
    explanation = LocalExplanation(
        method="shap",
        base_value=0.1,
        contributions=(("entropy", 0.4),),
        total_contribution=0.4,
        reference_output=0.5,
        verified=True,
    )
    result = ModelExplainer().explain_ml_result(
        _ExplainedML(
            prediction=1,
            shadow_prediction=1,
            report_only=True,
            enforcement_eligible=False,
            effective_enforcement_mode="report_only",
            local_explanation=explanation,
        )
    )
    assert result.available is True
    assert result.report_only is True
    assert result.prediction_status == "advisory"
    assert result.prediction == 1


def test_reference_extended_score_stays_low_with_no_attributable_evidence() -> None:
    assessment = ExtendedRiskEngine().assess(
        {},
        None,
        baseline_risk_result=RiskResult(
            32.2, "medium", [], "static analysis indicators"
        ),
    )
    assert assessment.combined_score == 19.32
    assert assessment.severity == "low"


@dataclass
class _AdvisoryML:
    prediction: int
    confidence: float
    model_name: str = "candidate"
    model_version: str = "0.3.0"
    report_only: bool = True
    shadow_prediction: int | None = None
    enforcement_eligible: bool = False
    effective_enforcement_mode: str = "report_only"

    def __post_init__(self) -> None:
        if self.shadow_prediction is None:
            self.shadow_prediction = self.prediction


@dataclass
class _ExplainedML:
    prediction: int
    shadow_prediction: int | None
    report_only: bool
    enforcement_eligible: bool
    effective_enforcement_mode: str
    local_explanation: LocalExplanation | None = None
    model_name: str = "candidate"
    model_version: str = "0.3.0"
    schema_id: str = ""
    confidence: float = 0.9
    threshold: float = 0.5
    enforcement_reason: str = ""
    configured_enforcement_mode: str = "full_enforcement"
    calibration_status: str = "not_recorded"
