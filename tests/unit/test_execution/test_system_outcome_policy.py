"""System outcome is decided from evidence, not from ML enforcement alone.

These tests pin the separation required by the detection-policy correction:
an advisory ML prediction can be visible without forcing ``inconclusive``, and
an advisory prediction can never create a terminal verdict on its own.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest
from sqlalchemy import update

from malguard.api.analysis_store import analysis_store
from malguard.api.presentation import build_analysis_response
from malguard.common.constants import EVIDENCE_STATIC_INDICATOR
from malguard.common.types import AnalysisResult, MLResult, RiskFinding, RiskResult, Severity
from malguard.db.models.analysis import Analysis
from malguard.db.session import session_scope
from malguard.risk.outcome import (
    BENIGN,
    INCONCLUSIVE,
    LOW_RISK,
    MALICIOUS,
    SUSPICIOUS,
    determine_system_outcome,
)
from malguard.security_intelligence.models import (
    ConfidenceLevel,
    Evidence,
    EvidenceSource,
)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _ml(
    prediction: int = 0,
    confidence: float = 0.1,
    *,
    eligible: bool = False,
    report_only: bool = False,
) -> MLResult:
    return MLResult(
        prediction=prediction,
        confidence=confidence,
        model_name="win32_candidate",
        model_version="0.3.0",
        enforcement_eligible=eligible,
        effective_enforcement_mode="full_enforcement" if eligible else "report_only",
        enforcement_reason="" if eligible else "model is experimental and advisory",
        report_only=report_only,
        governance_applied=True,
    )


def _risk(level: str, score: float, findings: list[RiskFinding] | None = None) -> RiskResult:
    return RiskResult(
        score=score,
        level=level,
        breakdown=list(findings or []),
        score_basis="static analysis indicators only",
    )


def _finding(
    name: str, severity: Severity, evidence: str = EVIDENCE_STATIC_INDICATOR
) -> RiskFinding:
    return RiskFinding(
        factor_name=name,
        contribution=10.0,
        description=name,
        severity=severity,
        category="behavioral",
        evidence=evidence,
    )


def _confirmed_evidence(
    severity: str = "critical", rule_source_sha256: str | None = None
) -> Evidence:
    return Evidence(
        evidence_id="ev-confirmed",
        analysis_id="analysis",
        engine="yara",
        component="yara_scanner",
        finding_type="yara_match",
        description="validated signature match",
        severity=severity,
        confidence=ConfidenceLevel.CONFIRMED,
        source=EvidenceSource.YARA_ENGINE,
        matched_rule="VENDOR_EMOTET_LOADER",
        rule_source_sha256=rule_source_sha256,
        tags=["yara_provenance:vendor_signature"],
    )


# ---------------------------------------------------------------------------
# Part 2: evidence-based outcome rules
# ---------------------------------------------------------------------------


def test_completed_low_risk_with_advisory_model_is_low_risk_not_inconclusive() -> None:
    outcome = determine_system_outcome(
        status="completed",
        risk_result=_risk("low", 24.9, [_finding("High Entropy", Severity.HIGH)]),
        ml_result=_ml(prediction=0, confidence=0.09, eligible=False),
    )

    assert outcome.outcome == LOW_RISK
    assert "low" in outcome.reason.lower()
    assert "High Entropy" in outcome.findings


def test_kernel_image_coverage_gap_blocks_low_risk() -> None:
    outcome = determine_system_outcome(
        status="completed",
        risk_result=_risk("low", 0.0),
        ml_result=_ml(prediction=0, confidence=0.01, eligible=False),
        driver_coverage_gap="kernel-mode image has no validated model",
    )

    assert outcome.outcome == INCONCLUSIVE
    assert outcome.outcome != LOW_RISK
    assert "Kernel-mode/native image coverage not validated" in outcome.findings
    assert "input population" in outcome.reason.lower()


def test_kernel_image_gap_preserves_a_suspicious_static_result() -> None:
    outcome = determine_system_outcome(
        status="completed",
        risk_result=_risk("medium", 35.0),
        ml_result=_ml(prediction=0, confidence=0.1, eligible=False),
        driver_coverage_gap="kernel-mode image has no validated model",
    )

    assert outcome.outcome == SUSPICIOUS


def test_enforced_malicious_prediction_survives_kernel_gap() -> None:
    outcome = determine_system_outcome(
        status="completed",
        risk_result=_risk("low", 0.0),
        ml_result=_ml(prediction=1, confidence=0.99, eligible=True),
        driver_coverage_gap="kernel-mode image has no validated model",
    )

    assert outcome.outcome == MALICIOUS


def test_medium_risk_with_high_severity_finding_is_suspicious() -> None:
    outcome = determine_system_outcome(
        status="completed",
        risk_result=_risk(
            "medium", 30.9, [_finding("Suspicious API Imports", Severity.HIGH)]
        ),
        ml_result=_ml(prediction=0, confidence=0.088, eligible=False),
    )

    assert outcome.outcome == SUSPICIOUS
    assert "Suspicious API Imports" in outcome.findings
    assert "medium" in outcome.reason.lower()


def test_high_risk_without_authoritative_evidence_is_not_confirmed_malicious() -> None:
    outcome = determine_system_outcome(
        status="completed",
        risk_result=_risk("high", 80.0, [_finding("Encoded Payload", Severity.HIGH)]),
        ml_result=_ml(prediction=1, confidence=0.99, eligible=False),
    )

    assert outcome.outcome == SUSPICIOUS
    assert outcome.outcome != MALICIOUS


def test_confirmed_authoritative_evidence_can_still_be_malicious(
    yara_trust_registry,
) -> None:
    outcome = determine_system_outcome(
        status="completed",
        risk_result=_risk("low", 12.0),
        ml_result=None,
        evidence=[_confirmed_evidence(rule_source_sha256=yara_trust_registry)],
    )

    assert outcome.outcome == MALICIOUS
    assert "authoritative" in outcome.reason.lower()


def test_incomplete_analysis_remains_inconclusive() -> None:
    outcome = determine_system_outcome(
        status="processing",
        risk_result=_risk("low", 10.0),
        ml_result=None,
    )

    assert outcome.outcome == "inconclusive"


def test_completed_analysis_with_no_prediction_stays_inconclusive() -> None:
    """A missing model answer is not evidence of clean. With no prediction the
    outcome stays inconclusive -- static risk alone never terminates benign or
    malicious -- and the absence is visible as the outcome, not fabricated."""
    outcome = determine_system_outcome(
        status="completed",
        risk_result=_risk("low", 5.0),
        ml_result=None,
    )

    assert outcome.outcome == INCONCLUSIVE
    assert outcome.outcome != BENIGN
    assert "no detection model" in outcome.reason.lower()


def test_missing_risk_measurement_does_not_fabricate_low_risk() -> None:
    outcome = determine_system_outcome(
        status="completed",
        risk_result=RiskResult(score=0.0, level="inconclusive"),
        ml_result=_ml(prediction=0, confidence=0.1, eligible=False),
    )

    assert outcome.outcome == "inconclusive"


def test_conflicting_evidence_follows_the_safe_policy() -> None:
    """An enforced benign prediction cannot clear high static risk."""
    outcome = determine_system_outcome(
        status="completed",
        risk_result=_risk("high", 80.0, [_finding("Encoded Payload", Severity.HIGH)]),
        ml_result=_ml(prediction=0, confidence=0.99, eligible=True),
    )

    assert outcome.outcome == SUSPICIOUS


# ---------------------------------------------------------------------------
# Part 8: independence from ML governance
# ---------------------------------------------------------------------------


def test_report_only_malicious_prediction_does_not_force_inconclusive() -> None:
    outcome = determine_system_outcome(
        status="completed",
        risk_result=_risk("low", 18.0),
        ml_result=_ml(prediction=1, confidence=0.91, eligible=False, report_only=True),
    )

    # The report-only signal is advisory: it is visible on the result, but it
    # cannot decide the outcome in either direction.
    assert outcome.outcome == LOW_RISK
    assert outcome.outcome != MALICIOUS


def test_advisory_malicious_prediction_does_not_escalate_low_risk() -> None:
    outcome = determine_system_outcome(
        status="completed",
        risk_result=_risk("low", 24.9, [_finding("High Entropy", Severity.HIGH)]),
        ml_result=_ml(prediction=1, confidence=0.99, eligible=False),
    )

    assert outcome.outcome == LOW_RISK


def test_high_confidence_advisory_prediction_does_not_escalate_low_risk() -> None:
    outcome = determine_system_outcome(
        status="completed",
        risk_result=_risk("low", 9.0),
        ml_result=_ml(prediction=1, confidence=0.999, eligible=False),
    )

    assert outcome.outcome == LOW_RISK


def test_advisory_benign_prediction_cannot_reduce_medium_risk() -> None:
    outcome = determine_system_outcome(
        status="completed",
        risk_result=_risk(
            "medium", 30.9, [_finding("Suspicious API Imports", Severity.HIGH)]
        ),
        ml_result=_ml(prediction=0, confidence=0.99, eligible=False),
    )

    assert outcome.outcome == SUSPICIOUS


def test_report_only_without_a_malicious_signal_stays_low_risk() -> None:
    outcome = determine_system_outcome(
        status="completed",
        risk_result=_risk("low", 18.0),
        ml_result=_ml(prediction=0, confidence=0.02, eligible=False, report_only=True),
    )

    assert outcome.outcome == LOW_RISK


def test_advisory_malicious_prediction_cannot_create_malicious() -> None:
    outcome = determine_system_outcome(
        status="completed",
        risk_result=_risk("low", 10.0),
        ml_result=_ml(prediction=1, confidence=0.99, eligible=False),
    )

    assert outcome.outcome != MALICIOUS


def test_advisory_benign_prediction_cannot_create_low_risk_by_itself() -> None:
    outcome = determine_system_outcome(
        status="completed",
        risk_result=_risk("high", 80.0, [_finding("Encoded Payload", Severity.HIGH)]),
        ml_result=_ml(prediction=0, confidence=0.99, eligible=False),
    )

    assert outcome.outcome != LOW_RISK


def test_enforced_prediction_remains_terminal() -> None:
    malicious = determine_system_outcome(
        status="completed",
        risk_result=_risk("low", 5.0),
        ml_result=_ml(prediction=1, confidence=0.9, eligible=True),
    )
    benign = determine_system_outcome(
        status="completed",
        risk_result=_risk("low", 5.0),
        ml_result=_ml(prediction=0, confidence=0.9, eligible=True),
    )

    assert malicious.outcome == MALICIOUS
    assert benign.outcome == "benign"


def test_advisory_model_signal_does_not_change_risk_engine_score() -> None:
    from malguard.risk.engine import RiskEngine

    engine = RiskEngine()
    features = {"entropy": 7.0, "suspicious_api_count": 2}
    advisory = engine.compute(features, _ml(prediction=1, confidence=0.99, eligible=False))
    no_model = engine.compute(features, None)

    assert advisory.score == no_model.score


# ---------------------------------------------------------------------------
# Part 2: benign is a conclusion, not the absence of findings
# ---------------------------------------------------------------------------


def test_low_risk_without_findings_stays_low_risk_not_benign() -> None:
    outcome = determine_system_outcome(
        status="completed",
        risk_result=_risk("low", 5.0),
        ml_result=_ml(prediction=0, confidence=0.05, eligible=False),
    )

    assert outcome.outcome == LOW_RISK
    assert outcome.outcome != BENIGN


def test_advisory_benign_prediction_cannot_produce_benign() -> None:
    outcome = determine_system_outcome(
        status="completed",
        risk_result=_risk("low", 5.0),
        ml_result=_ml(prediction=0, confidence=0.999, eligible=False),
    )

    assert outcome.outcome == LOW_RISK


def test_ml_derived_evidence_cannot_confirm_malware() -> None:
    """A model opinion copied into evidence is still a model opinion."""
    model_evidence = Evidence(
        evidence_id="ev-model",
        analysis_id="analysis",
        engine="ml_engine",
        component="inference",
        finding_type="model_prediction",
        description="model says malware",
        severity="critical",
        confidence=ConfidenceLevel.CONFIRMED,
        source=EvidenceSource.ML_ENGINE,
        tags=["model_opinion"],
    )

    outcome = determine_system_outcome(
        status="completed",
        risk_result=_risk("low", 5.0),
        ml_result=_ml(prediction=1, confidence=0.99, eligible=False),
        evidence=[model_evidence],
    )

    assert outcome.outcome == LOW_RISK
    assert outcome.outcome != MALICIOUS


def test_is_malicious_is_tri_state_by_outcome() -> None:
    from malguard.execution.executor import _malicious_flag

    assert _malicious_flag(MALICIOUS) is True
    assert _malicious_flag(BENIGN) is False
    for outcome in (LOW_RISK, SUSPICIOUS, "inconclusive", "failed"):
        assert _malicious_flag(outcome) is None


# ---------------------------------------------------------------------------
# Part 7: persistence and API consistency
# ---------------------------------------------------------------------------


def _result(
    *,
    analysis_id: str,
    outcome: str | None = None,
    reason: str | None = None,
    evidence: list[str] | None = None,
    risk: RiskResult | None = None,
    ml: MLResult | None = None,
) -> AnalysisResult:
    return AnalysisResult(
        file_name="download.exe",
        file_type="pe",
        sha256="c" * 64,
        file_size=1234,
        is_malicious=True if outcome == MALICIOUS else (
            False if outcome == "benign" else None
        ),
        ml_result=ml,
        risk_result=risk or _risk("medium", 30.9),
        explanation="",
        features={},
        started_at=_now(),
        completed_at=_now(),
        status="completed",
        system_outcome=outcome,
        outcome_reason=reason,
        outcome_evidence=evidence,
    )


def _store(analysis_id: str, result: AnalysisResult) -> None:
    analysis_store.create(
        analysis_id,
        file_name=result.file_name,
        file_type=result.file_type,
        sha256=result.sha256,
        file_size=result.file_size,
    )
    analysis_store.save(analysis_id, result)


def test_system_outcome_survives_reload_and_api_serialization(client) -> None:
    outcome = determine_system_outcome(
        status="completed",
        risk_result=_risk("low", 18.0),
        ml_result=_ml(prediction=0, confidence=0.09, eligible=False),
    )
    _store(
        "outcome-reload",
        _result(
            analysis_id="outcome-reload",
            outcome=outcome.outcome,
            reason=outcome.reason,
            evidence=list(outcome.findings),
            risk=_risk("low", 18.0),
            ml=_ml(prediction=0, confidence=0.09, eligible=False),
        ),
    )

    restored = analysis_store.get("outcome-reload")
    assert restored is not None
    assert restored.verdict == LOW_RISK
    assert restored.outcome_reason

    payload = client.get("/api/v1/analyze/outcome-reload").json()
    assert payload["verdict"] == LOW_RISK
    assert payload["verdict_reason"] == restored.outcome_reason
    assert payload["is_malicious"] is None


def test_historical_stored_verdict_is_not_reinterpreted() -> None:
    result = AnalysisResult(
        file_name="old.exe",
        file_type="pe",
        sha256="d" * 64,
        file_size=1,
        is_malicious=None,
        ml_result=None,
        risk_result=_risk("low", 10.0),
        explanation="",
        features={},
        started_at=_now(),
        completed_at=_now(),
        status="completed",
        stored_verdict="inconclusive",
    )

    assert result.verdict == "inconclusive"


@pytest.mark.parametrize(
    ("outcome", "flag"),
    [
        (LOW_RISK, None),
        (SUSPICIOUS, None),
        (MALICIOUS, True),
        (BENIGN, False),
        ("inconclusive", None),
        ("failed", None),
    ],
)
def test_new_system_outcome_survives_persistence_and_api(
    client, outcome: str, flag: bool | None
) -> None:
    analysis_id = f"outcome-{outcome}"
    result = _result(
        analysis_id=analysis_id,
        outcome=outcome,
        reason="recorded outcome",
        risk=_risk("low", 5.0),
    )
    if outcome == "failed":
        result.status = "failed"
        result.error = "worker crashed"
    _store(analysis_id, result)

    restored = analysis_store.get(analysis_id)
    assert restored is not None
    assert restored.verdict == outcome
    assert restored.is_malicious is flag

    payload = client.get(f"/api/v1/analyze/{analysis_id}").json()
    assert payload["verdict"] == outcome
    assert payload["is_malicious"] is flag


def test_historical_row_without_system_outcome_keeps_stored_verdict(client) -> None:
    analysis_id = "historical-null-outcome"
    _store(
        analysis_id,
        _result(analysis_id=analysis_id, outcome=LOW_RISK, risk=_risk("low", 5.0)),
    )
    with session_scope() as db:
        db.execute(
            update(Analysis)
            .where(Analysis.external_id == analysis_id)
            .values(system_outcome=None, verdict="inconclusive")
        )

    restored = analysis_store.get(analysis_id)
    assert restored is not None
    assert restored.system_outcome is None
    assert restored.verdict == "inconclusive"
    assert restored.is_malicious is None


def test_dashboard_and_api_use_the_same_effective_outcome(client) -> None:
    outcome = determine_system_outcome(
        status="completed",
        risk_result=_risk(
            "medium", 30.9, [_finding("Suspicious API Imports", Severity.HIGH)]
        ),
        ml_result=_ml(prediction=0, confidence=0.088, eligible=False),
    )
    _store(
        "outcome-dashboard",
        _result(
            analysis_id="outcome-dashboard",
            outcome=outcome.outcome,
            reason=outcome.reason,
            evidence=list(outcome.findings),
            risk=_risk(
                "medium", 30.9, [_finding("Suspicious API Imports", Severity.HIGH)]
            ),
            ml=_ml(prediction=0, confidence=0.088, eligible=False),
        ),
    )

    payload = client.get("/api/v1/analyze/outcome-dashboard").json()
    # The console renders the analysis page from this projection, so the page and
    # the API cannot disagree: there is one stored outcome and one place it is
    # read from.
    workspace = client.get("/api/v1/ui/analysis/outcome-dashboard")
    assert workspace.status_code == 200

    assert payload["verdict"] == SUSPICIOUS
    assert workspace.json()["result"]["verdict"] == SUSPICIOUS
    assert payload["risk_level"] == "medium"


# ---------------------------------------------------------------------------
# Part 5: probability semantics are not inverted or guessed
# ---------------------------------------------------------------------------


def test_confidence_is_presented_as_malicious_class_probability() -> None:
    result = _result(
        analysis_id="confidence",
        outcome=SUSPICIOUS,
        risk=_risk("medium", 30.9),
        ml=_ml(prediction=0, confidence=0.088, eligible=False),
    )
    payload = build_analysis_response("confidence", result)

    assert payload.ml_prediction == 0
    assert payload.ml_confidence == 0.088
    assert payload.ml_predicted_class == "benign"
    assert payload.ml_confidence_semantics is not None
    assert "malicious" in payload.ml_confidence_semantics.lower()
    assert "probability" in payload.ml_confidence_semantics.lower()
    assert payload.ml_enforcement_eligible is False


# ---------------------------------------------------------------------------
# Legacy Office: structural validity is not inspection coverage
# ---------------------------------------------------------------------------


def _legacy_result(
    structural: dict | None, deobfuscation: dict | None
) -> AnalysisResult:
    return AnalysisResult(
        file_name="sample.doc",
        file_type="legacy_office",
        sha256="e" * 64,
        file_size=1024,
        is_malicious=None,
        ml_result=_ml(prediction=0, confidence=0.01, eligible=False),
        risk_result=_risk("low", 3.0),
        explanation="",
        features={},
        started_at=_now(),
        completed_at=_now(),
        status="completed",
        structural_validation=structural,
        deobfuscation=deobfuscation,
    )


def test_uninspected_legacy_word_cannot_be_presented_as_low_risk() -> None:
    result = _legacy_result(
        {"status": "indeterminate", "reason": "the directory could not be read"},
        None,
    )

    assert result.verdict == INCONCLUSIVE


def test_legacy_word_with_absent_vba_and_valid_structure_stays_low_risk() -> None:
    result = _legacy_result(
        {"status": "validated", "complete": True, "checks": []},
        {"status": "not_detected", "vba_inspection": "absent"},
    )

    assert result.verdict == LOW_RISK


def test_present_but_uninspected_legacy_vba_blocks_low_risk() -> None:
    result = _legacy_result(
        {"status": "validated", "complete": True, "checks": []},
        {"status": "failed", "vba_inspection": "parser_unavailable"},
    )

    assert result.verdict == INCONCLUSIVE
