"""Regression tests for the observed OOXML report-only ML escalation.

Record ``312e5e00-c11c-4e27-b4e0-7da406c754f2`` stored
``system_outcome=suspicious`` while the file had low static risk, no risk
findings, and a report-only model. The policy at that time promoted low risk
when the report-only model's would-be prediction was malicious
(``shadow_prediction == 1``). That branch is gone; these tests pin the corrected
contract with the exact values that record carried.

Structural features are model inputs, not threat evidence. They are covered
here to keep that boundary explicit.
"""

from __future__ import annotations

import base64
import re
import zlib
from datetime import datetime, timezone

import pytest

from malguard.api.analysis_store import analysis_store
from malguard.common.constants import EVIDENCE_MODEL_SIGNAL, EVIDENCE_STATIC_INDICATOR
from malguard.common.types import AnalysisResult, MLResult, RiskFinding, RiskResult, Severity
from malguard.risk.engine import RiskEngine
from malguard.risk.outcome import (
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

DOCX_MODEL = "docx_ooxml_lightgbm_unified_candidate"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _docx_ml(
    *,
    prediction: int = 0,
    shadow_prediction: int | None = 1,
    confidence: float = 0.652038,
) -> MLResult:
    """The report-only candidate the observed record ran.

    ``prediction`` is 0 because report-only serving stores a non-enforcing
    prediction; ``shadow_prediction`` carries what the model would have said.
    """
    return MLResult(
        prediction=prediction,
        confidence=confidence,
        model_name=DOCX_MODEL,
        model_version="1.0.0",
        threshold=0.5,
        threshold_source="",
        calibration_status="not_recorded",
        enforcement_eligible=False,
        enforcement_reason="model is declared report_only",
        configured_enforcement_mode="report_only",
        effective_enforcement_mode="report_only",
        experimental=True,
        report_only=True,
        shadow_prediction=shadow_prediction,
        governance_applied=True,
    )


#: The DOCX structural values that dominated the model's SHAP output. None of
#: them is a static indicator the risk engine scores.
DOCX_STRUCTURAL_FEATURES = {
    "directory_count": 900,
    "total_uncompressed_size": 120_000_000,
    "uncompressed_to_raw_ratio": 80.0,
    "raw_size": 7_195_912,
    "max_member_compression_ratio": 250.0,
    "entry_count": 1200,
    "relationship_count": 700,
    "xml_part_count": 400,
}


def _weak_ioc_evidence() -> list[Evidence]:
    """The four IOC extractions the observed record actually carried."""
    return [
        Evidence(
            evidence_id=f"ev-ioc-{index}",
            analysis_id="docx-observation",
            engine="ioc_extractor",
            component="ioc_extractor",
            finding_type="ioc_extracted",
            indicator_type="domain",
            indicator_value=f"h{index}.example",
            description=f"Extracted domain: h{index}.example",
            severity="informational",
            confidence=ConfidenceLevel.WEAK_CONTEXTUAL,
            confidence_basis="IOC extracted from file content, not externally validated",
            source=EvidenceSource.IOC_EXTRACTOR,
        )
        for index in range(4)
    ]


def test_observed_docx_report_only_scenario_is_low_risk() -> None:
    """Score 0, no findings, advisory malicious would-be -> low_risk."""
    ml = _docx_ml()
    risk = RiskEngine().compute(DOCX_STRUCTURAL_FEATURES, ml)

    assert risk.score == 0.0
    assert risk.level == "low"
    assert risk.breakdown == []
    assert risk.score_basis == (
        "static analysis indicators only; the model score is report-only "
        "and was not enforced"
    )

    outcome = determine_system_outcome(
        status="completed",
        risk_result=risk,
        ml_result=ml,
        evidence=_weak_ioc_evidence(),
    )

    assert outcome.outcome == LOW_RISK
    assert outcome.findings == ()
    assert "advisory model reported the malicious class" not in outcome.reason.lower()
    assert outcome.outcome not in {MALICIOUS, SUSPICIOUS}


def test_advisory_non_report_only_prediction_is_not_described_as_no_signal() -> None:
    """The reference analysis ran this shape.

    ``prediction=1`` with ``enforcement_eligible=False`` and an effective
    ``report_only`` mode: the model did produce a malicious signal, it was just
    not authorized to enforce it. The basis must not claim the model "produced
    no malicious signal", and the prediction must not enter the score.
    """
    ml = MLResult(
        prediction=1,
        confidence=0.9788087010383606,
        model_name="win32_candidate",
        model_version="0.3.0",
        enforcement_eligible=False,
        enforcement_reason="model is experimental and carries no explicit enforcement approval",
        configured_enforcement_mode="full_enforcement",
        effective_enforcement_mode="report_only",
        experimental=True,
    )
    risk = RiskEngine().compute({"entropy": 8.0, "suspicious_api_count": 4}, ml)

    assert risk.score == 30.0
    assert "advisory malicious prediction" in risk.score_basis
    assert "no malicious signal" not in risk.score_basis
    assert all(f.evidence != EVIDENCE_MODEL_SIGNAL for f in risk.breakdown)


def test_report_only_malicious_would_be_prediction_cannot_escalate_low_risk() -> None:
    """High malicious-class probability is visible but not authoritative.

    This is the exact input the removed ``_advisory_malicious`` branch promoted
    to ``suspicious``: report-only, prediction 0, shadow prediction 1.
    """
    outcome = determine_system_outcome(
        status="completed",
        risk_result=RiskResult(score=0.0, level="low", breakdown=[]),
        ml_result=_docx_ml(prediction=0, shadow_prediction=1, confidence=0.99),
    )

    assert outcome.outcome == LOW_RISK


def test_report_only_benign_cannot_override_independent_suspicious_evidence() -> None:
    risk = RiskResult(
        score=30.9,
        level="medium",
        breakdown=[
            RiskFinding(
                factor_name="Suspicious API Imports",
                contribution=10.0,
                description="Suspicious API imports found",
                severity=Severity.HIGH,
                category="behavioral",
                evidence=EVIDENCE_STATIC_INDICATOR,
            )
        ],
    )

    outcome = determine_system_outcome(
        status="completed",
        risk_result=risk,
        ml_result=_docx_ml(prediction=0, shadow_prediction=0, confidence=0.02),
    )

    assert outcome.outcome == SUSPICIOUS
    assert "Suspicious API Imports" in outcome.findings


def test_independent_actionable_findings_still_produce_suspicious() -> None:
    risk = RiskResult(
        score=45.0,
        level="medium",
        breakdown=[
            RiskFinding(
                factor_name="Suspicious API Imports",
                contribution=12.5,
                description="Five suspicious API calls",
                severity=Severity.HIGH,
                category="behavioral",
                evidence=EVIDENCE_STATIC_INDICATOR,
            )
        ],
    )

    outcome = determine_system_outcome(
        status="completed",
        risk_result=risk,
        ml_result=_docx_ml(),
    )

    assert outcome.outcome == SUSPICIOUS
    assert "Suspicious API Imports" in outcome.findings


def test_missing_risk_measurement_does_not_fabricate_low_risk() -> None:
    risk = RiskEngine().compute({}, _docx_ml())

    assert risk.level == "inconclusive"
    outcome = determine_system_outcome(
        status="completed",
        risk_result=risk,
        ml_result=_docx_ml(),
    )

    assert outcome.outcome == INCONCLUSIVE


def test_authoritative_evidence_still_produces_malicious(yara_trust_registry) -> None:
    evidence = Evidence(
        evidence_id="ev-yara",
        analysis_id="docx-observation",
        engine="yara",
        component="yara_scanner",
        finding_type="yara_match",
        description="validated signature match",
        severity="critical",
        confidence=ConfidenceLevel.CONFIRMED,
        source=EvidenceSource.YARA_ENGINE,
        matched_rule="VENDOR_EMOTET_LOADER",
        rule_source_sha256=yara_trust_registry,
        tags=["yara_provenance:vendor_signature"],
    )

    outcome = determine_system_outcome(
        status="completed",
        risk_result=RiskResult(score=0.0, level="low", breakdown=[]),
        ml_result=_docx_ml(),
        evidence=[evidence],
    )

    assert outcome.outcome == MALICIOUS


def _store_docx_outcome(analysis_id: str) -> tuple[MLResult, RiskResult]:
    ml = _docx_ml()
    risk = RiskEngine().compute(DOCX_STRUCTURAL_FEATURES, ml)
    outcome = determine_system_outcome(
        status="completed",
        risk_result=risk,
        ml_result=ml,
        evidence=_weak_ioc_evidence(),
    )
    assert outcome.outcome == LOW_RISK

    result = AnalysisResult(
        file_name="MalGuard_TM471B_PartB_FINAL_UPDATED.docx",
        file_type="ooxml",
        sha256="e" * 64,
        file_size=7_195_912,
        is_malicious=None,
        ml_result=ml,
        risk_result=risk,
        explanation="",
        features={},
        started_at=_now(),
        completed_at=_now(),
        status="completed",
        system_outcome=outcome.outcome,
        outcome_reason=outcome.reason,
        outcome_evidence=list(outcome.findings) or None,
        analysis_evidence={
            "sections": {
                "extraction": {
                    "recorded": True,
                    "content": {"status": "complete", "observed_count": 28},
                }
            }
        },
        # The executor persists this policy block beside the prediction; without
        # it a reload would fall back to the dataclass defaults.
        ml_governance={
            "threshold": ml.threshold,
            "threshold_source": ml.threshold_source,
            "calibration_status": ml.calibration_status,
            "enforcement_eligible": ml.enforcement_eligible,
            "enforcement_reason": ml.enforcement_reason,
            "configured_enforcement_mode": ml.configured_enforcement_mode,
            "effective_enforcement_mode": ml.effective_enforcement_mode,
            "experimental": ml.experimental,
            "report_only": ml.report_only,
            "shadow_prediction": ml.shadow_prediction,
        },
    )
    analysis_store.create(
        analysis_id,
        file_name=result.file_name,
        file_type=result.file_type,
        sha256=result.sha256,
        file_size=result.file_size,
    )
    analysis_store.save(analysis_id, result)
    return ml, risk


def _pdf_text(body: bytes) -> str:
    """Decompress ReportLab content streams so the rendered text can be read.

    The test suite has no PDF text-extraction dependency; ASCII85+Flate streams
    are enough for this report's plain ``Paragraph`` text.
    """
    chunks: list[bytes] = []
    for match in re.finditer(rb"stream\r?\n(.*?)endstream", body, re.S):
        raw = match.group(1).strip()
        try:
            chunks.append(zlib.decompress(base64.a85decode(raw, adobe=True)))
        except (ValueError, zlib.error):
            continue
    return b"\n".join(chunks).decode("latin-1", "ignore")


def test_docx_low_risk_survives_reload_api_dashboard_and_report(client) -> None:
    analysis_id = "docx-advisory-low-risk"
    ml, risk = _store_docx_outcome(analysis_id)

    restored = analysis_store.get(analysis_id)
    assert restored is not None
    assert restored.verdict == LOW_RISK
    assert restored.is_malicious is None
    assert restored.outcome_reason
    assert restored.ml_result is not None
    assert restored.ml_result.prediction == 0
    assert restored.ml_result.shadow_prediction == 1
    assert restored.ml_result.report_only is True
    assert restored.ml_result.effective_prediction == 1
    assert restored.ml_result.confidence == pytest.approx(0.652038)

    payload = client.get(f"/api/v1/analyze/{analysis_id}").json()
    assert payload["verdict"] == LOW_RISK
    assert payload["is_malicious"] is None
    assert payload["risk_level"] == "low"
    assert payload["risk_score"] == 0.0
    assert payload["ml_prediction"] == 1
    assert payload["ml_stored_prediction"] == 0
    assert payload["ml_predicted_class"] == "malicious"
    assert payload["ml_prediction_status"] == "advisory"
    assert payload["ml_confidence"] == pytest.approx(0.652038)
    assert payload["ml_enforcement_eligible"] is False
    assert payload["ml_effective_enforcement_mode"] == "report_only"
    assert payload["static_analysis_status"] == "completed_empty"
    assert payload["static_analysis_label"] == (
        "Static analysis completed — no risk findings recorded."
    )
    assert "malicious" in payload["ml_confidence_semantics"].lower()
    assert payload["verdict_reason"] == restored.outcome_reason

    # The analysis page is a React view of this projection; what the server owns
    # is the label and the verdict it renders, so those are what is asserted.
    workspace = client.get(f"/api/v1/ui/analysis/{analysis_id}")
    assert workspace.status_code == 200
    body = workspace.json()["result"]
    assert body["verdict"] == LOW_RISK
    # The copy the page shows is produced by the server, not by the template that
    # used to hold it: the static-analysis label and the reason sentence travel
    # with the payload, and the console renders the verdict through its label
    # map ("Low Risk"), never the raw enum.
    assert body["static_analysis_label"].startswith("Static analysis completed")
    assert "below the medium-risk threshold" in (body["verdict_reason"] or "")

    report = client.get(f"/api/v1/reports/{analysis_id}/download")
    assert report.status_code == 200
    assert report.content.startswith(b"%PDF-")
    text = _pdf_text(report.content)
    assert "Verdict: Low Risk" in text
    assert "probability of the malicious class" in text
    assert "Model prediction: Malicious" in text
    assert "Prediction status: Advisory" in text
    assert "Predicted class: Malicious" in text
    assert "Decision threshold: 50.0%" in text
    assert "Calibration: Not recorded" in text
    assert "Effective enforcement mode: Report-only" in text
    assert "Static analysis completed" in text


def test_historical_record_keeps_the_outcome_it_was_stored_with(client) -> None:
    """The supplied record is historical; a reload must not re-decide it.

    Re-analysis with the corrected policy produces ``low_risk``, but the stored
    row keeps ``suspicious`` and its original reason because history is not
    silently rewritten.
    """
    analysis_id = "docx-historical-suspicious"
    ml = _docx_ml()
    risk = RiskEngine().compute(DOCX_STRUCTURAL_FEATURES, ml)
    old_reason = (
        "Static risk is low, but the advisory model reported the malicious "
        "class; analyst review is required."
    )
    result = AnalysisResult(
        file_name="MalGuard_TM471B_PartB_FINAL_UPDATED.docx",
        file_type="ooxml",
        sha256="f" * 64,
        file_size=7_195_912,
        is_malicious=None,
        ml_result=ml,
        risk_result=risk,
        explanation="",
        features={},
        started_at=_now(),
        completed_at=_now(),
        status="completed",
        system_outcome=SUSPICIOUS,
        outcome_reason=old_reason,
    )
    analysis_store.create(
        analysis_id,
        file_name=result.file_name,
        file_type=result.file_type,
        sha256=result.sha256,
        file_size=result.file_size,
    )
    analysis_store.save(analysis_id, result)

    restored = analysis_store.get(analysis_id)
    assert restored is not None
    assert restored.verdict == SUSPICIOUS
    assert restored.outcome_reason == old_reason
    assert restored.is_malicious is None

    payload = client.get(f"/api/v1/analyze/{analysis_id}").json()
    assert payload["verdict"] == SUSPICIOUS
    assert payload["verdict_reason"] == old_reason
