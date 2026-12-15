"""Presentation states for static evidence and outcome labels.

These pin the distinction the UI previously collapsed: a completed extraction
with zero findings, an incomplete extraction, an analysis that never ran, and
missing evidence are four different things. None may be inferred from
``risk_score == 0``, which is also what an unscored run returns.
"""

from __future__ import annotations

from datetime import datetime, timezone

from malguard.api.presentation import build_analysis_response
from malguard.common.display import format_score_percent, outcome_label
from malguard.common.types import (
    AnalysisResult,
    MLResult,
    RiskFinding,
    RiskResult,
    Severity,
)


def _result(
    *,
    status: str = "completed",
    breakdown: list[RiskFinding] | None = None,
    evidence: dict | None = None,
    verdict: str = "low_risk",
) -> AnalysisResult:
    return AnalysisResult(
        file_name="MalGuard_TM471B_PartB_FINAL_UPDATED.docx",
        file_type="ooxml",
        sha256="b" * 64,
        file_size=7_195_912,
        is_malicious=None,
        ml_result=MLResult(
            prediction=0,
            confidence=0.652038,
            model_name="docx_ooxml_lightgbm_unified_candidate",
            model_version="1.0.0",
            threshold=0.5,
            calibration_status="not_recorded",
            enforcement_eligible=False,
            effective_enforcement_mode="report_only",
            report_only=True,
            shadow_prediction=1,
        ),
        risk_result=RiskResult(score=0.0, level="low", breakdown=breakdown or []),
        explanation="",
        features={},
        status=status,
        started_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc),
        system_outcome=verdict,
        analysis_evidence=evidence,
    )


def _extraction(status: str, *, error: str | None = None) -> dict:
    return {
        "sections": {
            "extraction": {
                "recorded": True,
                "content": {"status": status, "extraction_error": error},
            }
        }
    }


def _structure(status: str, reason: str | None = None) -> dict:
    """A completed extraction plus one recorded structural result."""
    payload = _extraction("complete")
    payload["sections"]["structural"] = {
        "recorded": True,
        "content": {"status": status, "reason": reason},
    }
    return payload


def _payload(**kwargs) -> object:
    return build_analysis_response("analysis", _result(**kwargs))


def test_completed_empty_extraction_is_a_valid_empty_result() -> None:
    payload = _payload(evidence=_extraction("complete"))

    assert payload.static_analysis_status == "completed_empty"
    assert payload.static_analysis_label == (
        "Static analysis completed — no risk findings recorded."
    )
    assert payload.static_analysis_reason is None


def test_recorded_findings_are_never_hidden() -> None:
    finding = RiskFinding(
        factor_name="macro_part_count",
        contribution=30.0,
        description="A VBA macro part is present.",
        severity=Severity.HIGH,
        category="structure",
        evidence="observed",
    )
    payload = _payload(breakdown=[finding], evidence=None)

    assert payload.static_analysis_status == "findings"
    assert len(payload.breakdown) == 1


def test_incomplete_extraction_keeps_its_reason() -> None:
    payload = _payload(evidence=_extraction("partial", error="zip member unreadable"))

    assert payload.static_analysis_status == "incomplete"
    assert payload.static_analysis_label == "Static analysis incomplete"
    assert payload.static_analysis_reason == "zip member unreadable"


def test_analysis_that_never_ran_is_not_performed() -> None:
    payload = _payload(status="queued", evidence=None)

    assert payload.static_analysis_status == "not_performed"
    assert payload.static_analysis_label == "Static analysis not performed"


def test_missing_evidence_is_not_read_as_a_successful_empty_result() -> None:
    payload = _payload(evidence=None)

    assert payload.risk_score == 0.0  # a zero score alone proves nothing
    assert payload.static_analysis_status == "unavailable"
    assert payload.static_analysis_label == "Static analysis evidence unavailable"


def test_outcome_labels_are_human_readable_but_api_values_are_unchanged() -> None:
    assert outcome_label("low_risk") == "Low Risk"
    assert outcome_label("malicious") == "Malicious"
    assert outcome_label("suspicious") == "Suspicious"
    assert outcome_label("benign") == "Benign"
    assert outcome_label("inconclusive") == "Inconclusive"
    assert outcome_label("failed") == "Failed"

    payload = _payload()
    assert payload.verdict == "low_risk"
    assert payload.static_analysis_status == "unavailable"


def test_unvalidated_structure_makes_the_analysis_incomplete() -> None:
    payload = _payload(
        evidence=_structure(
            "not_checked", "no structural validator for this format"
        )
    )

    assert payload.static_analysis_status == "incomplete"
    assert payload.static_analysis_label == "Static analysis incomplete"
    assert payload.static_analysis_reason == "no structural validator for this format"


def test_validated_structure_keeps_the_empty_result_complete() -> None:
    payload = _payload(evidence=_structure("validated"))

    assert payload.static_analysis_status == "completed_empty"
    assert payload.static_analysis_reason is None


def test_tiny_nonzero_scores_are_not_flattened_to_zero() -> None:
    assert format_score_percent(0.0000078) == "0.00078%"
    assert format_score_percent(0.875) == "87.5%"
    assert format_score_percent(0.0) == "0.0%"
    assert format_score_percent(None) == "—"


def test_evidence_shaping_keeps_extraction_observations() -> None:
    from malguard.dashboard.observability import render_safe_evidence

    shaped = render_safe_evidence(
        {
            "evidence_version": "1",
            "analysis_id": "apk-observations",
            "sections": {
                "observations": {
                    "recorded": True,
                    "content": {
                        "observations_version": "1",
                        "source": "extraction_observations",
                        "values": {
                            "permission_manifest_parsed": True,
                            "declared_permissions": ["android.permission.CAMERA"],
                        },
                    },
                }
            },
        }
    )

    assert shaped is not None
    section = shaped["sections"]["observations"]
    assert section["recorded"] is True
    assert section["content"]["values"]["permission_manifest_parsed"] is True
    assert section["content"]["values"]["declared_permissions"] == [
        "android.permission.CAMERA"
    ]


def test_diagnostics_shaping_keeps_counts_and_affected_names() -> None:
    from malguard.dashboard.observability import render_safe_diagnostics

    shaped = render_safe_diagnostics(
        {
            "diagnostics_version": "1",
            "observed_count": 43,
            "measured_count": 42,
            "contract_id": "a7d915eca7c007c4",
            "expected_count": 43,
            "missing_required_count": 1,
            "missing_required_names": ["pptx_entropy_mean"],
            "unexpected_count": 1,
            "unexpected_names": ["analysis_mode"],
            "policy_filled_count": 0,
            "policy_filled_names": [],
            "type_mismatch_count": 0,
            "type_mismatch_names": [],
            "model_input_status": "complete",
            "warnings": ["missing_required_features"],
            "diagnostics_failed": False,
        }
    )

    assert shaped is not None
    # A warning is only actionable if the record of which features it concerns
    # survives shaping, so neither the counts nor the names may be dropped.
    assert shaped["measured_count"] == 42
    assert shaped["expected_count"] == 43
    assert shaped["missing_required_count"] == 1
    assert shaped["missing_required_names"] == ["pptx_entropy_mean"]
    assert shaped["unexpected_names"] == ["analysis_mode"]
    assert shaped["model_input_status"] == "complete"
    assert shaped["warnings"] == ["missing_required_features"]


def test_diagnostics_shaping_keeps_an_absent_measured_count_absent() -> None:
    from malguard.dashboard.observability import render_safe_diagnostics

    shaped = render_safe_diagnostics({"observed_count": 28, "warnings": []})

    assert shaped is not None
    # No contract was supplied, which is not the same statement as a measured
    # zero; the panel reads this difference.
    assert shaped["measured_count"] is None
    assert shaped["observed_count"] == 28
