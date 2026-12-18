"""The PDF completion section must agree with the API/UI provenance record.

An archive analysis can have a fully measured model-input vector beside a
static extraction envelope whose dormant feature is policy-filled, plus a YARA
scan skipped by the size limit. The report must name each fact without
flattening them into "complete" or "error".
"""

from __future__ import annotations

from datetime import datetime, timezone

from malguard.common.types import AnalysisResult, RiskResult
from malguard.evidence.capabilities import ARCHIVE_MEMBER_CONTENT_LIMITATION
from malguard.report.generator import ReportGenerator


def _paragraph_text(story) -> str:
    return "\n".join(
        item.getPlainText() for item in story if hasattr(item, "getPlainText")
    )


def test_archive_completion_section_states_diagnostics_engine_states_and_limitations() -> None:
    now = datetime.now(timezone.utc)
    result = AnalysisResult(
        file_name="sample-3.tar",
        file_type="archive",
        sha256="b" * 64,
        file_size=67_871_232,
        is_malicious=None,
        ml_result=None,
        risk_result=RiskResult(score=0.0, level="low", score_basis="static"),
        explanation="static archive evidence",
        features={},
        started_at=now,
        completed_at=now,
        status="completed",
        structural_validation={"status": "validated", "complete": True},
        extraction_provenance={
            "envelope_version": "1",
            "analyzer": "archive",
            "status": "partial",
            "observed_names": ["num_files"],
            "observed_count": 1,
            "default_value_names": ["max_nested_depth"],
            "default_value_count": 1,
            "contract_default_value_names": [],
            "contract_default_value_count": 0,
        },
        feature_diagnostics={
            "diagnostics_version": "1",
            "observed_count": 19,
            "measured_count": 19,
            "expected_count": 19,
            "policy_filled_count": 0,
            "missing_required_count": 0,
            "unexpected_count": 0,
            "type_mismatch_count": 0,
            "model_input_status": "complete",
            "warnings": [],
            "diagnostics_failed": False,
        },
        analysis_evidence={
            "evidence_version": "1",
            "analysis_id": "a1",
            "sections": {
                "extraction": {
                    "recorded": True,
                    "content": {
                        "status": "partial",
                        "default_value_names": ["max_nested_depth"],
                    },
                }
            },
            "security_intelligence": {
                "engine_verdicts": {
                    "yara": {
                        "status": "skipped_size_limit",
                        "error": "file size 67871232 exceeds limit 52428800",
                    },
                    "ioc": {"status": "completed_no_findings", "error": None},
                },
                "extended_risk": {
                    "coverage": {
                        "engines_completed": 1,
                        "engines_configured_total": 2,
                        "engine_execution": "partial",
                        "engine_execution_ratio": 0.5,
                        "engine_states": {
                            "yara": "skipped_size_limit",
                            "ioc": "completed_no_findings",
                        },
                    }
                },
                "limitations": [
                    "yara: skipped by size/resource limit "
                    "(file size 67871232 exceeds limit 52428800)",
                    ARCHIVE_MEMBER_CONTENT_LIMITATION,
                ],
            },
        },
        system_outcome="low_risk",
    )

    text = _paragraph_text(ReportGenerator()._completion_section(result))

    assert "Model input diagnostics: 19 of 19 measured, 0 policy-filled" in text
    assert "model input complete" in text
    assert "Extraction policy-filled features (not measurements): max_nested_depth" in text
    assert "yara=skipped_size_limit" in text
    assert "file size 67871232 exceeds limit 52428800" in text
    assert ARCHIVE_MEMBER_CONTENT_LIMITATION in text
