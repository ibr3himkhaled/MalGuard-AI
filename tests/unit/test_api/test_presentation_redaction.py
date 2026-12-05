"""Public API presentation must not publish absolute host paths."""

from __future__ import annotations

from datetime import datetime, timezone

from malguard.api.presentation import build_analysis_response
from malguard.common.types import AnalysisResult, RiskResult

HOST_PATH = r"C:\Users\Ibrahim\cases\run_gui.bat"


def _result() -> AnalysisResult:
    result = AnalysisResult(
        file_name=HOST_PATH,
        file_type="script",
        sha256="a" * 64,
        file_size=10,
        is_malicious=None,
        ml_result=None,
        risk_result=RiskResult(0.0, "inconclusive"),
        explanation=f"read from {HOST_PATH}",
        features={},
        started_at=datetime.now(timezone.utc),
    )
    result.analysis_evidence = {"source_reference": HOST_PATH}
    result.analysis_trace = {"events": [{"storage_path": HOST_PATH}]}
    return result


def test_presentation_redacts_paths_in_plain_fields_and_payloads() -> None:
    response = build_analysis_response("id", _result())
    payload = response.model_dump_json()

    assert "Ibrahim" not in payload
    assert "C:\\\\Users" not in payload
    assert "run_gui.bat" in response.file_name
    assert "<local>" in payload
