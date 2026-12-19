"""Structured ML state for the PowerShell-only script route.

A language refusal is a compatibility decision, not an inference execution
failure. These tests pin that distinction through the service, the executor,
the persisted trace/governance and the API. Nothing here adds script-model
support: the route stays PowerShell-only.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from malguard.api.presentation import build_analysis_response
from malguard.common.types import AnalysisResult, RiskResult
from malguard.execution.executor import AnalysisExecutor
from malguard.mobile.script_inference import (
    STATUS_AMBIGUOUS_LANGUAGE,
    STATUS_INFERENCE_ERROR,
    STATUS_UNKNOWN_LANGUAGE,
    STATUS_UNSUPPORTED_LANGUAGE,
    ScriptInferenceService,
)

BATCH = (
    b"@echo off\r\n"
    b"del /f /s /q C:\\*.*\r\n"
    b"shutdown /s /t 0\r\n"
)
JAVASCRIPT = (
    b'var s = WScript.CreateObject("WScript.Shell");\n'
    b's.Run("cmd.exe /c calc");\n'
)


# ---------------------------------------------------------------------------
# Executor: one structured detail for every route outcome
# ---------------------------------------------------------------------------


def _resolved(directory: Path, **overrides):
    """An active selection whose artifact is never loaded by refusal paths."""
    artifact = directory / "powershell_candidate_v0.1.0.joblib"
    artifact.write_bytes(b"stub")
    resolved = {
        "model_name": "powershell_candidate",
        "model_version": "0.1.0",
        "artifact_path": str(artifact),
        "sidecar_path": None,
        "artifact_sha256": "a" * 64,
        "is_active": True,
    }
    resolved.update(overrides)
    return resolved


def _executor(resolved):
    executor = AnalysisExecutor()
    executor.selection_manager = SimpleNamespace(
        resolve_for_inference=lambda route: resolved
    )
    return executor


def _upload(directory: Path, content: bytes, name: str) -> Path:
    path = directory / name
    path.write_bytes(content)
    return path


def test_batch_refusal_is_unsupported_language_and_never_loads_the_model(
    tmp_path: Path,
) -> None:
    script = _upload(tmp_path, BATCH, "system-optimization.bat")
    executor = _executor(_resolved(tmp_path))
    detail: dict = {}

    with patch.object(
        ScriptInferenceService,
        "_ensure_loaded",
        side_effect=AssertionError("an ineligible language must not load the model"),
    ):
        result, error, outcome = executor._predict_script(
            str(script), script.name, detail_out=detail
        )

    assert result is None
    assert outcome == "withheld"
    assert error and "unsupported_language" in error
    assert detail == {
        "inference_status": STATUS_UNSUPPORTED_LANGUAGE,
        "detected_language": "batch",
        "language_eligible": False,
        # No batch model exists in this build, so the verdict is decided from
        # the static evidence and carries that basis to the result page.
        "static_only_basis": "static analysis only: no batch model in this build",
    }


def test_a_language_without_a_model_records_the_static_only_basis(
    tmp_path: Path,
) -> None:
    script = _upload(tmp_path, JAVASCRIPT, "dropper.js")
    executor = _executor(_resolved(tmp_path))
    detail: dict = {}

    result, _error, outcome = executor._predict_script(
        str(script), script.name, detail_out=detail
    )

    assert result is None
    assert outcome == "withheld"
    assert detail["inference_status"] == STATUS_UNSUPPORTED_LANGUAGE
    assert detail["detected_language"] == "javascript"
    assert detail["static_only_basis"] == (
        "static analysis only: no javascript model in this build"
    )


def test_unknown_language_is_recorded_as_such(tmp_path: Path) -> None:
    script = _upload(tmp_path, b"", "empty.ps1")
    executor = _executor(_resolved(tmp_path))
    detail: dict = {}

    result, _error, outcome = executor._predict_script(
        str(script), script.name, detail_out=detail
    )

    assert result is None
    assert outcome == "withheld"
    assert detail["inference_status"] == STATUS_UNKNOWN_LANGUAGE
    assert detail["detected_language"] == "unknown"


def test_ambiguous_language_is_a_refusal_status() -> None:
    eligible, status = ScriptInferenceService()._language_eligible("powershell", 0.0)

    assert eligible is False
    assert status == STATUS_AMBIGUOUS_LANGUAGE


def test_unreadable_script_reports_an_inference_error_consistently(
    tmp_path: Path,
) -> None:
    # A directory cannot be read as bytes; the service must not report
    # ``status=inference_error`` while leaving ``inference_status=completed``.
    result = ScriptInferenceService().analyze(tmp_path)

    assert result.status == STATUS_INFERENCE_ERROR
    assert result.inference_status == result.status
    assert result.prediction == "Inconclusive"


def test_executor_reports_service_failure_as_inference_error(
    tmp_path: Path,
) -> None:
    script = _upload(tmp_path, BATCH, "system-optimization.bat")
    executor = _executor(_resolved(tmp_path))
    detail: dict = {}

    with patch(
        "malguard.execution.executor._script_inference_service",
        side_effect=RuntimeError("worker unavailable"),
    ):
        result, error, outcome = executor._predict_script(
            str(script), script.name, detail_out=detail
        )

    assert result is None
    assert outcome == "unavailable"
    assert error == "RuntimeError: worker unavailable"
    assert detail == {
        "inference_status": "inference_error",
        "reason": "service_error",
    }


def test_inactive_candidate_is_withheld_not_an_error(tmp_path: Path) -> None:
    script = _upload(tmp_path, BATCH, "system-optimization.bat")
    executor = _executor(_resolved(tmp_path, is_active=False))
    detail: dict = {}

    result, _error, outcome = executor._predict_script(
        str(script), script.name, detail_out=detail
    )

    assert result is None
    assert outcome == "withheld"
    assert detail == {"inference_status": "withheld", "reason": "candidate_inactive"}


def test_no_selected_candidate_is_withheld_not_an_error(tmp_path: Path) -> None:
    script = _upload(tmp_path, BATCH, "system-optimization.bat")
    executor = _executor(None)
    detail: dict = {}

    result, _error, outcome = executor._predict_script(
        str(script), script.name, detail_out=detail
    )

    assert result is None
    assert outcome == "withheld"
    assert detail == {
        "inference_status": "withheld",
        "reason": "no_selected_candidate",
    }


def test_missing_artifact_is_withheld_not_an_error(tmp_path: Path) -> None:
    script = _upload(tmp_path, BATCH, "system-optimization.bat")
    executor = _executor(
        _resolved(tmp_path, artifact_path=str(tmp_path / "missing.joblib"))
    )
    detail: dict = {}

    result, _error, outcome = executor._predict_script(
        str(script), script.name, detail_out=detail
    )

    assert result is None
    assert outcome == "withheld"
    assert detail == {
        "inference_status": "withheld",
        "reason": "artifact_unavailable",
    }


def _fake_analyze(**overrides):
    fields = {
        "status": "completed",
        "prediction": "Suspicious",
        "model": "powershell_candidate",
        "model_version": "0.1.0",
        "probability": 0.9,
        "active_features": 4,
        "feature_count": 20,
        "detected_language": "powershell",
        "language_eligible": True,
        "threshold": 0.5,
        "governance": None,
    }
    fields.update(overrides)
    return SimpleNamespace(**fields)


def test_identity_mismatch_is_unavailable_not_withheld(tmp_path: Path) -> None:
    script = _upload(tmp_path, BATCH, "system-optimization.bat")
    executor = _executor(_resolved(tmp_path))
    detail: dict = {}
    fake = _fake_analyze(model="some_other_candidate", model_version="9.9.9")
    service = SimpleNamespace(analyze=lambda path: fake)

    with patch(
        "malguard.execution.executor._script_inference_service",
        return_value=service,
    ):
        result, error, outcome = executor._predict_script(
            str(script), script.name, detail_out=detail
        )

    assert result is None
    assert outcome == "unavailable"
    assert error and "identity" in error.lower()
    assert detail == {"inference_status": "unavailable", "reason": "identity_mismatch"}


def test_matching_identity_is_recorded_as_predicted(tmp_path: Path) -> None:
    script = _upload(tmp_path, BATCH, "system-optimization.bat")
    executor = _executor(_resolved(tmp_path))
    detail: dict = {}
    fake = _fake_analyze()
    service = SimpleNamespace(analyze=lambda path: fake)

    with patch(
        "malguard.execution.executor._script_inference_service",
        return_value=service,
    ), patch.object(
        AnalysisExecutor,
        "_govern_ml_result",
        side_effect=lambda result, sidecar=None: result,
    ):
        result, error, outcome = executor._predict_script(
            str(script), script.name, detail_out=detail
        )

    assert error is None
    assert outcome == "predicted"
    assert result is not None
    assert detail == {
        "inference_status": "predicted",
        "detected_language": "powershell",
        "language_eligible": True,
    }


# ---------------------------------------------------------------------------
# API: one derived state, with a legacy fallback that never parses prose
# ---------------------------------------------------------------------------


def _analysis(**overrides) -> AnalysisResult:
    fields = {
        "file_name": "system-optimization.bat",
        "file_type": "script",
        "sha256": "b" * 64,
        "file_size": 10_786,
        "is_malicious": None,
        "ml_result": None,
        "risk_result": RiskResult(score=35.3, level="medium", breakdown=[]),
        "explanation": "",
        "features": {},
        "started_at": datetime.now(timezone.utc),
        "completed_at": datetime.now(timezone.utc),
        "system_outcome": "inconclusive",
    }
    fields.update(overrides)
    return AnalysisResult(**fields)


def _status(result: AnalysisResult) -> str | None:
    return build_analysis_response("analysis", result).ml_inference_status


def test_legacy_stored_shape_is_classified_from_the_fixed_refusal_prefix() -> None:
    """The persisted 44240455 record predates ``ml_governance``."""
    result = _analysis(
        ml_error=(
            "PowerShell AI inference skipped: unsupported_language "
            "(detected language: batch)"
        ),
        analysis_trace={
            "events": [
                {
                    "stage": "ml_prediction",
                    "kind": "withheld",
                    "details": {
                        "ml_error": (
                            "PowerShell AI inference skipped: unsupported_language "
                            "(detected language: batch)"
                        )
                    },
                }
            ]
        },
    )

    assert _status(result) == STATUS_UNSUPPORTED_LANGUAGE


def test_persisted_governance_inference_block_wins() -> None:
    result = _analysis(
        ml_governance={
            "inference": {
                "inference_status": STATUS_AMBIGUOUS_LANGUAGE,
                "detected_language": "powershell",
            }
        }
    )

    assert _status(result) == STATUS_AMBIGUOUS_LANGUAGE


def test_trace_unavailable_is_an_inference_error() -> None:
    result = _analysis(
        analysis_trace={
            "events": [
                {
                    "stage": "ml_prediction",
                    "kind": "unavailable",
                    "details": {"ml_error": "RuntimeError: worker unavailable"},
                }
            ]
        }
    )

    assert _status(result) == "inference_error"


def test_trace_not_run_is_not_an_error() -> None:
    result = _analysis(
        analysis_trace={
            "events": [{"stage": "ml_prediction", "kind": "not_run"}]
        }
    )

    assert _status(result) == "not_run"


def test_withheld_without_a_language_token_stays_withheld() -> None:
    result = _analysis(
        ml_error="the selected PowerShell candidate is not active; ML withheld",
        analysis_trace={
            "events": [{"stage": "ml_prediction", "kind": "withheld"}]
        },
    )

    assert _status(result) == "withheld"


def test_arbitrary_error_prose_is_not_classified() -> None:
    result = _analysis(ml_error="model file could not be decoded")

    assert _status(result) is None


def test_predicted_result_is_predicted() -> None:
    from malguard.common.types import MLResult

    result = _analysis(
        ml_result=MLResult(
            prediction=1,
            confidence=0.8,
            model_name="powershell_candidate",
            model_version="0.1.0",
        )
    )

    assert _status(result) == "predicted"
