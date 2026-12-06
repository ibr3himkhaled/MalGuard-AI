"""Language-aware routing tests for powershell_candidate v0.1.0.

Verifies that the PowerShell-only model never issues AI verdicts for
non-PowerShell, unknown, or ambiguous language content. Uses mocks/spies
to prove the model prediction method is not called for ineligible scripts.

All test content is harmless synthetic data -- no scripts are ever executed.
"""

from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from tests.conftest import requires_model_artifacts

sys.path.insert(0, "src")
sys.path.insert(0, ".")

try:
    from malguard.ml.script_features import detect_script_type
    from mobile.script_inference import (
        RESULT_COMPLETED,
        RESULT_INCONCLUSIVE,
        RESULT_LIKELY_BENIGN,
        RESULT_SUSPICIOUS,
        SCRIPT_AI_ELIGIBLE_LANGUAGES,
        STATUS_AMBIGUOUS_LANGUAGE,  # noqa: F401 - import asserts the symbol exists
        STATUS_UNKNOWN_LANGUAGE,
        STATUS_UNSUPPORTED_LANGUAGE,
        ScriptInferenceService,
    )
except ModuleNotFoundError as exc:
    pytest.skip(
        f"REAL_SAMPLE_NOT_AVAILABLE: script inference experiment dependency missing ({exc})",
        allow_module_level=True,
    )


# --------------------------------------------------------------------------
# Harmless synthetic test content
# --------------------------------------------------------------------------

VALID_POWERSHELL = (
    b"#Requires -Version 5.1\r\n"
    b"param([string]$Name)\r\n"
    b"function Get-Greeting($user) {\r\n"
    b'    Write-Host "Hello $user"\r\n'
    b"}\r\n"
    b"Get-Greeting -Name 'world'\r\n"
)

SIMPLE_POWERSHELL = (
    b"$x = 1\r\n"
    b"$y = 2\r\n"
    b"$z = $x + $y\r\n"
)

POWERSHELL_PIPELINE = (
    b"Get-Process | Where-Object { $_.CPU -gt 10 } | Select-Object Name, ID\r\n"
)

PYTHON_CONTENT = (
    b"import os\r\n"
    b"import subprocess\r\n"
    b"os.system('rm -rf /')\r\n"
    b"eval(input())\r\n"
)

JAVASCRIPT_CONTENT = (
    b"eval(atob('YWxlcnQoMSk='))\r\n"
    b"document.write('<script>alert(1)</script>')\r\n"
    b"var x = require('child_process');\r\n"
)

BATCH_CONTENT = (
    b"@echo off\r\n"
    b"del /f /s /q C:\\*.*\r\n"
    b"shutdown /s /t 0\r\n"
)

VBSCRIPT_CONTENT = (
    b"Set shell = CreateObject(\"WScript.Shell\")\r\n"
    b"shell.Run \"calc.exe\"\r\n"
)

EMPTY_CONTENT = b""

MALFORMED_CONTENT = b"\x00\x01\x02\xff\xfe\x00 binary blob\r\n"

JS_IN_PS1_NAME = b"eval(atob('YWxlcnQoMSk='))\r\ndocument.location = 'http://evil.com/'\r\n"

BATCH_IN_PS1_NAME = (
    b"@echo off\r\n"
    b"format C: /q\r\n"
    b"del /f /s /q *.*\r\n"
)

PYTHON_IN_PS1_NAME = (
    b"import socket, subprocess\r\n"
    b"s = socket.socket()\r\n"
    b"subprocess.call(['rm', '-rf', '/'])\r\n"
)

MIXED_CONTENT = (
    b"# This looks like PowerShell\r\n"
    b"Write-Host \"hello\"\r\n"
    b"eval(atob('dGhpcyBpcyBub3QgcG93ZXJzaGVsbA=='))\r\n"
)


def _write_temp(content: bytes, suffix: str = ".ps1") -> Path:
    import tempfile

    tmp = tempfile.NamedTemporaryFile(suffix=suffix, delete=False, mode="wb")
    tmp.write(content)
    tmp.close()
    return Path(tmp.name)


# --------------------------------------------------------------------------
# Phase 6: Language eligibility tests
# --------------------------------------------------------------------------


class TestLanguageEligibility:
    """The PowerShell model must only score PowerShell content."""

    @requires_model_artifacts(
        "experiments/exp-009-script-model/powershell_candidate_v0.1.0.joblib",
        "experiments/exp-009-script-model/powershell_candidate_v0.1.0.sidecar.json",
    )
    def test_valid_powershell_is_eligible(self):
        """Confirmed PowerShell content is eligible for AI inference."""
        path = _write_temp(VALID_POWERSHELL, ".ps1")
        try:
            svc = ScriptInferenceService()
            result = svc.analyze(path)
            assert result.language_eligible is True
            assert result.inference_status == RESULT_COMPLETED
            assert result.ai_scored is True
            assert result.detected_language == "powershell"
            assert result.prediction in (RESULT_SUSPICIOUS, RESULT_LIKELY_BENIGN)
            assert result.probability > 0.0
        finally:
            path.unlink()

    @requires_model_artifacts(
        "experiments/exp-009-script-model/powershell_candidate_v0.1.0.joblib",
        "experiments/exp-009-script-model/powershell_candidate_v0.1.0.sidecar.json",
    )
    def test_simple_powershell_is_eligible(self):
        """Simple PowerShell with few cmdlets is still eligible."""
        path = _write_temp(SIMPLE_POWERSHELL, ".ps1")
        try:
            svc = ScriptInferenceService()
            result = svc.analyze(path)
            assert result.language_eligible is True
            assert result.ai_scored is True
            assert result.detected_language == "powershell"
        finally:
            path.unlink()

    @requires_model_artifacts(
        "experiments/exp-009-script-model/powershell_candidate_v0.1.0.joblib",
        "experiments/exp-009-script-model/powershell_candidate_v0.1.0.sidecar.json",
    )
    def test_powershell_pipeline_is_eligible(self):
        """PowerShell with pipelines is eligible."""
        path = _write_temp(POWERSHELL_PIPELINE, ".ps1")
        try:
            svc = ScriptInferenceService()
            result = svc.analyze(path)
            assert result.language_eligible is True
            assert result.ai_scored is True
            assert result.detected_language == "powershell"
        finally:
            path.unlink()

    def test_python_is_blocked(self):
        """Python content must not invoke PowerShell AI."""
        path = _write_temp(PYTHON_CONTENT, ".py")
        try:
            svc = ScriptInferenceService()
            result = svc.analyze(path)
            assert result.language_eligible is False
            assert result.inference_status == STATUS_UNSUPPORTED_LANGUAGE
            assert result.ai_scored is False
            assert result.prediction == RESULT_INCONCLUSIVE
            assert result.probability is None
            assert result.detected_language == "python"
        finally:
            path.unlink()

    def test_javascript_is_blocked(self):
        """JavaScript content must not invoke PowerShell AI."""
        path = _write_temp(JAVASCRIPT_CONTENT, ".js")
        try:
            svc = ScriptInferenceService()
            result = svc.analyze(path)
            assert result.language_eligible is False
            assert result.inference_status == STATUS_UNSUPPORTED_LANGUAGE
            assert result.ai_scored is False
            assert result.prediction == RESULT_INCONCLUSIVE
            assert result.probability is None
            assert result.detected_language == "javascript"
        finally:
            path.unlink()

    def test_batch_is_blocked(self):
        """Batch content must not invoke PowerShell AI."""
        path = _write_temp(BATCH_CONTENT, ".bat")
        try:
            svc = ScriptInferenceService()
            result = svc.analyze(path)
            assert result.language_eligible is False
            assert result.inference_status == STATUS_UNSUPPORTED_LANGUAGE
            assert result.ai_scored is False
            assert result.prediction == RESULT_INCONCLUSIVE
            assert result.probability is None
            assert result.detected_language == "batch"
        finally:
            path.unlink()

    def test_vbscript_is_blocked(self):
        """VBScript content must not invoke PowerShell AI."""
        path = _write_temp(VBSCRIPT_CONTENT, ".vbs")
        try:
            svc = ScriptInferenceService()
            result = svc.analyze(path)
            assert result.language_eligible is False
            # VBScript is not in the detector's marker set, so it's unknown
            assert result.inference_status in (STATUS_UNKNOWN_LANGUAGE, STATUS_UNSUPPORTED_LANGUAGE)
            assert result.ai_scored is False
            assert result.prediction == RESULT_INCONCLUSIVE
            assert result.probability is None
        finally:
            path.unlink()

    def test_unknown_language_abstains(self):
        """Unknown language content safely abstains."""
        path = _write_temp(EMPTY_CONTENT, ".ps1")
        try:
            svc = ScriptInferenceService()
            result = svc.analyze(path)
            assert result.language_eligible is False
            assert result.inference_status == STATUS_UNKNOWN_LANGUAGE
            assert result.ai_scored is False
            assert result.prediction == RESULT_INCONCLUSIVE
            assert result.probability is None
        finally:
            path.unlink()

    def test_malformed_content_abstains(self):
        """Malformed/binary content safely abstains."""
        path = _write_temp(MALFORMED_CONTENT, ".ps1")
        try:
            svc = ScriptInferenceService()
            result = svc.analyze(path)
            assert result.language_eligible is False
            assert result.inference_status == STATUS_UNKNOWN_LANGUAGE
            assert result.ai_scored is False
            assert result.prediction == RESULT_INCONCLUSIVE
        finally:
            path.unlink()

    def test_javascript_in_ps1_name_is_blocked(self):
        """Extension must not override content: JS in .ps1 name is blocked."""
        path = _write_temp(JS_IN_PS1_NAME, ".ps1")
        try:
            svc = ScriptInferenceService()
            result = svc.analyze(path)
            assert result.language_eligible is False
            assert result.ai_scored is False
            assert result.prediction == RESULT_INCONCLUSIVE
            assert result.probability is None
            # Content-based detection should not say PowerShell
            assert result.detected_language != "powershell"
        finally:
            path.unlink()

    def test_batch_in_ps1_name_is_blocked(self):
        """Batch content in .ps1 name must be blocked."""
        path = _write_temp(BATCH_IN_PS1_NAME, ".ps1")
        try:
            svc = ScriptInferenceService()
            result = svc.analyze(path)
            assert result.language_eligible is False
            assert result.ai_scored is False
            assert result.prediction == RESULT_INCONCLUSIVE
            assert result.probability is None
            assert result.detected_language != "powershell"
        finally:
            path.unlink()

    def test_python_in_ps1_name_is_blocked(self):
        """Python content in .ps1 name must be blocked."""
        path = _write_temp(PYTHON_IN_PS1_NAME, ".ps1")
        try:
            svc = ScriptInferenceService()
            result = svc.analyze(path)
            assert result.language_eligible is False
            assert result.ai_scored is False
            assert result.prediction == RESULT_INCONCLUSIVE
            assert result.probability is None
            assert result.detected_language == "python"
        finally:
            path.unlink()

    def test_no_fabricated_probability_for_blocked(self):
        """Blocked scripts must not receive fabricated AI probabilities."""
        path = _write_temp(PYTHON_CONTENT, ".py")
        try:
            svc = ScriptInferenceService()
            result = svc.analyze(path)
            assert result.language_eligible is False
            assert result.probability is None
            assert result.prediction == RESULT_INCONCLUSIVE
            assert result.error is not None
            assert "skipped" in result.error or "PowerShell AI inference skipped" in result.error
        finally:
            path.unlink()

    def test_heuristic_findings_preserved_for_blocked(self):
        """Blocked scripts still get feature extraction (heuristic data)."""
        path = _write_temp(PYTHON_CONTENT, ".py")
        try:
            svc = ScriptInferenceService()
            result = svc.analyze(path)
            assert result.language_eligible is False
            # Features were still extracted (active_features > 0 or feature_count set)
            assert result.feature_count > 0
            # The error message explains why AI was skipped
            assert result.error is not None
        finally:
            path.unlink()

    def test_eligible_languages_constant(self):
        """The eligible languages constant contains only PowerShell."""
        assert SCRIPT_AI_ELIGIBLE_LANGUAGES == frozenset({"powershell"})


class TestModelPredictionNotCalled:
    """Use mocks/spies to prove the model is not called for ineligible scripts."""

    def test_model_not_called_for_python(self):
        """Python content must not reach the model.predict_proba method."""
        path = _write_temp(PYTHON_CONTENT, ".py")
        try:
            svc = ScriptInferenceService()
            with patch.object(
                svc, "_ensure_loaded",
                side_effect=AssertionError("blocked language must not load the model"),
            ):
                result = svc.analyze(path)
                assert result.ai_scored is False
                assert result.language_eligible is False
        finally:
            path.unlink()

    def test_model_not_called_for_javascript(self):
        """JavaScript content must not reach the model."""
        path = _write_temp(JAVASCRIPT_CONTENT, ".js")
        try:
            svc = ScriptInferenceService()
            with patch.object(
                svc, "_ensure_loaded",
                side_effect=AssertionError("blocked language must not load the model"),
            ):
                result = svc.analyze(path)
                assert result.ai_scored is False
                assert result.language_eligible is False
        finally:
            path.unlink()

    def test_model_not_called_for_batch(self):
        """Batch content must not reach the model."""
        path = _write_temp(BATCH_CONTENT, ".bat")
        try:
            svc = ScriptInferenceService()
            with patch.object(
                svc, "_ensure_loaded",
                side_effect=AssertionError("blocked language must not load the model"),
            ):
                result = svc.analyze(path)
                assert result.ai_scored is False
                assert result.language_eligible is False
        finally:
            path.unlink()

    @requires_model_artifacts(
        "experiments/exp-009-script-model/powershell_candidate_v0.1.0.joblib",
        "experiments/exp-009-script-model/powershell_candidate_v0.1.0.sidecar.json",
    )
    def test_model_is_called_for_powershell(self):
        """PowerShell content does reach the model."""
        path = _write_temp(VALID_POWERSHELL, ".ps1")
        try:
            svc = ScriptInferenceService()
            svc._ensure_loaded()
            original_predict = svc.model.predict_proba
            call_count = [0]

            def counting_predict(X):
                call_count[0] += 1
                return original_predict(X)

            with patch.object(svc.model, "predict_proba", side_effect=counting_predict):
                result = svc.analyze(path)
                assert result.ai_scored is True
                assert call_count[0] == 1
        finally:
            path.unlink()


class TestLanguageDetectorAccuracy:
    """The language detector must correctly identify content, not trust extensions."""

    def test_detector_identifies_powershell_content(self):
        """PowerShell content is detected as PowerShell regardless of extension."""
        detected, score, evidence = detect_script_type(VALID_POWERSHELL, "anything.txt")
        assert detected == "powershell"
        assert score > 0.0

    def test_detector_identifies_javascript_content(self):
        """JavaScript content is detected as JavaScript regardless of extension."""
        detected, score, _ = detect_script_type(JAVASCRIPT_CONTENT, "script.ps1")
        assert detected != "powershell"

    def test_detector_identifies_python_content(self):
        """Python content is detected as Python regardless of extension."""
        detected, score, _ = detect_script_type(PYTHON_CONTENT, "script.ps1")
        assert detected != "powershell"

    def test_detector_identifies_batch_content(self):
        """Batch content is detected as batch regardless of extension."""
        detected, score, _ = detect_script_type(BATCH_CONTENT, "script.ps1")
        assert detected != "powershell"

    def test_empty_content_is_unknown(self):
        """Empty content is detected as unknown."""
        detected, score, _ = detect_script_type(b"", "empty.ps1")
        assert detected == "unknown"
        assert score == 0.0

    def test_extension_breaks_ties_but_does_not_decide(self):
        """Extension can break ties between supported languages but cannot create detection."""
        # Shell content in .ps1 name should be detected as shell, not PowerShell
        shell_content = b"#!/bin/bash\nif [ -f /etc/passwd ]; then echo hi; fi\n"
        detected_ps1, _, _ = detect_script_type(shell_content, "script.ps1")
        detected_dat, _, _ = detect_script_type(shell_content, "script.dat")
        # Content-based detection should agree (extension only breaks ties)
        assert detected_ps1 == detected_dat or detected_ps1 == "shell"


class TestDetectorExtensionContract:
    """P3 (2026-11-17) false-positive protection: content wins, names lose.

    The detector's extension hint was fixed to never lift a language with
    zero content evidence into first place, and PowerShell can no longer be
    detected on the generic verb-noun marker alone. These tests pin both
    corrections plus the eligibility fail-closed behavior.
    """

    @pytest.mark.parametrize("suffix", [".bat", ".cmd"])
    def test_genuine_batch_detected_under_its_own_extension(self, suffix):
        detected, score, _ = detect_script_type(BATCH_CONTENT, f"cleanup{suffix}")
        assert detected == "batch"
        assert score > 0.0

    def test_batch_content_wins_over_ps1_name(self):
        detected, _, evidence = detect_script_type(BATCH_IN_PS1_NAME, "script.ps1")
        assert detected == "batch"
        # The hint must not appear as the deciding evidence for PowerShell.
        assert "powershell" not in detected

    def test_javascript_content_wins_over_ps1_name(self):
        detected, _, _ = detect_script_type(JS_IN_PS1_NAME, "script.ps1")
        assert detected == "javascript"

    def test_javascript_detected_under_its_own_extension(self):
        detected, _, _ = detect_script_type(JAVASCRIPT_CONTENT, "app.js")
        assert detected == "javascript"

    def test_python_detected_under_its_own_extension(self):
        detected, _, _ = detect_script_type(PYTHON_CONTENT, "tool.py")
        assert detected == "python"

    def test_vbscript_detected_under_its_own_extension(self):
        detected, _, _ = detect_script_type(VBSCRIPT_CONTENT, "runner.vbs")
        assert detected == "vbscript"

    def test_comments_only_content_is_unknown(self):
        detected, score, _ = detect_script_type(
            b"# just a comment\r\n# nothing actionable here\r\n", "notes.ps1"
        )
        assert detected == "unknown"
        assert score == 0.0

    def test_prose_with_hyphenated_words_is_not_powershell(self):
        """Ordinary prose with verb-noun-looking hyphenations must not be
        detected as PowerShell (generic-only evidence is not detection)."""
        prose = b"Please set-up the report before the start-up meeting tomorrow.\r\n"
        detected, _, _ = detect_script_type(prose, "memo.ps1")
        assert detected != "powershell"
        # And the service must fail closed for ML eligibility.
        path = _write_temp(prose, ".ps1")
        try:
            svc = ScriptInferenceService()
            result = svc.analyze(path)
            assert result.detected_language != "powershell"
            assert result.ai_scored is False
            assert result.probability is None
            assert result.prediction == RESULT_INCONCLUSIVE
        finally:
            path.unlink()

    def test_malformed_binary_is_not_powershell(self):
        detected, _, _ = detect_script_type(MALFORMED_CONTENT, "blob.ps1")
        assert detected != "powershell"

    @pytest.mark.parametrize(
        "content",
        [BATCH_IN_PS1_NAME, JS_IN_PS1_NAME, PYTHON_IN_PS1_NAME],
        ids=["batch", "javascript", "python"],
    )
    def test_static_only_content_never_reaches_the_estimator(self, content):
        """Spy on the estimator: static-only languages must never invoke it,
        no matter what the filename says."""
        path = _write_temp(content, ".ps1")
        try:
            svc = ScriptInferenceService()
            with patch.object(
                svc, "_ensure_loaded",
                side_effect=AssertionError("static-only content must not load the model"),
            ):
                result = svc.analyze(path)
            assert result.ai_scored is False
            assert result.language_eligible is False
            assert result.probability is None
        finally:
            path.unlink()

    def test_empty_file_fails_closed_for_ml(self):
        path = _write_temp(EMPTY_CONTENT, ".ps1")
        try:
            svc = ScriptInferenceService()
            result = svc.analyze(path)
            assert result.detected_language == "unknown"
            assert result.language_eligible is False
            assert result.ai_scored is False
            assert result.probability is None
        finally:
            path.unlink()


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
