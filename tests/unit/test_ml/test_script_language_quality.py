"""Tests for the multi-signal static script risk analyzer and language routing.

Tests use harmless synthetic fixtures only -- no live malware payloads.
Verifies:
1. Language detection for all 5 supported languages
2. Multi-signal risk scoring across languages
3. PowerShell-only AI routing (non-PowerShell never reaches AI model)
4. Abstention semantics (no fabricated probabilities)
5. False-positive resistance on benign administration scripts
6. GUI result separation (AI vs heuristic)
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
    from malguard.analyzers.script.risk_analyzer import (
        StaticRiskResult,  # noqa: F401 - import asserts the symbol exists
        analyze_script_file,
        analyze_script_language,  # noqa: F401 - import asserts the symbol exists
    )
    from mobile.script_inference import (
        RESULT_COMPLETED,
        RESULT_INCONCLUSIVE,
        RESULT_LIKELY_BENIGN,
        RESULT_SUSPICIOUS,
        SCRIPT_AI_ELIGIBLE_LANGUAGES,  # noqa: F401 - import asserts the symbol exists
        STATUS_AMBIGUOUS_LANGUAGE,
        STATUS_UNKNOWN_LANGUAGE,
        STATUS_UNSUPPORTED_LANGUAGE,
        ScriptInferenceService,
    )
except ModuleNotFoundError as exc:
    pytest.skip(
        f"REAL_SAMPLE_NOT_AVAILABLE: script inference experiment dependency missing ({exc})",
        allow_module_level=True,
    )
from malguard.ml.script_features import detect_script_type

# --------------------------------------------------------------------------
# Fixture paths
# --------------------------------------------------------------------------

FIXTURE_DIR = Path("tests/fixtures/script_language_quality")

FIXTURES = {
    "powershell_benign": FIXTURE_DIR / "benign_powershell_admin.ps1",
    "powershell_suspicious": FIXTURE_DIR / "suspicious_powershell.ps1",
    "powershell_obfuscated": FIXTURE_DIR / "obfuscated_powershell.ps1",
    "python_benign": FIXTURE_DIR / "benign_python_backup.py",
    "python_suspicious": FIXTURE_DIR / "suspicious_python_download_exec.py",
    "javascript_benign": FIXTURE_DIR / "benign_javascript_form.js",
    "javascript_suspicious": FIXTURE_DIR / "suspicious_javascript.js",
    "batch_benign": FIXTURE_DIR / "benign_batch_sysinfo.bat",
    "batch_suspicious": FIXTURE_DIR / "suspicious_batch_download_exec.bat",
    "vbscript_benign": FIXTURE_DIR / "benign_vbscript_files.vbs",
    "vbscript_suspicious": FIXTURE_DIR / "suspicious_vbscript.vbs",
    "unknown_text": FIXTURE_DIR / "unknown_plain_text.txt",
    "mixed_content": FIXTURE_DIR / "mixed_content.ps1",
    "empty_script": FIXTURE_DIR / "empty_script.ps1",
    "malformed_binary": FIXTURE_DIR / "malformed_binary.ps1",
}


# --------------------------------------------------------------------------
# Language detection tests
# --------------------------------------------------------------------------


class TestLanguageDetection:
    """Content-based language detection must identify content, not extension."""

    def test_powershell_detected(self):
        detected, score, _ = detect_script_type(
            FIXTURES["powershell_benign"].read_bytes(), "anything.txt"
        )
        assert detected == "powershell"
        assert score > 0.0

    def test_python_detected(self):
        detected, score, _ = detect_script_type(
            FIXTURES["python_benign"].read_bytes(), "anything.txt"
        )
        assert detected == "python"
        assert score > 0.0

    def test_javascript_detected(self):
        detected, score, _ = detect_script_type(
            FIXTURES["javascript_benign"].read_bytes(), "anything.txt"
        )
        assert detected == "javascript"
        assert score > 0.0

    def test_batch_detected(self):
        detected, score, _ = detect_script_type(
            FIXTURES["batch_benign"].read_bytes(), "anything.txt"
        )
        assert detected == "batch"
        assert score > 0.0

    def test_vbscript_detected_as_vbscript(self):
        """VBScript content is detected as VBScript."""
        detected, score, _ = detect_script_type(
            FIXTURES["vbscript_benign"].read_bytes(), "anything.txt"
        )
        assert detected == "vbscript"
        assert score > 0.0

    def test_unknown_detected(self):
        detected, score, _ = detect_script_type(
            FIXTURES["unknown_text"].read_bytes(), "anything.txt"
        )
        assert detected == "unknown"
        assert score == 0.0

    def test_extension_does_not_override_content(self):
        """JavaScript content in .ps1 name must NOT be detected as PowerShell."""
        detected, score, _ = detect_script_type(
            FIXTURES["javascript_suspicious"].read_bytes(), "script.ps1"
        )
        # Extension hint may add 0.1 to powershell, but JS content has stronger
        # markers, so JS should win or at least not be powershell
        assert detected != "powershell"

    def test_empty_content_is_unknown(self):
        detected, score, _ = detect_script_type(b"", "empty.ps1")
        assert detected == "unknown"
        assert score == 0.0

    def test_extension_breaks_ties_but_does_not_decide(self):
        """Extension can break ties but cannot create detection from nothing."""
        shell_content = b"#!/bin/bash\nif [ -f /etc/passwd ]; then echo hi; fi\n"
        detected_ps1, _, _ = detect_script_type(shell_content, "script.ps1")
        detected_dat, _, _ = detect_script_type(shell_content, "script.dat")
        assert detected_ps1 == detected_dat


# --------------------------------------------------------------------------
# Risk scoring tests
# --------------------------------------------------------------------------


class TestRiskScoring:
    """Multi-signal risk scoring must escalate with multiple indicators."""

    def test_benign_powershell_low_risk(self):
        """Benign admin PowerShell should not be high risk."""
        result = analyze_script_file(FIXTURES["powershell_benign"], "powershell")
        assert result.severity.value in ("low", "informational")
        assert not result.high_risk

    def test_suspicious_powershell_high_risk(self):
        """Suspicious PowerShell with download+execute should be high risk."""
        result = analyze_script_file(FIXTURES["powershell_suspicious"], "powershell")
        assert result.high_risk
        assert result.severity.value in ("high", "critical")

    def test_obfuscated_powershell_elevated(self):
        """Obfuscated PowerShell should elevate risk."""
        result = analyze_script_file(FIXTURES["powershell_obfuscated"], "powershell")
        assert result.severity.value in ("medium", "high", "critical")

    def test_benign_python_low_risk(self):
        result = analyze_script_file(FIXTURES["python_benign"], "python")
        assert result.severity.value in ("low", "informational")
        assert not result.high_risk

    def test_suspicious_python_high_risk(self):
        result = analyze_script_file(FIXTURES["python_suspicious"], "python")
        assert result.high_risk
        assert result.severity.value in ("high", "critical")

    def test_benign_javascript_low_risk(self):
        result = analyze_script_file(FIXTURES["javascript_benign"], "javascript")
        assert result.severity.value in ("low", "informational")
        assert not result.high_risk

    def test_suspicious_javascript_high_risk(self):
        result = analyze_script_file(FIXTURES["javascript_suspicious"], "javascript")
        assert result.high_risk
        assert result.severity.value in ("high", "critical")

    def test_benign_batch_low_risk(self):
        result = analyze_script_file(FIXTURES["batch_benign"], "batch")
        assert result.severity.value in ("low", "informational")
        assert not result.high_risk

    def test_suspicious_batch_high_risk(self):
        result = analyze_script_file(FIXTURES["batch_suspicious"], "batch")
        assert result.high_risk
        assert result.severity.value in ("high", "critical")

    def test_benign_vbscript_low_risk(self):
        result = analyze_script_file(FIXTURES["vbscript_benign"], "vbscript")
        assert result.severity.value in ("low", "informational")
        assert not result.high_risk

    def test_suspicious_vbscript_high_risk(self):
        result = analyze_script_file(FIXTURES["vbscript_suspicious"], "vbscript")
        assert result.high_risk
        assert result.severity.value in ("high", "critical")

    def test_unknown_text_low_risk(self):
        result = analyze_script_file(FIXTURES["unknown_text"], "unknown")
        assert result.severity.value == "low"
        assert not result.high_risk
        assert len(result.findings) == 0

    def test_empty_script_low_risk(self):
        result = analyze_script_file(FIXTURES["empty_script"], "powershell")
        assert result.severity.value == "low"
        assert not result.high_risk

    def test_malformed_binary_low_risk(self):
        result = analyze_script_file(FIXTURES["malformed_binary"], "powershell")
        assert result.severity.value == "low"
        assert not result.high_risk


# --------------------------------------------------------------------------
# Explainable findings tests
# --------------------------------------------------------------------------


class TestExplainableFindings:
    """Every finding must have a rule ID, severity, explanation, and category."""

    def test_findings_have_required_fields(self):
        result = analyze_script_file(FIXTURES["powershell_suspicious"], "powershell")
        assert len(result.findings) > 0
        for f in result.findings:
            assert f.rule_id
            assert f.name
            assert f.language == "powershell"
            assert f.severity.value in ("low", "medium", "high")
            assert f.explanation
            assert f.evidence_category
            assert f.evidence_category in (
                "obfuscation",
                "encoded_payload",
                "dynamic_execution",
                "network_communication",
                "process_creation",
                "file_system_modification",
                "persistence",
                "credential_access",
                "security_control_tampering",
                "download_and_execute",
            )

    def test_findings_have_snippets(self):
        result = analyze_script_file(FIXTURES["powershell_suspicious"], "powershell")
        for f in result.findings:
            assert f.snippet, f"Finding {f.rule_id} has no snippet"


# --------------------------------------------------------------------------
# AI routing tests
# --------------------------------------------------------------------------


class TestAIRouting:
    """PowerShell AI model must only score PowerShell content.

    P3 update (2026-11-17): the powershell_candidate v0.1.0 champion was
    intentionally ACTIVATED after these tests were written (sidecar
    ``is_active: true``, activation reason records MCC 0.94361, recall
    0.9594, FPR 0.0169, AUC 0.99493; artifact hash-verified). The
    pre-activation contract (model abstains with ``model_inactive``) is
    superseded: genuine PowerShell content is now language-eligible AND
    AI-scored through the active model, while every other language remains
    statically analyzed only. The routing-module tests already asserted the
    active contract; this module is aligned with it.
    """

    @requires_model_artifacts(
        "experiments/exp-009-script-model/powershell_candidate_v0.1.0.joblib",
        "experiments/exp-009-script-model/powershell_candidate_v0.1.0.sidecar.json",
    )
    def test_powershell_eligible(self):
        svc = ScriptInferenceService()
        result = svc.analyze(FIXTURES["powershell_benign"])
        # Language detection works, PowerShell is compatible with model
        assert result.detected_language == "powershell"
        # PowerShell is compatible with the model (language_eligible=True)
        # and the model is active, so benign admin content is AI-scored.
        assert result.language_eligible is True
        assert result.ai_scored is True
        assert result.ai_model_active is True
        assert result.ai_model_available is True
        assert result.inference_status == RESULT_COMPLETED
        assert result.prediction in (RESULT_SUSPICIOUS, RESULT_LIKELY_BENIGN)
        assert result.probability is not None
        assert result.threshold == pytest.approx(0.4617879934803036, abs=1e-12)

    def test_python_blocked(self):
        svc = ScriptInferenceService()
        result = svc.analyze(FIXTURES["python_benign"])
        assert result.language_eligible is False
        assert result.ai_scored is False
        assert result.prediction == RESULT_INCONCLUSIVE
        assert result.probability is None
        assert result.inference_status == STATUS_UNSUPPORTED_LANGUAGE

    def test_javascript_blocked(self):
        svc = ScriptInferenceService()
        result = svc.analyze(FIXTURES["javascript_benign"])
        assert result.language_eligible is False
        assert result.ai_scored is False
        assert result.prediction == RESULT_INCONCLUSIVE
        assert result.probability is None
        assert result.inference_status == STATUS_UNSUPPORTED_LANGUAGE

    def test_batch_blocked(self):
        svc = ScriptInferenceService()
        result = svc.analyze(FIXTURES["batch_benign"])
        assert result.language_eligible is False
        assert result.ai_scored is False
        assert result.prediction == RESULT_INCONCLUSIVE
        assert result.probability is None
        assert result.inference_status == STATUS_UNSUPPORTED_LANGUAGE

    def test_vbscript_blocked(self):
        svc = ScriptInferenceService()
        result = svc.analyze(FIXTURES["vbscript_benign"])
        assert result.language_eligible is False
        assert result.ai_scored is False
        assert result.prediction == RESULT_INCONCLUSIVE
        assert result.probability is None

    def test_unknown_blocked(self):
        svc = ScriptInferenceService()
        result = svc.analyze(FIXTURES["unknown_text"])
        assert result.language_eligible is False
        assert result.ai_scored is False
        assert result.prediction == RESULT_INCONCLUSIVE
        assert result.probability is None
        assert result.inference_status == STATUS_UNKNOWN_LANGUAGE

    def test_mixed_content_not_auto_eligible(self):
        """Mixed content with a single PowerShell line should not auto-eligible."""
        svc = ScriptInferenceService()
        result = svc.analyze(FIXTURES["mixed_content"])
        if result.language_eligible:
            assert result.detected_language == "powershell"
        else:
            assert result.inference_status in (
                STATUS_UNKNOWN_LANGUAGE,
                STATUS_AMBIGUOUS_LANGUAGE,
                STATUS_UNSUPPORTED_LANGUAGE,
                "model_inactive",
            )


# --------------------------------------------------------------------------
# Model prediction not called for non-PowerShell
# --------------------------------------------------------------------------


class TestModelNotCalled:
    """Use mocks to prove the PowerShell model is never called for ineligible scripts."""

    def test_model_not_called_for_python(self):
        svc = ScriptInferenceService()
        with patch.object(
            svc, "_ensure_loaded",
            side_effect=AssertionError("blocked language must not load the model"),
        ):
            result = svc.analyze(FIXTURES["python_benign"])
            assert result.ai_scored is False

    def test_model_not_called_for_javascript(self):
        svc = ScriptInferenceService()
        with patch.object(
            svc, "_ensure_loaded",
            side_effect=AssertionError("blocked language must not load the model"),
        ):
            result = svc.analyze(FIXTURES["javascript_benign"])
            assert result.ai_scored is False

    def test_model_not_called_for_batch(self):
        svc = ScriptInferenceService()
        with patch.object(
            svc, "_ensure_loaded",
            side_effect=AssertionError("blocked language must not load the model"),
        ):
            result = svc.analyze(FIXTURES["batch_benign"])
            assert result.ai_scored is False

    @requires_model_artifacts(
        "experiments/exp-009-script-model/powershell_candidate_v0.1.0.joblib",
        "experiments/exp-009-script-model/powershell_candidate_v0.1.0.sidecar.json",
    )
    def test_model_is_called_for_powershell(self):
        """The PowerShell AI model is ACTIVE, so eligible PowerShell content
        must actually reach the estimator exactly once (P3 update: the
        champion was intentionally activated; the pre-activation
        ``model_inactive`` abstention contract is superseded -- see
        TestAIRouting)."""
        svc = ScriptInferenceService()
        svc._ensure_loaded()
        original = svc.model.predict_proba
        count = [0]

        def counting(X):
            count[0] += 1
            return original(X)

        with patch.object(svc.model, "predict_proba", side_effect=counting):
            result = svc.analyze(FIXTURES["powershell_benign"])
            # Model is active and the language is eligible: it IS called.
            assert result.ai_scored is True
            assert count[0] == 1
            assert result.inference_status == RESULT_COMPLETED


# --------------------------------------------------------------------------
# Heuristic findings on all languages
# --------------------------------------------------------------------------


class TestHeuristicAllLanguages:
    """Heuristic analysis must run on all languages, not just PowerShell."""

    def test_python_has_findings(self):
        svc = ScriptInferenceService()
        result = svc.analyze(FIXTURES["python_suspicious"])
        assert len(result.heuristic_findings) > 0
        assert result.heuristic_high_risk is True

    def test_javascript_has_findings(self):
        svc = ScriptInferenceService()
        result = svc.analyze(FIXTURES["javascript_suspicious"])
        assert len(result.heuristic_findings) > 0
        assert result.heuristic_high_risk is True

    def test_batch_has_findings(self):
        svc = ScriptInferenceService()
        result = svc.analyze(FIXTURES["batch_suspicious"])
        assert len(result.heuristic_findings) > 0
        assert result.heuristic_high_risk is True

    def test_vbscript_has_findings(self):
        svc = ScriptInferenceService()
        result = svc.analyze(FIXTURES["vbscript_suspicious"])
        # VBScript content has WScript.Shell and WinHttpRequest markers
        assert len(result.heuristic_findings) > 0
        assert result.heuristic_high_risk is True

    def test_benign_scripts_low_risk(self):
        """Benign scripts across all languages should not be high risk."""
        for fixture in [
            FIXTURES["powershell_benign"],
            FIXTURES["python_benign"],
            FIXTURES["javascript_benign"],
            FIXTURES["batch_benign"],
            FIXTURES["vbscript_benign"],
        ]:
            svc = ScriptInferenceService()
            result = svc.analyze(fixture)
            assert result.heuristic_high_risk is False, f"{fixture} should not be high risk"

    def test_no_fabricated_probability_for_blocked(self):
        svc = ScriptInferenceService()
        result = svc.analyze(FIXTURES["python_benign"])
        assert result.language_eligible is False
        assert result.probability is None
        assert result.prediction == RESULT_INCONCLUSIVE

    def test_heuristic_findings_preserved_for_blocked(self):
        svc = ScriptInferenceService()
        result = svc.analyze(FIXTURES["python_suspicious"])
        assert result.language_eligible is False
        assert len(result.heuristic_findings) > 0
        assert result.heuristic_high_risk is True


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
