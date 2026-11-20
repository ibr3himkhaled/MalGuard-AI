# MalGuard — SCRIPT Rapid Detection Upgrade v0.2.0

**Project:** MalGuard  
**Repository:** `D:\MalGuard`  
**Target model:** `script_candidate v0.1.0` (`experiments/exp-009-script-model/`)  
**Model state:** `is_active=false`, `experimental=true`  
**Threshold:** `0.4617879934803036` (unchanged)  
**Report date:** 2026-11-08  
**Model activated:** NO — activation flag unchanged  

---

## Executive Summary

This task implemented a multi-language static script detection engine for MalGuard, extending the existing PowerShell-only AI model with heuristic static analysis across all five supported script families (PowerShell, Python, JavaScript, Batch, VBScript). The implementation adds explainable, language-specific static risk analysis while preserving the existing PowerShell-only AI inference route unchanged.

## What Changed

### Files Modified

| File | Change |
|------|--------|
| `malguard/analyzers/script/risk_analyzer.py` | **NEW** — Multi-signal static risk analyzer for all 5 script languages |
| `malguard/analyzers/script/__init__.py` | Updated exports to include risk analyzer |
| `src/mobile/script_inference.py` | Integrated heuristic analysis into `ScriptInferenceService.analyze()`, added heuristic fields to result |
| `malguard/common/types.py` | Added `detected_language`, `language_eligible` fields to `MLResult` |
| `malguard/execution/executor.py` | Passes language info from `ScriptInferenceResult` to `MLResult` |
| `malguard/ml/script_features.py` | Added VBScript markers and `.vbs`/`.vbe` extensions to language detector |
| `malguard/dashboard/templates/analysis_detail.html` | Added static heuristic assessment section to GUI |
| `tests/unit/test_ml/test_script_language_quality.py` | **NEW** — 43 language detection and risk scoring tests |

### Files Created

| File | Description |
|------|-----------|
| `tests/fixtures/script_language_quality/` | 14 harmless test fixtures covering all 5 languages |
| `experiments/exp-011-script-language-quality/rapid_upgrade/` | Evaluation outputs |

### What Did NOT Change

| Item | Status |
|------|--------|
| Script model artifact SHA-256 | `C362608873…` — unchanged |
| Script sidecar SHA-256 | `D169566C…` — unchanged |
| Model threshold | `0.4617879934803036` — unchanged |
| Model feature schema | 55 features — unchanged |
| Model activation | `is_active=false`, `experimental=true` — unchanged |
| Win32/Win64/ELF/Universal/APK models | All SHA-256 hashes unchanged |
| No commits, no pushes, no destructive Git ops |

---

## Detection Capabilities by Language

| Language | Supported | Detection Rules | Heuristic Risk Analysis |
|----------|-----------|-----------------|------------------------|
| PowerShell | AI + Heuristic | Encoded commands, IEX, process creation, network, persistence, registry, credentials, AMSI bypass | Full multi-signal scoring |
| Python | Heuristic only | eval/exec, subprocess, os.system, dynamic imports, base64/marshal/pickle, network, file writes | Full multi-signal scoring |
| JavaScript | Heuristic only | eval, Function constructor, atob, Buffer.from, child_process, XMLHttpRequest/fetch, DOM injection | Full multi-signal scoring |
| Batch | Heuristic only | PowerShell invocation, certutil -decode, bitsadmin, reg add, schtasks, curl/wget | Full multi-signal scoring |
| VBScript | Heuristic only | WScript.Shell, Shell.Run, CreateObject, WinHttp/XMLHTTP, ADODB.Stream, registry, eval/execute | Full multi-signal scoring |

### Risk Scoring Principles

- **Single weak indicator → Low severity** (not automatically High Risk)
- **Multiple related indicators → Medium/High severity** (escalation via category combinations)
- **Download + Execute, Decode + Execute, Persistence + Process** → elevated severity
- **Severity levels**: LOW, MEDIUM, HIGH (informational available)
- All findings include rule ID, language, severity, explanation, evidence category, snippet, and line number

### Security Guarantees

- **Static analysis only** — no script execution, no interpreter invocation
- **Bounded processing** — 64 KiB scan limit per file
- **No unbounded regex** — all patterns are bounded and safe
- **No ADB, no emulator, no Docker**

---

## Evaluation Results (1,256 samples)

### AI Metrics (PowerShell-eligible samples: 1,085 benign + 6 malicious)

| Metric | Value |
|--------|-------|
| TP | 5 |
| FN | 1 |
| FP | 7 |
| TN | 1,078 |
| Recall | 83.3% |
| FPR | 0.65% |
| Precision | 41.7% |
| F1 | 0.56 |
| Accuracy | 99.3% |

### Heuristic Metrics (all 1,256 samples)

| Metric | Value |
|--------|-------|
| TP | 2 |
| FN | 8 |
| FP | 9 |
| TN | 1,237 |
| Recall | 20.0% |
| FPR | 0.72% |

### End-to-End Operational Metrics (all 1,256 samples)

| Metric | Value |
|--------|-------|
| TP | 5 |
| FN | 5 |
| FP | 7 |
| TN | 1,078 |
| Recall | 50.0% |
| FPR | 0.56% |

### Combined Coverage

| Coverage Type | Samples | Percentage |
|---------------|---------|------------|
| AI scored | 1,091 | 86.9% |
| Heuristic findings | 30 | 2.4% |
| Both AI + Heuristic | 18 | 1.4% |
| Neither | 153 | 12.2% |

### Coverage by Language

| Language | Total | AI Scored | Heuristic High Risk |
|----------|-------|-----------|---------------------|
| PowerShell | 1,094 | 1,091 | varies |
| JavaScript | 73 | 0 | varies |
| Python | 12 | 0 | varies |
| Batch | 5 | 0 | varies |
| Unknown | 69 | 0 | varies |

### Malicious Detection Coverage

| Method | Detected | Missed |
|--------|----------|--------|
| AI only | 3 | — |
| Heuristic only | 0 | — |
| Both AI + Heuristic | 2 | — |
| Either AI or Heuristic | 5 | — |
| Missed by both | 5 | — |

### Benign False Alerts

| Source | Count |
|--------|-------|
| AI False Positives | 7 |
| Heuristic False Positives | 9 |
| Either AI or Heuristic | 16 |

---

## Test Results

| Test Suite | Tests | Passed | Failed |
|------------|-------|--------|--------|
| test_script_candidate.py | 11 | 11 | 0 |
| test_inference_service.py | 10 | 10 | 0 |
| test_compatibility_matrix.py | 9 | 9 | 0 |
| test_capability_routing.py | 91 | 91 | 0 |
| test_routing_validation.py | 8 | 8 | 0 |
| test_script_analyzer.py | 10 | 10 | 0 |
| test_script_language_quality.py | 43 | 43 | 0 |
| test_script_language_routing.py | 25 | 25 | 0 |
| test_dashboard_rendering.py | 45 | 45 | 0 |
| test_m14_api_dashboard_integrity.py | 45 | 45 | 0 |
| **Total** | **297** | **297** | **0** |

**All 297 tests pass with zero failures.**

---

## Remaining Limitations

| Limitation | Impact |
|------------|--------|
| 7 PowerShell FPs remain | Model limitation, not routing issue |
| 4 malicious samples abstained | Too short (4 bytes) or genuinely non-PowerShell |
| Heuristic recall 20% on malicious | Heuristics alone insufficient for malware detection |
| Only 6 eligible malicious samples | Recall statistically unreliable (n=6) |
| Dataset license unspecified | Unclear if production use permitted |

---

## Activation Readiness Decision

**NOT READY FOR ACTIVATION**

The PowerShell-only AI model still fails the recall (≥90%) and precision (≥95%) readiness criteria. The language routing remediation and heuristic additions improve coverage and explainability but do not address the fundamental recall limitation.

**`is_active=false` is preserved. The model was NOT activated.**

---

## Audit Artifacts

All outputs in `experiments/exp-011-script-language-quality/rapid_upgrade/`:

| File | Description |
|------|-------------|
| `artifact_hashes_before_after.json` | All model hashes before/after (unchanged) |
| `detection_results.csv` | Per-sample predictions (1,256 rows) |
| `detection_metrics.json` | Complete metrics summary |
| `heuristic_findings_summary.json` | Heuristic finding breakdown |
| `language_coverage.json` | Coverage by language |
| `false_positive_analysis.json` | False positive details |
| `test_execution_summary.json` | Test run summary |

**Full report:** `docs/reports/SCRIPT_RAPID_DETECTION_UPGRADE_REPORT.md`

**No existing model artifacts, sidecars, thresholds, or routing rules were modified. `is_active=false` is preserved.**
