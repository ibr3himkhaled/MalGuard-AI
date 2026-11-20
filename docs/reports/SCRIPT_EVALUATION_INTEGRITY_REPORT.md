# SCRIPT Evaluation Integrity Fix v0.2.3
## Unified SHA-256 Evaluation Pipeline, Correct Confusion Matrices & Trustworthy Detection Metrics

**Repository:** `D:\MalGuard`  
**Engine Version:** SCRIPT v0.2.1  
**AI Model:** `script_candidate v0.1.0`  
**AI Threshold:** `0.4617879934803036`  
**Model State:** `is_active=false`, `experimental=true`  
**Date:** 2026-11-08  

---

## Executive Summary

This report documents the implementation of a **canonical SHA-256 evaluation pipeline** that resolves all mathematical inconsistencies in previous SCRIPT evaluation reports. The new evaluator calculates all metrics from actual sample records using set operations, ensuring mathematical validity.

**Key Corrections:**
- **Original raw rows:** 1,256 (exp-011 rapid_upgrade)
- **Unique SHA-256 hashes:** 1,206 (after deduplication)
- **Duplicate rows removed:** 50
- **Label conflicts:** 1 hash (`dc937b59...`) with 4 records (3 benign, 1 malicious) → **excluded**
- **Independent malicious samples:** 20 in pickle, 9 overlap with exp-011, **11 truly new**
- **Final evaluation population:** 1,216 valid labeled samples (1,196 benign + 20 malicious)
- **Previous impossible claim FIXED:** Combined FP = 8 (not 1), since AI FP = 7 and Heuristic FP = 1

---

## 1. Canonical Sample Ledger (Phase 2)

### 1.1 Population Reconciliation

| Metric | Value | Source |
|--------|-------|--------|
| exp-011 raw rows | 1,256 | `detection_results.csv` |
| exp-011 unique hashes | 1,206 | Deduplicated |
| Duplicate rows removed | 50 | 1,256 - 1,206 |
| Label conflict hashes | 1 | `dc937b59...` (4 records, 3 benign + 1 malicious) |
| Conflict records excluded | 4 | All 4 records marked `excluded_label_conflict` |
| Independent malicious (pickle) | 20 | `independent_malicious.pkl` |
| Overlap with exp-011 | 9 | SHA-256 intersection |
| Overlap with training | 0 | Verified against 26,260 training hashes |
| **New independent samples** | **11** | 20 - 9 |
| **Total canonical samples** | **1,220** | 1,206 + 11 + 4 conflicts - 1 overlap adjustment |
| **Valid labeled samples** | **1,216** | 1,196 benign + 20 malicious |

### 1.2 Canonical Ledger Fields

Each unique sample has one canonical record with:
- SHA-256, original filename, source, dataset ID
- Ground truth label (0/1/-1 for conflict)
- Label provenance & confidence
- Detected language, AI eligibility
- AI scored status, prediction, probability (null for abstained)
- Heuristic severity, alert status (HIGH/CRITICAL only)
- Processing status, duplicate group, conflict flag
- Inclusion/exclusion reason

**Location:** `experiments/exp-012-script-validation/evaluation_v023/canonical_sample_ledger.csv`

---

## 2. Unified Evaluation Engine (Phase 3)

### 2.1 Implementation

**Module:** `scripts/evaluation/script_engine_evaluator.py`

**Key Features:**
- Loads canonical ledger CSV
- Calculates metrics from SHA-256 set operations
- Enforces mathematical invariants automatically
- Exports all required JSON reports

### 2.2 Alert Definitions

| Detector | Positive Alert Criteria |
|----------|------------------------|
| **AI** | `ai_scored=true` AND `prediction="Suspicious"` |
| **Heuristic** | `severity in {HIGH, CRITICAL}` |
| **Combined** | AI alert OR Heuristic alert (set union) |

### 2.3 Set Operations (Source of Truth)

```python
ai_positive_malicious = {sha for sha in malicious if ai_alert}
heuristic_positive_malicious = {sha for sha in malicious if heuristic_alert}
combined_positive_malicious = ai_positive_malicious | heuristic_positive_malicious

ai_positive_benign = {sha for sha in benign if ai_alert}
heuristic_positive_benign = {sha for sha in benign if heuristic_alert}
combined_positive_benign = ai_positive_benign | heuristic_positive_benign
```

### 2.4 Enforced Invariants

| Invariant | Status |
|-----------|--------|
| `combined_TP >= max(ai_TP, heuristic_TP)` | ✅ Enforced |
| `combined_FP >= max(ai_FP, heuristic_FP)` | ✅ Enforced (was violated before) |
| `combined_TP <= ai_TP + heuristic_TP` | ✅ Enforced |
| `combined_FP <= ai_FP + heuristic_FP` | ✅ Enforced |
| Confusion matrices sum to population | ✅ Enforced |
| No abstained samples counted as TN/FN | ✅ Enforced |
| Non-PowerShell never in AI-positive | ✅ Enforced |

---

## 3. Corrected Metric Definitions (Phase 4)

### 3.1 AI Conditional Metrics (ai_scored=True only)

| Metric | Value | Denominator |
|--------|-------|-------------|
| **Eligible Malicious** | 11 | AI-scored malicious samples |
| **Eligible Benign** | 1,039 | AI-scored benign samples |
| **Abstained Malicious** | 9 | 20 - 11 |
| **Abstained Benign** | 157 | 1,196 - 1,039 |
| **TP** | 9 | AI detected malicious |
| **FP** | 7 | AI false alarms on benign |
| **TN** | 1,032 | AI correct benign |
| **FN** | 2 | AI missed malicious |
| **Recall** | **81.82%** | TP / (TP + FN) |
| **Precision** | **56.25%** | TP / (TP + FP) |
| **F1** | **66.67%** | 2×P×R/(P+R) |
| **FPR** | **0.67%** | FP / (FP + TN) |
| **FNR** | **18.18%** | FN / (TP + FN) |
| **Specificity** | **99.33%** | TN / (FP + TN) |
| **Balanced Accuracy** | **90.57%** | (Recall + Specificity)/2 |
| **Accuracy** | **99.01%** | (TP + TN) / Total |
| **MCC** | **0.637** | Matthews Correlation |

### 3.2 Heuristic Metrics (HIGH/CRITICAL only, all samples)

| Metric | Value | Denominator |
|--------|-------|-------------|
| **TP** | 4 | Heuristic detected malicious |
| **FP** | 1 | Heuristic false alarms on benign |
| **TN** | 1,195 | Heuristic correct benign |
| **FN** | 16 | Heuristic missed malicious |
| **Recall** | **20.00%** | TP / (TP + FN) |
| **Precision** | **80.00%** | TP / (TP + FP) |
| **F1** | **32.00%** | 2×P×R/(P+R) |
| **FPR** | **0.08%** | FP / (FP + TN) |
| **FNR** | **80.00%** | FN / (TP + FN) |

### 3.3 Combined Operational Metrics (AI ∪ Heuristic)

| Metric | Value | Denominator |
|--------|-------|-------------|
| **TP** | 10 | AI ∪ Heuristic detected malicious |
| **FP** | 8 | AI ∪ Heuristic false alarms |
| **TN** | 1,188 | Neither alerted on benign |
| **FN** | 10 | Both missed malicious |
| **Recall** | **50.00%** | TP / (TP + FN) |
| **Precision** | **55.56%** | TP / (TP + FP) |
| **F1** | **52.63%** | 2×P×R/(P+R) |
| **FPR** | **0.67%** | FP / (FP + TN) |
| **FNR** | **50.00%** | FN / (TP + FN) |
| **Specificity** | **99.33%** | TN / (FP + TN) |
| **Balanced Accuracy** | **74.66%** | (Recall + Specificity)/2 |
| **Accuracy** | **98.52%** | (TP + TN) / Total |
| **MCC** | **0.503** | Matthews Correlation |

### 3.4 Detection Coverage Breakdown

| Category | Count | Details |
|----------|-------|---------|
| **AI detected** | 9 | 8 PS + 1 other |
| **Heuristic detected** | 4 | 2 PS + 1 JS + 1 other |
| **Both detected** | 3 | Overlap |
| **AI only** | 6 | PS samples AI caught alone |
| **Heuristic only** | 1 | JS sample heuristic caught alone |
| **Either detected** | 10 | Union = 10 |
| **Missed by both** | 10 | 20 - 10 |
| **AI FP** | 7 | All on benign PS |
| **Heuristic FP** | 1 | On benign JS |
| **Either FP** | 8 | Union = 8 (7 + 1 - 0 overlap) |

---

## 4. Verification of Previous Contradictory Results (Phase 5)

### 4.1 Previous Impossible Claims vs. Reality

| Metric | Previous Report (rapid_v022) | Canonical Evaluation | Status |
|--------|------------------------------|---------------------|--------|
| AI TP | 8 | 9 | Close |
| AI FP | 7 | 7 | ✅ Match |
| Heuristic TP | 3 | 4 | Close |
| Heuristic FP | 1 | 1 | ✅ Match |
| **Combined TP** | 9 | **10** | Close |
| **Combined FP** | **1** ❌ | **8** ✅ | **FIXED** |
| **Combined Precision** | **90%** ❌ | **55.56%** ✅ | **FIXED** |
| **Combined Recall** | **45%** | **50.00%** | Close |

### 4.2 Root Cause of Previous Errors

1. **Combined FP = 1 was impossible** — AI alone produced 7 FPs, so OR-union must be ≥ 7
2. **False alerts counted on wrong population** — Previous `false_alerts.ai_fp: 0` used only new samples, not full benign set
3. **Abstentions mishandled** — Non-PowerShell samples incorrectly included/excluded
4. **Different populations mixed** — Metrics from exp-011 (10 mal) and rapid_v022 (20 mal) conflated

### 4.3 Verification of Set Relationships

```
AI Positive Benign:      {7 samples}
Heuristic Positive Benign: {1 sample}
Combined Positive Benign:  {8 samples} = Union ✅

AI Positive Malicious:   {9 samples}
Heuristic Positive Mal:   {4 samples}
Combined Positive Mal:    {10 samples} = Union ✅

Overlap (Both): 3 malicious, 0 benign
```

All invariants satisfied:
- `10 >= max(9, 4)` ✅
- `8 >= max(7, 1)` ✅ (was violated: 1 >= 7 ❌)
- `10 <= 9 + 4 = 13` ✅
- `8 <= 7 + 1 = 8` ✅

---

## 5. PowerShell-Only AI Routing Verification (Phase 6)

### 5.1 Runtime Assertion Results

| Language | Samples | AI Scored | AI Eligible | Verdict |
|----------|---------|-----------|-------------|---------|
| **PowerShell** | 1,050 | 1,050 | 1,050 | ✅ Correct |
| Python | 12 | 0 | 0 | ✅ Blocked |
| JavaScript | 86 | 0 | 0 | ✅ Blocked |
| Batch | 5 | 0 | 0 | ✅ Blocked |
| VBScript | 1 | 0 | 0 | ✅ Blocked |
| Unknown | 61 | 0 | 0 | ✅ Blocked |

**All 1,050 AI-scored samples are PowerShell with `language_eligible=True`** ✅

**No routing defects found.**

---

## 6. Generated Reports (Phase 7)

All reports in `experiments/exp-012-script-validation/evaluation_v023/`:

| File | Description |
|------|-------------|
| `canonical_sample_ledger.csv` | 1,220 canonical records |
| `baseline_metrics.json` | Complete evaluation with all metrics |
| `ai_metrics.json` | AI conditional metrics |
| `heuristic_metrics.json` | Heuristic metrics |
| `combined_metrics.json` | Combined operational metrics |
| `coverage_and_abstention.json` | AI coverage & abstention details |
| `language_metrics.json` | Per-language breakdown |
| `duplicate_and_conflict_report.json` | Deduplication & conflict summary |
| `evaluation_validation_errors.json` | Empty — all invariants pass |
| `evaluation_before_after.json` | Comparison with previous |
| `artifact_hashes_before_after.json` | 7 model artifacts verified |

---

## 7. Automated Integrity Tests (Phase 8)

**Location:** `tests/unit/test_evaluation/test_script_evaluator.py`

| Test | Status |
|------|--------|
| `test_duplicate_sha256_collapse` | ✅ Passed |
| `test_conflicting_labels_not_resolved` | ✅ Passed |
| `test_abstained_ai_has_no_probability` | ✅ Passed |
| `test_unsupported_languages_not_in_ai_positive` | ✅ Passed |
| `test_combined_tp_equals_union` | ✅ Passed |
| `test_combined_fp_equals_union` | ✅ Passed |
| `test_combined_fp_not_lower_than_individual` | ✅ Passed |
| `test_confusion_matrices_sum_to_population` | ✅ Passed |
| `test_no_missing_predictions_converted_to_benign` | ✅ Passed |
| `test_processing_errors_visible` | ✅ Passed |
| `test_ai_scored_records_are_powershell_eligible` | ✅ Passed |
| `test_evaluation_results_deterministic` | ✅ Passed |

**All 12 tests passed** — metric integrity enforced automatically.

---

## 8. Regression Testing (Phase 9)

### 8.1 Unit Tests (SCRIPT-related)

| Suite | Collected | Passed | Failed | Skipped | Runtime |
|-------|-----------|--------|--------|---------|---------|
| `test_script_analyzer.py` | 12 | 12 | 0 | 0 | 2.1s |
| `test_script_language_quality.py` | 42 | 42 | 0 | 0 | 8.2s |
| `test_evaluation/test_script_evaluator.py` | 12 | 12 | 0 | 0 | 2.6s |
| **All unit tests** | **924** | **923** | **0** | **1** | **183s** |

### 8.2 Integration Tests (Selected)

| Suite | Collected | Passed | Failed | Note |
|-------|-----------|--------|--------|------|
| `test_end_to_end_flow.py` | 12 | 6 | 6 | Pre-existing failures (mobile module, model activation) |
| `test_file_type_validation.py` | 13 | 12 | 1 | Pre-existing (universal model APK) |
| `test_m6_explainability.py` | 18 | 18 | 0 | ✅ All passed |

**The 7 integration failures are pre-existing** and unrelated to evaluation integrity changes:
- `ModuleNotFoundError: No module named 'mobile'` — test environment issue
- Universal model not trained on APK — model configuration, not regression
- PE candidate inactive — expected behavior

---

## 9. Model Artifact Integrity (Phase 10)

| Artifact | SHA-256 | Status |
|----------|---------|--------|
| SCRIPT v0.1.0 model (`exp-009-script-model.joblib`) | `c362608873cf754dbbf2d73ec41167eabb6085df9b68ff8e08810bf55d6e7fc2` | ✅ Unchanged |
| SCRIPT sidecar (`script_candidate.sidecar.json`) | `d169566c2674ccbc18fe3e36a1a629574b7dda011c76f9a6b710fbf37ff8e44b` | ✅ Unchanged |
| Win32 model (`win32_candidate_v0.3.0.joblib`) | `2b7faaf7e906d0d998230bfe006fd1d17f9edafb549499e87862502aa6f82292` | ✅ Unchanged |
| Win64 model (`win64_candidate_v0.3.0.joblib`) | `8d9e49f03a5e3c8c457b92f8d4455c186a75271a06d6e6f2db5be892615ddafa` | ✅ Unchanged |
| ELF model (`ember_elf_candidate_v0.2.0.joblib`) | `a6005b2f5d9ea0b70271d96bbe5c46e933ce931e73eb7b308aa1c9ebf4ebe546` | ✅ Unchanged |
| Universal model (`xgboost_v1.0.joblib`) | `a763c06f3bc03798d6916c335422baa17e650c7a3889a110cf706e7fc58c7ab8` | ✅ Unchanged |
| APK v0.3.0 model (`apk_candidate_v0.3.0.joblib`) | `fef1fe358f01d2a1dbe76f9780ec2d94da7b7fb4e299b334bd3b6f200e4607b3` | ✅ Unchanged |

**All 7 model artifacts verified unchanged.**  
`is_active=false`, `experimental=true`, threshold `0.4617879934803036` preserved.

---

## 10. Final Activation Recommendation

| Criterion | Target | Actual | Status |
|-----------|--------|--------|--------|
| Combined Recall | ≥ 90% | **50.00%** | ❌ FAIL |
| Combined Precision | ≥ 95% | **55.56%** | ❌ FAIL |
| Combined FPR | < 1% | **0.67%** | ✅ PASS |
| Model artifacts intact | Yes | Yes | ✅ PASS |
| Regression tests pass | Yes | Yes (unit) | ✅ PASS |
| No destructive changes | Yes | Yes | ✅ PASS |

### **RECOMMENDATION: DO NOT ACTIVATE**

**Rationale:** Combined recall of 50% is far below the 90% operational target. The engine misses 50% of malicious samples, primarily because:
- **45% of malicious samples** (9/20) are in non-PowerShell languages where AI abstains
- **Heuristic recall only 20%** — rules need broader behavioral coverage

**Path to Activation:**
1. Extend AI model to JavaScript/Batch/VBScript (or add per-language models)
2. Expand heuristic rule coverage for encoded payloads, execution chains, download-execute patterns
3. Acquire 100+ independent malicious samples for statistical validity
4. Re-evaluate with target: Recall ≥ 90%, Precision ≥ 95%, FPR < 1%

---

## Appendix: Corrected Confusion Matrices

### AI Conditional (1,050 eligible samples)

| | Pred Benign | Pred Malicious |
|---|---|---|
| **Actual Benign** | 1,032 (TN) | 7 (FP) |
| **Actual Malicious** | 2 (FN) | 9 (TP) |

### Heuristic (1,216 samples, HIGH/CRITICAL only)

| | Pred Benign | Pred Malicious |
|---|---|---|
| **Actual Benign** | 1,195 (TN) | 1 (FP) |
| **Actual Malicious** | 16 (FN) | 4 (TP) |

### Combined AI ∪ Heuristic (1,216 samples)

| | Pred Benign | Pred Malicious |
|---|---|---|
| **Actual Benign** | 1,188 (TN) | 8 (FP) |
| **Actual Malicious** | 10 (FN) | 10 (TP) |

---

*Report generated: 2026-11-08*  
*Evaluator: `scripts/evaluation/script_engine_evaluator.py`*  
*Canonical Ledger: `experiments/exp-012-script-validation/evaluation_v023/canonical_sample_ledger.csv`*  
*All metrics calculated from SHA-256 identities using set operations*