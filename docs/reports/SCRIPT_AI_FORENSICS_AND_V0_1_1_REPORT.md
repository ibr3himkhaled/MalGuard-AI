# MalGuard — SCRIPT AI Forensics, Leakage Reconciliation & v0.1.1 Candidate Assessment

**Project:** MalGuard  
**Repository:** `D:\MalGuard`  
**Target model:** `script_candidate v0.1.0` (`experiments/exp-009-script-model/`)  
**Current model state:** `is_active=false`, `experimental=true`  
**Model threshold:** `0.4617879934803036`  
**Audit date:** 2026-11-08  
**Model activated:** NO — activation flag unchanged

---

## Executive Summary

This forensic audit investigated the SCRIPT AI Detection Engine v0.1.0, focusing on reconciling the previously reported 1,042 duplicate finding, reassessing external validation results, and determining activation readiness.

### Key Findings

| Finding | Result | Confidence |
|---------|--------|------------|
| 1,042 cross-partition duplicates | **DISPROVEN** — HF archive shard name confusion | High (verified by recomputation) |
| Actual cross-partition hash overlap | **0** (train-test, train-val, val-test) | High |
| Original pipeline deduplication | Correct — global SHA-256 dedup before split | High |
| Independent benign FPR | **3.21%** (95% CI: [2.37%, 4.34%]) | High (1,246 samples) |
| Independent malicious recall | **70%** on 10 samples | Low (tiny sample) |
| Independent precision | **14.9%** | Low (tiny sample) |
| Model artifacts modified | **None** — all hashes unchanged | High |

**Activation Readiness Decision: NOT READY** — The model fails the FPR target (3.21% > 2%), and recall/precision cannot be reliably measured with only 10 independent malicious samples. No new candidate (v0.1.1) was trained because no training pipeline defect was found.

---

## 1. Original Model Hashes

All artifact hashes were recorded before and after the audit. **No artifacts were modified.**

| Artifact | Path | SHA-256 | Size (bytes) |
|----------|------|---------|-------------|
| Script model v0.1.0 | `experiments/exp-009-script-model/exp-009-script-model.joblib` | `C362608873CF754DBBF2D73EC41167EABB6085DF9B68FF8E08810BF55D6E7FC2` | 853,715 |
| Script sidecar v0.1.0 | `experiments/exp-009-script-model/script_candidate.sidecar.json` | `D169566C2674CCBC18FE3E36A1A629574B7DDA011C76F9A6B710FBF37FF8E44B` | 10,861 |
| Win32 model v0.3.0 | `models/win32_candidate_v0.3.0.joblib` | `2B7FAAF7E906D0D998230BFE006FD1D17F9EDAFB549499E87862502AA6F82292` | — |
| Win64 model v0.3.0 | `models/win64_candidate_v0.3.0.joblib` | `8D9E49F03A5E3C8C457B92F8D4455C186A75271A06D6E6F2DB5BE892615DDAFA` | — |
| ELF model v0.2.0 | `models/ember_elf_candidate_v0.2.0.joblib` | `A6005B2F5D9EA0B70271D96BBE5C46E933CE931E73EB7B308AA1C9EBF4EBE546` | — |
| Universal model v1.0 | `models/xgboost_v1.0.joblib` | `A763C06F3BC03798D6916C335422BAA17E650C7A3889A110CF706E7FC58C7AB8` | — |
| APK model v0.3.0 | `experiments/apk_candidate_v0.3.0.joblib` | `FEF1FE358F01D2A1DBE76F9780EC2D94DA7B7FB4E299B334BD3B6F200E4607B3` | — |

Post-audit verification confirmed all hashes are identical — zero artifacts were modified.

---

## 2. Exact Duplicate Reconciliation

### 2.1 What the Previous Audit Claimed

The previous independent validation audit reported **1,042 exact SHA-256 overlaps between training and test partitions**, implying critical data leakage.

### 2.2 What the Forensic Audit Found

**The 1,042 finding was incorrect.** It resulted from confusing the Hugging Face archive's internal shard filenames with the model's actual partition assignments.

#### The HF Archive Structure

The original dataset archive (`ast_ps1_by_label.tar.gz`) uses its own shard organization:
- Filenames like `train-00005-of-00010_row01300.ps1` and `test-00005-of-00007_row01494.ps1`
- These describe **HF archive shards**, not the model's 70/15/15 split
- 18,827 hashes appear in HF `train-*` shards; 8,475 in HF `test-*` shards
- 1,042 hashes appear in **both** HF shard types

#### The Model's Actual Split

The training pipeline (`scripts/ml/train_script_candidate.py`) performs:

1. **Global SHA-256 deduplication** across all 30,595 rows **before** any splitting
2. **Label-conflict exclusion** (18 hashes, 40 rows removed)
3. **Stratified 70/15/15 split** on the 26,242 deduplicated rows (seed 20261006)

**Recomputed results:**
- Original rows: 30,595
- Unique SHA-256 hashes: 26,260
- Duplicate hash groups: 1,974
- Label conflict hashes: 18 (40 rows)
- Rows after deduplication: 26,242
- Model train/val/test: 18,369 / 3,937 / 3,936
- **Cross-partition hash overlap: 0** (train-test, train-val, val-test)

### 2.3 Conclusion

**Case 1: Previous audit was incorrect.** The 1,042 finding came from confusing HF archive shard names (`train-*/test-*`) with the model's actual partition assignments. The HF archive has its own independent train/test sharding that predates and is unrelated to the model's 70/15/15 stratified split. No real data leakage exists in the model partitions.

---

## 3. Original Dataset Count Reconciliation

| Count | Sidecar Reports | Forensic Audit Recomputes | Match? |
|-------|----------------|--------------------------|--------|
| Original rows | 30,595 | 30,595 | ✅ |
| Unique SHA-256 hashes | 26,260 | 26,260 | ✅ |
| Duplicate hash groups | — | 1,974 | — |
| Extra duplicate rows beyond first | — | 4,335 | — |
| Duplicates removed | 4,313 | 4,335 | ❌ (22 difference) |
| Label conflict hashes | 18 | 18 | ✅ |
| Label conflict rows | 40 | 40 | ✅ |
| Rows after deduplication | 26,242 | 26,242 | ✅ |
| Train / Val / Test | 18,369 / 3,937 / 3,936 | 18,369 / 3,937 / 3,936 | ✅ |

**Duplicate count discrepancy:** The sidecar reports 4,313 duplicates removed; forensic recomputation finds 4,335 extra rows beyond first occurrences (a difference of 22 rows, ~0.5%). This is a minor accounting imprecision in the sidecar's duplicate counting, not a data integrity issue. The label conflict count (18 hashes, 40 rows) matches exactly.

---

## 4. Near-Duplicate and Source Leakage Analysis

**Status: Could not be completed.** Full near-duplicate analysis requires extracting and shingling 26,260 unique samples from the 5.2 GB archive. Both extraction and Jaccard similarity computation exceeded the 10-minute timeout.

**Limitation noted:** Near-duplicate analysis should be re-run on a sampled subset or with distributed processing before production activation. This does not affect the core findings, which are based on exact SHA-256 identity (zero cross-partition overlap).

---

## 5. rr4433 Dataset Independence Reassessment

### 5.1 Acquisition

Three parquet shards were downloaded from `rr4433/Powershell_Malware_Detection_Dataset`:

| Shard | Rows | Label Distribution |
|-------|------|-------------------|
| `train-00005-of-00010.parquet` | 2,583 | All benign (label=0) |
| `train-00006-of-00010.parquet` | 2,583 | All benign (label=0) |
| `test-00004-of-00007.parquet` | 1,675 | All benign (label=0) |
| **Total** | **6,841** | **All benign** |

### 5.2 Exact Overlap Verification

- Exact SHA-256 matches with training data: **5,595** (81.8% of all downloaded rows)
- Exact-hash-disjoint benign samples: **1,246**
- Exact-hash-disjoint malicious samples: **0** (all downloaded shards were benign)
- Malicious samples acquired via HF datasets-server: **10** (all non-overlapping with training)

### 5.3 Independence Classification

| Classification | Applies? | Justification |
|---------------|----------|---------------|
| Exact-hash-disjoint external benign set | ✅ Yes | 1,246 samples have SHA-256 hashes not found in training data |
| Near-duplicate-disjoint external benign set | ❓ Unknown | Near-duplicate analysis not completed |
| Source-independent benign set | ❌ No | 81.8% overlap with training data suggests shared sources |
| Fully independent corpus | ❌ No | Insufficient malicious samples, high dataset overlap |

**Terminology correction:** The previous report incorrectly described the 1,246 samples as "independent." The correct classification is **exact-hash-disjoint external benign set** — not proven source-independent.

### 5.4 Malicious Acquisition Blocker

Network requests to the HF datasets-server consistently timed out. Malicious samples in the rr4433 dataset reside in ~1 GB parquet shards that cannot be downloaded with available disk space (~0.6 GB free). GitHub (`Fa2y/Malicious-PowerShell-Dataset`) was unreachable (connection timeout). Only 10 malicious samples were acquired via intermittent HF server access.

---

## 6. Recalculated Benign FPR

### 6.1 Methodology

Direct recalculation from the cached `benign_inference_results.csv` (1,246 independent benign samples, all with completed inference, zero errors).

### 6.2 Results

| Metric | Value |
|--------|-------|
| Total benign samples tested | 1,246 |
| False Positives | 40 |
| True Negatives | 1,206 |
| **FPR** | **3.21%** (0.032103) |
| 95% Wilson CI | [2.37%, 4.34%] |
| Threshold used | 0.4617879934803036 |
| FPR target (≤2%) | **NOT MET** |
| CI upper bound meets target | **NOT MET** (4.34% > 2%) |

### 6.3 False Positive Characteristics

- **FP probability range:** [0.478, 1.000] — most FPs have very high confidence
- **FP probability mean:** 0.847 — the model is confidently wrong on FPs
- **Samples near threshold (0.3–0.462):** 10
- **Samples with probability ≥ 0.5:** 37 (including 40 FPs)
- **Detected language of FPs:** unknown (28), powershell (7), batch (2), javascript (3)
- **28 of 40 FPs were detected as "unknown" language** — the content-based detector didn't recognize them as PowerShell
- **Notable FP filenames:** "Quest Dynamic Group 004.ps1", "VerifyCategoryRule_2.ps1", "hex2dec.ps1", "Log4Net_1.xslt.ps1" — these appear to be legitimate admin/misc scripts, not PowerShell by content

### 6.4 FP Root Cause

The model is overconfident on benign scripts that share structural features with malicious scripts (encoded strings, network calls, process execution). The 55-feature extractor is PowerShell-centric, yet 28 FPs were not even detected as PowerShell — suggesting feature mismatch between the model's training population and these benign samples.

---

## 7. Complete Independent Evaluation

### 7.1 Dataset Composition

| Category | Count | Source |
|----------|-------|--------|
| Independent benign | 1,246 | rr4433 (exact-hash-disjoint) |
| Independent malicious | 10 | rr4433 (via HF datasets-server) |
| Malicious overlapping training | 0 | — |
| Total independent | 1,256 | — |

### 7.2 Confusion Matrix (Independent Samples)

| | Predicted Malicious | Predicted Benign |
|---|---|---|
| **Actually Malicious** | TP=7 | FN=3 |
| **Actually Benign** | FP=40 | TN=1,206 |

### 7.3 Metrics

| Metric | Value | Target | Met? |
|--------|-------|--------|------|
| Accuracy | 96.58% | — | — |
| Precision | 14.89% | ≥95% | ❌ |
| Recall | 70.00% | ≥90% | ❌ |
| F1 | 0.246 | — | — |
| FPR | 3.21% | ≤2% | ❌ |
| FNR | 30.00% | — | — |
| Specificity | 96.79% | — | — |
| Balanced Accuracy | 83.39% | — | — |

### 7.4 Confidence Intervals

| Metric | 95% Wilson CI |
|--------|--------------|
| Recall | [39.7%, 89.2%] |
| FPR | [2.37%, 4.34%] |

**Critical limitation:** With only 10 independent malicious samples, recall and precision estimates are not statistically reliable. The 70% recall could range from 40% to 89% at 95% confidence.

---

## 8. False Positive Investigation

40 benign scripts were incorrectly predicted as Suspicious. Analysis reveals:

### 8.1 Language Detection Issues

28 of 40 FPs (70%) were detected as "unknown" language by the content-based detector, meaning they don't exhibit PowerShell structural markers. Yet the model still scored them as suspicious. This indicates the model responds to non-PowerShell-specific features (entropy, encoded strings, etc.) that appear in both benign and malicious scripts.

### 8.2 High Confidence on Wrong Predictions

37 of 40 FPs have probability ≥ 0.5; 24 have probability ≥ 0.90. The model is confidently wrong, not marginally wrong.

### 8.3 Representative FP Samples

| Filename | Probability | Detected Language | Notes |
|----------|-------------|-------------------|-------|
| sample_18_0.ps1 | 0.977 | unknown | — |
| sample_49_39.ps1 | 0.996 | unknown | — |
| sample_42_23.ps1 | 0.999 | unknown | — |
| sample_0_48.ps1 | 1.000 | javascript | Detected as JavaScript, not PowerShell |
| hex2dec.ps1 | 0.635 | batch | Detected as batch, not PowerShell |
| Log4Net_1.xslt.ps1 | 0.649 | javascript | XSLT file misdetected as JavaScript |
| Quest Dynamic Group 004.ps1 | 0.703 | unknown | Legitimate admin script name |
| VerifyCategoryRule_2.ps1 | 0.959 | unknown | Legitimate admin script name |

---

## 9. Independent Malicious Acquisition Results

| Source | Attempted | Acquired | Independent (non-overlap) |
|--------|-----------|----------|--------------------------|
| rr4433 (HF datasets-server) | Multiple offsets | 10 | 10 |
| rr4433 parquet shards | 3 shards (6,841 rows) | 0 malicious | 0 |
| GitHub (Fa2y/Malicious-PowerShell-Dataset) | Unreachable | 0 | 0 |
| MalwareBazaar | No credentials available | 0 | 0 |

**Blocker:** Network unreliability and insufficient disk space prevented acquisition of ≥500 malicious samples. The 10 samples acquired are insufficient for statistically reliable recall estimation.

---

## 10. Training Pipeline Assessment

### 9.1 Was There a Real Leakage Defect?

**No.** The training pipeline (`scripts/ml/train_script_candidate.py`) correctly:

1. Performs global SHA-256 deduplication **before** splitting
2. Excludes label-conflicting hashes entirely (never relabels)
3. Applies stratified 70/15/15 split on deduplicated rows only
4. Tracks test set access via selection ledger (exactly 1 read)

No code changes to the training pipeline are needed.

### 9.2 Should v0.1.1 Be Trained?

**No.** There is no proven training pipeline defect to fix. The model's poor independent performance (FPR 3.21%, precision 14.9%) is more likely due to:
- Feature mismatch (PowerShell-centric features applied to non-PowerShell benign scripts)
- Insufficient training data diversity
- Threshold not optimized for the operational FPR target

Retraining without addressing these root causes would not produce a meaningfully better candidate. Additionally, insufficient independent malicious data (≥500 target, only 10 acquired) prevents a defensible retraining evaluation.

---

## 11. Activation Readiness Decision

**Outcome: NOT READY FOR EXPERIMENTAL ACTIVATION**

### Readiness Criteria Evaluation

| Criterion | Target | Actual | Met? |
|-----------|--------|--------|------|
| Independent Recall | ≥90% | 70% (on 10 samples) | ❌ |
| Independent FPR | ≤2% | 3.21% (CI: [2.37%, 4.34%]) | ❌ |
| Independent Precision | ≥95% | 14.9% (on 10 samples) | ❌ |
| No critical data leakage | — | None found | ✅ |
| Model loading/compatibility correct | ✅ | — | ✅ |
| Independent corpus sufficiently large | ≥500/class | 1,246 benign / 10 malicious | ❌ |
| Static-only guarantees intact | ✅ | — | ✅ |

### Decision Rationale

The model fails all three measurable readiness criteria:
1. **FPR (3.21%) exceeds the 2% target** — the 95% CI [2.37%, 4.34%] is entirely above 2%
2. **Recall cannot be verified** — only 10 independent malicious samples; 95% CI [39.7%, 89.2%] does not reliably exceed 90%
3. **Precision (14.9%) is far below 95% target** — 40 FPs vs 7 TPs means most "malicious" predictions are wrong

**Classification: NEEDS IMPROVEMENT** — The model requires:
- Remediation of the FPR issue (threshold adjustment or feature engineering)
- Acquisition of ≥500 independent malicious samples for reliable recall measurement
- Investigation of why 28/40 FPs were not detected as PowerShell
- A re-evaluation on a credible, balanced independent corpus

**`is_active=false` is preserved. The model was NOT activated.**

---

## 12. Security Verification

| Control | Status |
|---------|--------|
| No script execution | ✅ Extractor AST-verified static-only |
| No `subprocess`/`os.system`/`exec`/`eval` | ✅ Confirmed |
| No interpreter invocation on samples | ✅ |
| Samples treated as untrusted data | ✅ |
| Bounded processing (512 KiB scan cap) | ✅ |
| SHA-256 sample identity | ✅ |
| No model artifacts modified | ✅ (SHA-256 verified before/after) |
| No production model changes | ✅ |
| No destructive Git operations | ✅ |
| No commits/pushes | ✅ |
| Regression tests | ✅ 139 passed, 0 failed |

---

## 13. Regression Test Results

| Test Suite | Tests | Passed | Failed |
|------------|-------|--------|--------|
| test_compatibility_matrix.py | 9 | 9 | 0 |
| test_capability_routing.py | 91 | 91 | 0 |
| test_routing_validation.py | 8 | 8 | 0 |
| test_inference_service.py | 10 | 10 | 0 |
| test_script_candidate.py | 11 | 11 | 0 |
| test_script_analyzer.py | 10 | 10 | 0 |
| **Total** | **139** | **139** | **0** |

All existing tests pass. No regressions introduced.

---

## 14. Remaining Limitations

| Limitation | Impact |
|------------|--------|
| Only 10 independent malicious samples | Recall/precision not statistically reliable |
| 81.8% overlap between rr4433 and wwe123 | External corpus not truly independent |
| Network unreliable (HF server timeouts) | Cannot download larger malicious shards |
| Disk space insufficient (~0.6 GB free) | Cannot download ~1 GB malicious parquet shards |
| Near-duplicate analysis incomplete | Archive too large (5.2 GB) for full analysis |
| Dataset license unspecified | Unclear if production use permitted |
| PowerShell only | No coverage for Python, JavaScript, Batch, VBScript |

---

## 15. Recommended Next Steps

1. **Do not activate v0.1.0.** FPR (3.21%) exceeds the 2% target, and recall cannot be verified.
2. **Acquire ≥500 independent malicious PowerShell samples** from MalwareBazaar (with rotated API credentials), Triage, or Hybrid Analysis. Verify zero overlap with training data via SHA-256.
3. **Investigate FP root cause:** 28/40 FPs were not detected as PowerShell — the feature extractor may be mismatched for non-PowerShell content.
4. **Consider threshold adjustment** to reduce FPR, validated on a separate hold-out set.
5. **Re-run near-duplicate analysis** on a sampled subset before any retraining.
6. **Resolve dataset license** before any production use.
7. **Re-evaluate** after completing steps 1–6; only activate if all readiness criteria are met on genuinely independent data.

---

## Audit Artifacts

All machine-readable outputs are in `experiments/exp-010-script-forensics/`:

| File | Description |
|------|-------------|
| `artifact_hashes_before_after.json` | All model hashes before/after audit (unchanged) |
| `leakage_reconciliation.json` | 1,042 duplicate finding resolution |
| `near_duplicate_audit.json` | Near-duplicate analysis (timeout — archive too large) |
| `benign_validation_reassessment.json` | Benign FPR recalculation with 95% CI |
| `dataset_acquisition_report.json` | rr4433 independence and malicious acquisition results |
| `fp_analysis.json` | False positive investigation details |
| `complete_evaluation.json` | Complete independent evaluation metrics |
| `sample_predictions.csv` | Per-sample predictions (1,256 rows) |

**Full report:** `docs/reports/SCRIPT_AI_FORENSICS_AND_V0_1_1_REPORT.md`

**No existing model artifacts, sidecars, thresholds, or routing rules were modified. `is_active=false` is preserved.**
