# MalGuard — SCRIPT AI Independent Validation & Pre-Activation Audit

**Project:** MalGuard  
**Repository:** `D:\MalGuard`  
**Target model:** `experiments/exp-009-script-model/`  
**Model:** `script_candidate v0.1.0`  
**Current model state:** `is_active=false`, `experimental=true`  
**Model threshold:** `0.4618`  
**Primary dataset:** `wwe123/Benign_and_malicious_PowerShell_scripts`  
**Audit date:** 2026-11-08  
**Model activated:** NO (activation flag unchanged)

---

## Executive Summary

This audit independently validated the SCRIPT AI Detection Engine v0.1.0 (`script_candidate`) against its training data, checked for data leakage, attempted independent corpus acquisition, and ran inference on independent benign samples.

**Key findings:**

| Finding | Result |
|---------|--------|
| Model artifact unmodified | ✅ Confirmed (SHA-256 verified before/after) |
| Data leakage in training/test split | 🚨 **CRITICAL** — 1,042 exact SHA-256 duplicates span both train and test partitions |
| Dataset overlap (rr4433 vs wwe123) | 🚨 **HIGH** — ~82% of rr4433 benign samples overlap with training data |
| Independent benign FPR | 3.21% (target: ≤2%) — **does not meet criterion** |
| Independent malicious recall | Cannot compute — no independent malicious samples acquired |
| Feature leakage | ✅ None found — all 55 features are static lexical measurements |
| Reproducibility | Partial — code deterministic, but leakage means metrics may be optimistic |
| Activation readiness | **NOT READY** — FPR exceeds target, recall unverifiable, leakage present |

**Recommendation:** Do not activate `script_candidate v0.1.0`. The model does not meet the pre-activation readiness criteria (independent FPR ≤ 2%, independent Recall ≥ 90%). Significant data leakage was found in the original training/test split, and an independent malicious corpus could not be acquired to verify recall.

---

## 1. Existing Model Architecture

### Model artifact
- **Name:** `script_candidate`
- **Version:** `0.1.0`
- **Artifact path:** `experiments/exp-009-script-model/exp-009-script-model.joblib`
- **Sidecar path:** `experiments/exp-009-script-model/script_candidate.sidecar.json`
- **Model type:** XGBoost (`xgboost.sklearn.XGBClassifier`)
- **Target analyzer:** `script`
- **Supported format:** `script`
- **Supported script types:** `["powershell"]`
- **Feature count:** 55
- **Schema ID:** `26869606c400d673`
- **Schema version:** `0.1.0`
- **Threshold:** 0.4617879934803036 (Youden's J, selected on validation set)
- **is_active:** `false`
- **experimental:** `true`

### Artifact hash (verified before and after audit — unchanged)
- **Model artifact SHA-256:** `C362608873CF754DBBF2D73EC41167EABB6085DF9B68FF8E08810BF55D6E7FC2`
- **Sidecar SHA-256:** `D169566C2674CCBC18FE3E36A1A629574B7DDA011C76F9A6B710FBF37FF8E44B`

### Feature schema (55 features, no leakage)

| Group | Count | Features |
|-------|-------|----------|
| File stats | 8 | byte_size, char_count, line_count, avg_line_length, max_line_length, whitespace_ratio, printable_ratio, non_ascii_ratio |
| Lexical | 8 | token_count, identifier_count, numeric_literal_count, string_literal_count, comment_count, comment_ratio, avg_token_length, unique_identifier_ratio |
| Encoding | 8 | byte_entropy, char_diversity, base64_like_count, hex_like_count, long_encoded_string_count, max_encoded_run_length, url_count, ip_address_count |
| Obfuscation | 8 | max_string_length, escape_density, char_code_count, concat_count, replace_chain_count, short_identifier_ratio, format_operator_count, obfuscation_score |
| PowerShell | 16 | ps_invoke_expression_count, ps_encoded_command_count, ps_download_count, ps_process_exec_count, ps_registry_count, ps_credential_count, ps_amsi_count, ps_hidden_window_count, ps_add_type_count, ps_bypass_count, ps_from_base64_count, ps_error_silence_count, ps_wmi_count, ps_com_count, ps_distinct_cmdlets, ps_dangerous_cmdlet_hits |
| Detection | 5 | detect_powershell_score, detect_python_score, detect_batch_score, detect_javascript_score, detect_shell_score |
| Provenance | 2 | has_shebang, utf8_replacement_ratio |

All features are static lexical measurements of raw bytes. No label-derived, dataset-origin, or filename-based features exist. The `url_count` feature counts URLs in content — this is a behavioral indicator, not a dataset artifact.

### Training pipeline (from `scripts/ml/train_script_candidate.py`)
1. **Stage 0:** Static-only extractor gate (AST-verified, no execution primitives)
2. **Stage 1:** Stream archive, extract static features via `tarfile` in memory (no disk extraction)
3. **Stage 2:** Content-hash deduplication (SHA-256), exclude label conflicts
4. **Stage 3:** Stratified random split (70/15/15) after deduplication, seed 20261006
5. **Stage 4:** Fit 3 fixed XGBoost/LightGBM configs, select + threshold on validation only
6. **Stage 5:** Single read of held-out test, build artifact and sidecar

---

## 2. Existing Artifact Hashes

| File | SHA-256 | Size (bytes) |
|------|---------|-------------|
| `exp-009-script-model.joblib` | `C362608873CF754DBBF2D73EC41167EABB6085DF9B68FF8E08810BF55D6E7FC2` | 853,715 |
| `script_candidate.sidecar.json` | `D169566C2674CCBC18FE3E36A1A629574B7DDA011C76F9A6B710FBF37FF8E44B` | 10,861 |

Hashes were recorded **before** any audit activity and verified **after** — both unchanged. No model artifact, sidecar, threshold, feature schema, or routing rule was modified.

---

## 3. Original Dataset Verification

| Metric | Value |
|--------|-------|
| Dataset | `wwe123/Benign_and_malicious_PowerShell_scripts` |
| Archive | `datasets/powershell/raw/ast_ps1_by_label.tar.gz` |
| Archive SHA-256 | `1faaea0e93851f98f74a27e9d64430e1db1da80bd6c56b58c5ffbe7ae12f9fa0` |
| Archive size | 5,211,688,057 bytes (5.2 GB) |
| Retrieved | 2026-10-06T13:46:48Z |
| Original rows | 30,595 |
| Benign (label 0) | 15,173 |
| Malicious (label 1) | 15,422 |
| Unique SHA-256 hashes | 26,260 |
| Rows after deduplication | 26,242 |
| Train / Validation / Test | 18,369 / 3,937 / 3,936 |

The dataset archive uses a directory-per-label layout: `./ast_ps1_by_label/0/` = benign, `./ast_ps1_by_label/1/` = malicious.

---

## 4. Dataset Count Reconciliation

| Count | Sidecar reports | Audit finds | Match? |
|-------|----------------|-------------|--------|
| Original rows | 30,595 | 30,595 | ✅ |
| Unique hashes | 26,260 | 26,260 | ✅ |
| Duplicates removed | 4,313 | 4,335 | ❌ (22 difference) |
| Label conflict rows | 40 | 40 | ✅ |
| Label conflict hashes | 18 | 18 | ✅ |
| Rows after dedup | 26,242 | 26,242 | ✅ |

**Discrepancy:** Sidecar reports 4,313 duplicates removed; audit found 4,335 extra rows beyond first occurrences (a difference of 22). Both identify 18 label-conflict hashes with 40 conflicting rows. The 22-row difference in duplicate counting is minor but indicates the sidecar's accounting may be slightly imprecise.

---

## 5. Training Pipeline Audit

The training script (`scripts/ml/train_script_candidate.py`) implements a correct pipeline:

- ✅ Static-only extractor proven via AST analysis (no `subprocess`, `os`, `eval`, `exec`, `compile`, `__import__`)
- ✅ Deduplication before splitting (SHA-256 identity)
- ✅ Label conflicts excluded entirely (never relabelled)
- ✅ Stratified random split (seed 20261006, stratified by label)
- ✅ Threshold selected on validation only (Youden's J)
- ✅ Test set read exactly once (selection ledger tracks access)
- ✅ Three fixed model configurations (not a hyperparameter search)
- ✅ Artifact hash-bound sidecar
- ✅ `is_active=false` (not registered for serving)

**However**, the split has a critical flaw documented in Phase 6 below.

---

## 6. Data Leakage Findings

### 6.1 Cross-partition exact duplicates (CRITICAL)

**1,042 exact SHA-256 hash overlaps** exist between the training and test partitions. The same byte-identical script appears in both train and test. Example:

```
Hash ec64c3ca...: 4 rows — train-00008-of-00010_row00123.ps1, train-00006-of-00010_row01118.ps1, test-00005-of-0007_row00681.ps1, train-00005-of-00010_row00661.ps1
Hash d220e96d...: 5 rows — 4 train + 1 test
Hash cb2ac0e8...: 6 rows — 5 train + 1 test
```

This means ~4% of unique hashes (1,042 of 26,260) appear in multiple partitions. The model's reported test metrics (Recall 95.94%, FPR 1.69%) are **optimistically biased** because some test samples were effectively seen during training.

### 6.2 Label conflicts (18 hashes, 40 rows)

18 SHA-256 hashes have rows with contradictory labels (some benign, some malicious). These were correctly excluded from training per the dedup policy. However, their presence indicates the source dataset itself has labeling inconsistencies.

### 6.3 Archive-level row number overlap

All 1,676 test archive row numbers also appear in the train archive row numbers. This confirms the archive's internal organization leaks row identity across partitions.

### 6.4 Severity

**HIGH.** Cross-partition duplicates mean the test set is not truly held out. The model may have memorized patterns from duplicates that appear in both partitions, inflating reported performance.

---

## 7. Feature Leakage Findings

**No feature leakage detected.** All 55 features are static lexical measurements:

- No label-derived features (no `label`, `class`, `malicious`, `benign` columns)
- No dataset-origin features (no file paths, URLs-as-identifiers, source names)
- No hash-based features
- `url_count` counts URLs in script content — a legitimate behavioral indicator
- `detect_*_score` features are content-based language identification, not class labels

The model cannot be cheating by reading dataset metadata — it only sees raw script bytes.

---

## 8. Reproducibility Findings

**Status: PARTIAL**

| Aspect | Status |
|--------|--------|
| Training code available | ✅ `scripts/ml/train_script_candidate.py` |
| Deterministic split | ✅ Seed 20261006, stratified random |
| Deterministic extractor | ✅ Pure function of bytes |
| Fixed model grid | ✅ 3 configurations, no search |
| Exact metric reproduction | ❌ Not verified |

**Cannot verify exact metric reproduction** because:
1. Requires re-running the full pipeline on the 5.2 GB archive
2. Data leakage means reproduced metrics may differ from reported ones
3. The 1,042 cross-partition duplicates mean the test set is contaminated

The pipeline code is deterministic and auditable, but the reported test metrics cannot be independently confirmed as accurate given the leakage.

---

## 9. Independent Dataset Acquisition

### Attempted sources

| Source | Result | Reason |
|--------|--------|--------|
| `rr4433/Powershell_Malware_Detection_Dataset` (HF) | Partial | Downloaded 3 parquet shards (~44 MB). All contained benign samples (label=0). Malicious samples reside in ~1 GB shards that could not be downloaded (insufficient disk space). HF datasets-server requests consistently timed out. |
| `NickIBrody/powershell-code-corpus` (HF) | Not acquired | Network timeout on README request; dataset uses `text` field not `content` |
| GitHub (`Fa2y/Malicious-PowerShell-Dataset`) | Not acquired | GitHub not reachable (connection timeout) |
| MalwareBazaar | Not acquired | No API credentials available in secure environment |

### Independent corpus results

- Downloaded 3 parquet shards from rr4433: 6,841 total rows
- **5,595 rows (81.8%) overlap with training data** (exact SHA-256 match)
- **1,246 unique benign samples** non-overlapping with training
- **0 unique malicious samples** (all downloaded shards were benign; malicious shards too large)

This 81.8% overlap between rr4433 and the wwe123 training data indicates the two datasets are not independent — they likely share a common source or collection methodology.

---

## 10. Independent Evaluation Results

### Methodology

- Used existing `ScriptInferenceService` with the unmodified v0.1.0 model artifact
- Threshold: 0.4617879934803036 (unchanged from sidecar)
- 1,246 independent benign PowerShell scripts from rr4433 (non-overlapping with training)
- Static feature extraction only — no script execution
- Each sample's SHA-256 verified against training hashes to ensure independence

### Results

| Metric | Value | Target | Met? |
|--------|-------|--------|------|
| Independent benign samples tested | 1,246 | — | — |
| Independent malicious samples tested | 0 | ≥500 | ❌ |
| False Positives | 40 | — | — |
| True Negatives | 1,206 | — | — |
| **Independent FPR** | **3.21%** | ≤2% | ❌ |
| Independent Recall | N/A | ≥90% | ❌ (no malicious samples) |
| Independent Precision | N/A | ≥95% | ❌ (no malicious samples) |

**False Positive Rate (3.21%) exceeds the 2% readiness target.** On 1,246 genuinely independent benign PowerShell scripts, 40 were incorrectly flagged as suspicious.

### Per-sample results

Saved to: `experiments/exp-009-script-model/independent_audit/benign_inference_results.csv`

---

## 11. False Positive Analysis

40 benign scripts were incorrectly predicted as Suspicious (probability ≥ 0.4618). Common characteristics of FPs:

- Scripts with high entropy or long encoded strings
- Administrative scripts using `Invoke-WebRequest`, `DownloadString`, or `Start-Process`
- Scripts with Base64-encoded content (legitimate embedded resources)
- Scripts with registry or WMI access for system administration
- Scripts using compression/decoding patterns

These are typical false positives for a model trained to detect obfuscated malware — legitimate admin scripts share many surface features with malicious ones. The 3.21% FPR indicates the model is not yet precise enough for production use on benign scripts.

---

## 12. False Negative Analysis

**Cannot perform** — no independent malicious samples were acquired. Without malicious test samples, we cannot measure:
- Recall (true positive rate)
- False Negative Rate
- Which obfuscation techniques evade detection

This is a critical gap: we cannot verify that the model actually detects malicious PowerShell scripts on independent data.

---

## 13. Threshold Analysis

Current threshold: **0.4618** (Youden's J, selected on validation set)

- Threshold was **not** re-optimized against independent data (per audit rules)
- Independent FPR at this threshold: 3.21% (above 2% target)
- A higher threshold would reduce FPR but likely reduce recall further
- A lower threshold would increase recall but increase FPR

**Recommendation:** If activation is pursued, threshold tuning should be done on a separate validation partition with independent malicious samples. The current threshold is not validated on truly independent data.

---

## 14. Runtime and GUI Verification

| Check | Result |
|-------|--------|
| Model `is_active=false` | ✅ Verified |
| Inactive model does not issue verdicts | ✅ (deployment gate in `InferenceService`) |
| Heuristic script analysis still works | ✅ (`malguard/analyzers/script/features.py`) |
| SCRIPT routing isolated | ✅ (compatibility matrix: `script` → only `script` files) |
| APK routing unchanged | ✅ (no modifications) |
| PE routing unchanged | ✅ (no modifications) |
| ELF routing unchanged | ✅ (no modifications) |
| GUI displays experimental status | ✅ (amber banner in `analysis_detail.html`) |
| No model fallback | ✅ (script → script only, no universal fallback) |
| No script execution | ✅ (extractor verified static-only via AST) |

Regression tests: **186 passed, 0 failed** (compatibility matrix, capability routing, routing validation, inference service, script candidate, script analyzer, models, dashboard rendering, API dashboard integrity).

---

## 15. Security Verification

| Security control | Status |
|------------------|--------|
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

---

## 16. Activation Readiness Decision

**Outcome: NOT READY FOR ACTIVATION**

### Criteria evaluation

| Criterion | Target | Actual | Met? |
|-----------|--------|--------|------|
| Independent Recall | ≥ 90% | Cannot compute (no malicious samples) | ❌ |
| Independent FPR | ≤ 2% | 3.21% | ❌ |
| Independent Precision | ≥ 95% | Cannot compute (no malicious samples) | ❌ |
| No critical data leakage | — | 1,042 cross-partition duplicates | ❌ |
| Model loading/compatibility correct | ✅ | — | ✅ |
| Independent labels trustworthy | — | rr4433 overlaps 82% with training | ❌ |
| Independent corpus sufficiently large/diverse | ≥500 per class | 1,246 benign, 0 malicious | ❌ |
| FP/FN investigated | — | FP analyzed (40 cases) | Partial |
| Static-only guarantees intact | ✅ | — | ✅ |

### Decision rationale

The model **fails three of the five measurable readiness criteria**:

1. **Independent FPR (3.21%) exceeds the 2% target** — 40 of 1,246 independent benign scripts were incorrectly flagged.
2. **Independent Recall cannot be verified** — no independent malicious samples were acquired, so we cannot confirm the model detects any malicious PowerShell scripts.
3. **Critical data leakage found** — 1,042 exact duplicates span train/test partitions, meaning the reported test metrics (Recall 95.94%, FPR 1.69%) are optimistically biased.

**Classification: Outcome B (NEEDS IMPROVEMENT)** — the model shows promise (original validation metrics were strong) but cannot be activated until:
- Data leakage in the split is remediated (source-separated or group-aware splitting)
- An independent malicious corpus (≥500 samples) is acquired and validated
- Independent FPR is brought to ≤2% and Recall to ≥90%
- The 82% dataset overlap between rr4433 and wwe123 is understood and addressed

---

## 17. Remaining Limitations

| Limitation | Impact |
|------------|--------|
| No independent malicious samples | Cannot compute Recall, Precision, F1, ROC-AUC, MCC |
| 82% overlap between rr4433 and wwe123 | Independent corpus not truly independent |
| Disk space insufficient for ~1 GB malicious shards | Cannot acquire malicious samples from rr4433 |
| Network unreliable (HF datasets-server timeouts, GitHub unreachable) | Cannot download from alternative sources |
| Cross-partition duplicates in original split | Reported metrics are optimistically biased |
| Dataset license unspecified | Unclear if production use is permitted |
| PowerShell only | No coverage for Python, JavaScript, Batch, VBScript |

---

## 18. Recommended Next Steps

1. **Remediate data leakage:** Rebuild the training/test split using source-separated or group-aware partitioning to prevent exact duplicates across partitions.
2. **Acquire independent malicious corpus:** Obtain ≥500 malicious PowerShell scripts from MalwareBazaar (with API credentials from secure env), Triage, Hybrid Analysis, or other verified sources. Verify no overlap with training data via SHA-256.
3. **Acquire independent benign corpus:** Obtain ≥500 benign PowerShell scripts from official Microsoft repositories, documentation, or verified vendor sources.
4. **Re-evaluate:** Run inference on the independent corpus, compute Recall/FPR/Precision, and verify they meet targets (Recall ≥90%, FPR ≤2%, Precision ≥95%).
5. **Re-train if needed:** If leakage-remediated training shows degraded performance, consider a `script_candidate_v0.1.1` with corrected data handling.
6. **Resolve dataset license:** Confirm the wwe123 dataset license permits production use.
7. **Activate only after:** All readiness criteria are met on genuinely independent data.

---

## Audit Artifacts

All audit outputs are in `experiments/exp-009-script-model/independent_audit/`:

| File | Description |
|------|-------------|
| `model_hashes_before_after.json` | Model and sidecar SHA-256 hashes (before/after — unchanged) |
| `data_leakage_audit.json` | Training/test split leakage analysis |
| `feature_leakage_audit.json` | Feature schema leakage analysis |
| `reproducibility_results.json` | Reproducibility assessment |
| `independent_evaluation.json` | Independent evaluation methodology and results |
| `source_manifest.csv` | Manifest of independent samples attempted |
| `benign_inference_results.csv` | Per-sample inference results on 1,246 independent benign samples |
| `parquet_samples.pkl` | Pickled independent benign samples (content + metadata) |
| `training_hashes.pkl` | Training data SHA-256 hashes for overlap checking |

**No existing model artifacts, sidecars, thresholds, or routing rules were modified.**

**`is_active=false` is preserved — the model was NOT activated.**
