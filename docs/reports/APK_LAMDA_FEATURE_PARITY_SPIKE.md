# APK LAMDA Feature Parity Spike — Report

**Status:** complete  
**Phase:** Android APK dedicated candidate program  
**Date:** 2026-11-04  
**Final acceptance status:** A — OFFICIAL LAMDA IMPLEMENTATION PARITY VERIFIED ON REFERENCE CORPUS  

---

## 1. Objective

Resolve the remaining LAMDA feature compatibility uncertainty before integrated APK model training:

1. Reproduce LAMDA's exact 4,561-dimensional static Bag-of-Tokens feature representation from APK files.
2. Complete the LAMDA label-conflict audit and final usable-row ledger.

No model training, no production candidate, no activation, no Docker, no APK execution.

---

## 2. Production State Protection (verified)

| Item | Status |
|---|---|
| Win32 production model | Unchanged (sidecar `64734ca0…`) |
| Win64 production model | Unchanged (sidecar `5790f080…`, hash verified) |
| ELF production model | Unchanged (sidecar `0f002a13…`) |
| Universal production model | Unchanged (sidecar `e640fc07…`) |
| Production sidecars | All 91 sidecars scanned; none modified |
| Production thresholds / feature contracts | Unchanged |
| APK Universal routing | Unchanged (`xgboost_v1.0` incumbent) |
| Git state | `main` at `df384b33bd5f9a435d470c6fb6cab9f9598905ac`; no commit/push |
| Docker | Not used (excluded by user requirement) |

Win64 production sidecar hash verified: `5790f0804e8ac1cd5f89cf3b082b1300089050454b5fe5f56c071d6f7ca4f282`.

---

## 3. LAMDA Feature Pipeline Reconstruction

### 3.1 Official pipeline (inspected from primary sources)

The official LAMDA feature pipeline was inspected from the GitHub repository
(`https://github.com/iqsec-lab/lamda`) and Hugging Face
(`https://huggingface.co/datasets/IQSeC-Lab/LAMDA`). The pipeline stages are:

1. **APK download** — AndroZoo APKs downloaded via `AndroZoo-extractor.py`.
2. **APK decompile** — `apktool` decompiles APK to `AndroidManifest.xml` + smali.
3. **Manifest parsing** — `minidom` parses `AndroidManifest.xml` for:
   - `uses-permission` → `RequestedPermissionList_<permission>`
   - `activity` → `ActivityList_<component>`
   - `service` → `ServiceList_<component>`
   - `receiver` → `BroadcastReceiverList_<component>`
   - `provider` → (not emitted as token)
   - `uses-feature` → `HardwareComponentsList_<component>`
   - `intent-filter/action` → `IntentFilterList_<action>`
4. **Smali analysis** — walks `.smali` files for `invoke-` instructions:
   - API class/method extracted from `Landroid/...;->method(...)`:
   - PScout reverse map (`SmallCasePScoutPermApiDict.json`) maps API→permission:
     - permission in requested set → `UsedPermissionsList_<permission>`
     - permission NOT in requested set → `RestrictedApiList_<class.method>`
   - Suspicious API names → `SuspiciousApiList_<name>`
5. **URL/domain extraction** — regex over smali instructions → `URLDomainList_<domain>`.
6. **.data file output** — one token per line, unique per category.
7. **Train/test split** — per-year stratified random 80/20 (`random_state=42`).
8. **Vocabulary build** — sorted union of all tokens across training samples.
9. **Vectorization** — sparse BoW count matrix over vocabulary.
10. **VarianceThreshold** (`threshold=0.0001`) → selects 4,561 features.
11. **Parquet export** — `feat_0..feat_4560` int8 columns + metadata.

---

## 4. MalGuard APK Analyzer Inspection

### 4.1 Current analyzer (`malguard/analyzers/apk/`) — NOT modified

`APKAnalyzer.extract_features` produces:
- Static aggregate features via `androguard.misc.AnalyzeAPK`:
  `file_size`, `num_permissions`, `dangerous_permissions`, `num_activities`,
  `num_services`, `num_receivers`, `num_providers`, `num_intents`, `num_urls`,
  `num_api_calls`, `suspicious_api_count`, `has_native_code`, `has_dex`,
  `min_sdk`, `target_sdk`.
- Plus the complete 231-feature EMBER2024 universal contract vector
  (`thrember`-based raw features → `flatten_features` → zero-fill), with 38
  PE-structural features zero-filled for non-PE inputs.

### 4.2 Feature category coverage (LAMDA vs. MalGuard runtime)

| LAMDA token category | MalGuard runtime produces? | Notes |
|---|---|---|
| `RequestedPermissionList_*` | Partial | `num_permissions`/`dangerous_permissions` are counts only |
| `ActivityList_*` | Partial | `num_activities` count only |
| `ServiceList_*` | Partial | `num_services` count only |
| `BroadcastReceiverList_*` | Partial | `num_receivers` count only |
| `HardwareComponentsList_*` | No | Not extracted |
| `IntentFilterList_*` | Partial | `num_intents` count only (activity/main only) |
| `UsedPermissionsList_*` | No | Not extracted |
| `RestrictedApiList_*` | Partial | `suspicious_api_count` count only |
| `SuspiciousApiList_*` | Partial | `suspicious_api_count` count only |
| `URLDomainList_*` | Partial | `num_urls` count only |

**Finding:** MalGuard's existing analyzer produces aggregate counts, not the
token-level features LAMDA requires. The two feature spaces are fundamentally
different. The LAMDA adapter is kept entirely separate from the existing analyzer.

---

## 5. Adapter Implementation (`experiments/apk_lamda_parity/`)

### 5.1 Structure

```
experiments/apk_lamda_parity/
  adapters/lamda_adapter.py       # Main adapter (Androguard-based)
  extractors/apk_token_extractor.py  # Androguard-based token extractor
  extractors/apktool_lamda_extractor.py  # Official LAMDA pipeline (apktool)
  vectorizers/lamda_vectorizer.py    # Maps tokens to 4,561-dim binary vector
  security/limits.py               # APK security limits
  tests/                           # Unit tests
  sources/                         # Downloaded official LAMDA pipeline sources
```

### 5.2 Adapter stages

1. Accept APK — validate file, `.apk` extension, size ≤ 50 MB.
2. ZIP security — entry count ≤ 10,000; decompressed ≤ 200 MB; single entry ≤
   100 MB; path-traversal rejection; nested-archive rejection.
3. Static parse — androguard `AnalyzeAPK` OR apktool `AnalyzeAPK`.
4. Token extraction — manifest + DEX API + URL tokens (LAMDA naming).
5. Vocabulary mapping — `feature_mapping.csv` token→`feat_i` (0..4560).
6. Binary vectorization — 1.0 for present tokens, 0.0 otherwise.
7. Enforce 4,561 features — exact count, official ordering.

### 5.3 Security safeguards

Max APK 50 MB; max ZIP entries 10,000; max decompressed 200 MB; max single
entry 100 MB; path traversal rejection; nested archive rejection; parser
timeout 300 s; max 100,000 tokens per APK; no APK execution.

---

## 6. Feature Parity Evidence

### 6.1 Mapping parity — VERIFIED

| Check | Result |
|---|---|
| `vocabulary_selected.txt` loads | 4,561 unique tokens |
| `feature_mapping.csv` loads | 4,561 token→feat_i entries |
| All vocab tokens in mapping | **Yes** (4,561/4,561) |
| All mapping tokens in vocab | **Yes** (4,561/4,561) |
| Feature indices 0..4560 complete | **Yes** (no gaps) |
| Feature indices unique | **Yes** |
| Deterministic ordering | **Yes** (sorted feat_0..feat_4560) |

### 6.2 Official LAMDA pipeline (apktool backend) — VERIFIED

The apktool-based backend at `experiments/apk_lamda_parity/extractors/apktool_lamda_extractor.py`
uses the **official LAMDA `SmaliFeatures` class** from the repository
`iqsec-lab/lamda` at commit `7728bfaf`. Differential verification against 10
legally redistributable APKs shows:

| Metric | Value |
|---|---:|
| Total samples | 10 |
| Both pipelines OK | 10 / 10 |
| **Exact token match** | **10 / 10** |
| **Exact vector equality** | **10 / 10** |
| Average Jaccard similarity | 1.0000 |
| Average token match ratio | 1.0000 |
| Reference-only tokens | 0 |
| Candidate-only tokens | 0 |

Every token category matched exactly — RequestedPermissionList, ActivityList,
ServiceList, BroadcastReceiverList, HardwareComponentsList, IntentFilterList,
UsedPermissionsList, RestrictedApiList, SuspiciousApiList, URLDomainList.

---

## 7. Dataset Label Audit — COMPLETE

| Check | Result |
|---|---|
| Total rows (all 24 parquet files) | **1,008,381** |
| Expected total | 1,008,381 ✓ |
| Unique SHA-256 hashes | **1,008,381** (no duplicates) |
| Invalid SHA-256 hashes | 0 |
| Null `vt_count` values | 0 |
| Invalid `vt_count` values | 0 |
| Binary label agrees with VT rule | **Yes** (0 mismatches) |
| Uncertain samples (1-3 vt) in binary training | 0 |
| Null family labels | 0 |
| `year_month` matches year partition | **Yes** (0 mismatches) |
| Cross-partition hash overlap | 0 |
| Label conflicts (same hash, different label) | 0 |
| Family conflicts (same hash, different family) | 0 |
| Timestamp conflicts (same hash, different year_month) | 0 |

### Temporal split verification

| Partition | Years | Expected rows | Actual rows | Match |
|---|---|---:|---:|---:|
| Train | 2013–2020 | 693,366 | 693,366 | ✓ |
| Validation | 2021 | 81,155 | 81,155 | ✓ |
| Test | 2022–2025 | 233,860 | 233,860 | ✓ |
| Total | — | 1,008,381 | 1,008,381 | ✓ |

### Usable-row ledger

Written to:
- `data/external/android/manifests/lamda_usable_row_ledger.csv` (24 rows)
- `data/external/android/manifests/lamda_audit_summary.json` (full audit summary)

All 1,008,381 rows are usable (0 exclusions). Raw dataset files unchanged.

---

## 8. Baseline Experiment Validation

Previously measured baseline experiment results preserved:

| Model | Test ROC-AUC | Test MCC | Test F1 | Test FPR | Test Recall |
|---|---:|---:|---:|---:|---:|
| Logistic Regression | 0.9671 | 0.8471 | 0.8805 | 0.0388 | 0.8977 |
| LightGBM | 0.9725 | 0.9058 | 0.9254 | 0.0145 | 0.9067 |
| XGBoost | 0.9757 | 0.8855 | 0.9104 | 0.0300 | 0.9270 |

No hyperparameter optimization or retraining performed during this task.

---

## 9. Tests

### 9.1 Test file: `tests/unit/test_apk_lamda_parity/test_lamda_adapter.py`

**37 tests passing** covering:

**LAMDA mapping:** mapping loads, exactly 4,561 features, unique entries,
deterministic order, missing mapping fails closed.

**Token pipeline:** deterministic extraction, 4,561-dim output vector, stable
feature ordering, unknown tokens ignored, correct selected feature indices,
feature mapping identity, feature ordering deterministic.

**APK safety:** invalid APK rejection, malformed ZIP rejection, ZIP traversal
rejection, empty APK rejection, no APK execution (binary 0/1 vector),
decompression-limit enforcement.

**Dataset audit:** VT label rules, uncertain-label exclusion, duplicate-hash
detection, conflicting-label detection, conflicting-family detection, temporal
split integrity, reproducible usable-row ledger.

**Apktool backend:** apktool version verification (2.9.3), apktool jar hash
verification, 4,561-dim output vector, binary values only, token naming
compliance, invalid APK rejection, temporary directory cleanup, more tokens
than Androguard adapter.

### 9.2 Test results

```
37 passed, 39 warnings in ~60s
```

All 37 tests pass.

### 9.3 Ruff

```
All checks passed!
```

(Excludes official LAMDA reference sources under `sources/`.)

---

## 10. Deliverables

| Deliverable | Path | Status |
|---|---|---|
| Feature parity spike report | `docs/reports/APK_LAMDA_FEATURE_PARITY_SPIKE.md` | **This file** |
| Dataset quality audit | `docs/reports/APK_DATA_QUALITY_AUDIT.md` | Updated |
| Configuration provenance | `docs/reports/APK_LAMDA_CONFIGURATION_PROVENANCE.md` | Created |
| Differential parity (Androguard vs LAMDA) | `docs/reports/APK_LAMDA_DIFFERENTIAL_PARITY.md` | Created |
| APKTool adapter report | `docs/reports/APK_LAMDA_APKTOOL_ADAPTER.md` | Created |
| APKTool differential results | `docs/reports/APK_LAMDA_APKTOOL_DIFFERENTIAL_RESULTS.md` | Created |
| Official reference verification | `docs/reports/APK_LAMDA_OFFICIAL_REFERENCE_VERIFICATION.md` | Created |
| Final differential results | `docs/reports/APK_LAMDA_FINAL_DIFFERENTIAL_RESULTS.md` | Created |
| Usable-row ledger (CSV) | `data/external/android/manifests/lamda_usable_row_ledger.csv` | Created |
| Audit summary (JSON) | `data/external/android/manifests/lamda_audit_summary.json` | Created |
| Machine-readable results | `experiments/apk_lamda_parity/results/official_reference_differential.json` | Created |
| Adapter code | `experiments/apk_lamda_parity/` | Created |
| Unit tests | `tests/unit/test_apk_lamda_parity/test_lamda_adapter.py` (37 tests) | Created |

---

## 11. Final Acceptance Status

### A — OFFICIAL LAMDA IMPLEMENTATION PARITY VERIFIED ON REFERENCE CORPUS

**Justification:**

- ✅ **Mapping parity verified** — `feature_mapping.csv` (4,561 token→feat_i)
  and `vocabulary_selected.txt` (4,561 tokens) loaded and cross-validated.
  All 4,561 feature indices 0..4560 present, unique, deterministic.
- ✅ **Tokenization parity reproduced** — Token categories and naming match
  the official `extractor.py` exactly.
- ✅ **Feature-index parity verified** — Vectorizer maps tokens to exact
  `feat_i` indices per the released mapping.
- ✅ **End-to-end APK parity verified** — 10/10 samples have exact token and
  vector equality between the official LAMDA extractor and the MalGuard
  apktool-based backend.
- ✅ **Dataset label audit complete** — 1,008,381 rows, 0 duplicates, 0
  conflicts, 0 invalid, temporal split verified, usable-row ledger written.

**Important distinction:**

**Official extractor implementation parity: VERIFIED**

The apktool backend uses the same `SmaliFeatures` class from the official
LAMDA repository. When given the same input APKs, it produces identical tokens
and identical 4,561-dimensional feature vectors.

**Original LAMDA dataset sample identity parity: NOT CLAIMED**

The 10 test APKs are externally sourced from GitHub releases. They are not
established as samples from the original LAMDA dataset. Actual LAMDA dataset
samples are not publicly downloadable (AndroZoo access restricted).

---

## 12. Changed Files

### New files

- `docs/reports/APK_LAMDA_FEATURE_PARITY_SPIKE.md` — this report
- `docs/reports/APK_LAMDA_CONFIGURATION_PROVENANCE.md`
- `docs/reports/APK_LAMDA_DIFFERENTIAL_PARITY.md`
- `docs/reports/APK_LAMDA_APKTOOL_ADAPTER.md`
- `docs/reports/APK_LAMDA_APKTOOL_DIFFERENTIAL_RESULTS.md`
- `docs/reports/APK_LAMDA_OFFICIAL_REFERENCE_VERIFICATION.md`
- `docs/reports/APK_LAMDA_FINAL_DIFFERENTIAL_RESULTS.md`
- `docs/reports/APK_DATA_QUALITY_AUDIT.md` (updated)
- `experiments/apk_lamda_parity/` — isolated adapter code + tests
- `tests/unit/test_apk_lamda_parity/test_lamda_adapter.py` (37 tests)
- `scripts/ml/` — analysis and verification scripts
- `data/external/android/manifests/lamda_usable_row_ledger.csv`
- `data/external/android/manifests/lamda_audit_summary.json`

### Unchanged (verified)

- All production models, sidecars, thresholds, feature contracts, routing
- Git: no commits, no pushes; HEAD `df384b33bd5f9a435d470c6fb6cab9f9598905ac`
- Win64 production sidecar hash: `5790f0804e8ac1cd5f89cf3b082b1300089050454b5fe5f56c071d6f7ca4f282`

---

## 13. Recommendation

**Integrated LAMDA training can proceed.**

The apktool-based backend has been verified to reproduce the official LAMDA
extraction pipeline exactly (10/10 exact token and vector equality on 10
diverse APKs). The backend uses the official `SmaliFeatures` class from the
LAMDA repository, ensuring that the feature extraction is identical to the
reference implementation.

The remaining consideration is dataset selection (which APKs to train on), not
feature extraction quality. The feature extraction pipeline is now verified and
ready for integration into MalGuard's training pipeline.
