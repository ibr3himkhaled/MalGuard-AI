# APK LAMDA Configuration Provenance Report

**Status:** complete  
**Date:** 2026-11-04  
**Phase:** Android APK dedicated candidate program — LAMDA feature parity spike  

---

## 1. Objective

Verify that the selected Parquet dataset, vocabulary, and feature mapping all belong
to the exact same LAMDA configuration before proceeding to differential token/vector
verification.

---

## 2. Artifacts Inspected

All artifacts downloaded from the official LAMDA sources:

| Artifact | Repository Path | Source | SHA-256 | Size | Tokens/Rows |
|---|---|---|---|---|---|
| Parquet dataset (Baseline) | `Baseline/<year>/<year>_train.parquet` | HF `IQSeC-Lab/LAMDA` | varies per file | 4.5–18 MB | 4,561 feature columns |
| `vocabulary_selected.txt` | `NPZ_Version/npz_Baseline/vocabulary_selected.txt` | HF `IQSeC-Lab/LAMDA` | `9a137b1e…` | 242,006 bytes | 4,561 tokens |
| `vocabulary.txt` | `NPZ_Version/npz_Baseline/vocabulary.txt` | HF `IQSeC-Lab/LAMDA` | `58e9ed04…` | 604,741,303 bytes | 9,690,481 tokens |
| `feature_mapping.csv` | `Baseline/feature_mapping.csv` | HF `IQSeC-Lab/LAMDA` | `2b981d25…` | 286,531 bytes | 4,561 rows |
| `feature_mapping_var0001.csv` | `var_thresh_0.0001/feature_mapping.csv` | HF `IQSeC-Lab/LAMDA` | `719a7701…` | 1,668,058 bytes | 25,460 rows |
| `feature_mapping_var001.csv` | `var_thresh_0.01/feature_mapping.csv` | HF `IQSeC-Lab/LAMDA` | `5d1a5e63…` | 57,873 bytes | 925 rows |
| `SmallCasePScoutPermApiDict.json` | `code/dataset_preparation/drebin-feature-extractor/PScount/` | GitHub `iqsec-lab/lamda` | varies | 3,615,217 bytes | 12,488 API→perm entries |

Local copies stored under:
- `E:/Malguard_External/android/lamda_baseline/` (Parquet dataset)
- `D:/MalGuard/experiments/apk_lamda_parity/sources/` (all mapping/vocabulary artifacts)

---

## 3. Configuration Verification

### 3.1 LAMDA Configurations

The LAMDA repository distributes three VarianceThreshold configurations:

| Config | VarianceThreshold | Feature Count | Use |
|---|---|---|---|
| `Baseline` | 0.001 | 4,561 | Primary shipped config |
| `var_thresh_0.0001` | 0.0001 | 25,460 | Less aggressive selection |
| `var_thresh_0.01` | 0.01 | 925 | More aggressive selection |

### 3.2 Cross-Validation Results

| Check | Result |
|---|---|
| Parquet feature columns | 4,561 (`feat_0..feat_4560`) |
| Baseline mapping rows | 4,561 |
| Var0.0001 mapping rows | 25,460 |
| Var0.01 mapping rows | 925 |
| Vocabulary_selected tokens | 4,561 |
| Vocab tokens in Baseline mapping | 4,561 / 4,561 ✓ |
| Baseline mapping unique indices | 4,561 (0..4560 complete) ✓ |
| Mapping index gaps | None ✓ |
| Mapping index duplicates | None ✓ |

### 3.3 Provenance Conclusion

**All five artifacts refer to the same LAMDA Baseline configuration:**

1. ✅ Downloaded Parquet dataset: Baseline config, 4,561 feature columns
2. ✅ Selected vocabulary: `vocabulary_selected.txt`, 4,561 tokens, matches Baseline mapping
3. ✅ `feature_mapping.csv`: 4,561 token→`feat_i` entries, indices 0..4560 complete
4. ✅ Adapter's loaded mapping: identical to Baseline `feature_mapping.csv`
5. ✅ Baseline experiment's feature mapping: same 4,561-entry mapping

**No configuration mismatch exists.** All artifacts are consistent with the LAMDA
`Baseline` configuration (VarianceThreshold 0.001, 4,561 selected features).

The `var_thresh_0.0001` (25,460 features) and `var_thresh_0.01` (925 features)
configurations are distinctly different and were correctly not selected.

---

## 4. Missing Preprocessing State

| Item | Available | Notes |
|---|---|---|
| `vocabulary_selected.txt` (post-selection tokens) | **Yes** | Downloaded from HF |
| `vocabulary.txt` (full pre-selection vocabulary) | **Yes** | Downloaded from HF |
| `feature_mapping.csv` (token→feat_i) | **Yes** | Downloaded from HF |
| `VarianceThreshold` selector object (`variance_selector.joblib`) | **No** | Not distributed on HF or GitHub |
| Training corpus for VarianceThreshold fit | **No** | Not distributed; only post-selection vocabulary shipped |
| PScout mapping JSON | **Yes** | Downloaded from GitHub |
| Original `.data` files (per-APK token output) | **No** | Not distributed on HF or GitHub |

The `VarianceThreshold` selector does not need to be reapplied at inference time —
the post-selection vocabulary (`vocabulary_selected.txt`) is the authoritative
artifact. Feature indices are fixed by `feature_mapping.csv`.

---

## 5. Files Created/Modified

- `scripts/ml/lamda_config_provenance.py` — configuration verification script
- `docs/reports/APK_LAMDA_CONFIGURATION_PROVENANCE.md` — this report

No production files modified. No Git commits or pushes.
