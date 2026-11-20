# Govdocs1 Feature-Order Repair — Final Validation Report

**Date:** 2026-11-12
**Mission:** Repair the confirmed feature-column ordering defect affecting the Govdocs1 macro-robustness experiment and the original `legacy_excel` pilot; retrain all affected experimental candidates in canonical schema order; run comprehensive pre-activation validation.
**Status of deliverables:** Experimental artifacts only. **No activation, no deployment, no production modification.**

---

## 1. Executive Summary

**Final decision: PASS — READY FOR INDEPENDENT REVIEW (experimental artifacts only; no activation authorized).**

| Criterion | Result |
|---|---|
| Root cause fixed | ✅ All training blocks built name-based in canonical order (`FEATURE_NAMES[:88]`, schema `21ea8c11811f05a1`); `sorted(keys)` never used |
| Regression tests | ✅ 8/8 pass (`regression_tests_final.txt`); suite fails on any feature-permutation mismatch |
| Dataset integrity / leakage | ✅ Splits pairwise disjoint; macro holdout fully excluded from training/splits/threshold; 0 duplicates; govdocs benign pools contain 0 CIC/Dike hashes; pools match original identities exactly (2909 excel / 7219 word) |
| Malicious-60 primary acceptance | ✅ **60/60 (100%) detected** on all 6 repaired excel variants (median score ≈ 0.99997) via the declared canonical inference path — vs **0/60** for both defective baselines (median 1.6e-05) |
| Benign-side regression | ✅ Recomputed fresh (not assumed); results are honest working-model numbers, materially different from the degenerate defective baseline (see §6) |
| Production integrity | ✅ Production snapshot `UNCHANGED`; exp-011 present/unchanged; all 11 original defective artifacts `UNTOUCHED`; `is_active=false` on all 9 repaired artifacts; nothing committed or pushed |

The retrained candidates are validated experimental artifacts suitable for independent human review. PASS does **not** authorize activation.

---

## 2. Root Cause and Fix

- **Defect (documented in `GOVDOCOS1_FINAL_PRE_ACTIVATION_VALIDATION_REPORT.md` / `GOVDOCS1_FINAL_PRE_ACTIVATION_VALIDATION_REPORT.md`):** training mixed two column orders — benign from fresh extraction in `sorted(keys)` order, malicious from the CIC npz in a different recorded order. 85/88 positions mismatched. Declared-order inference on real malicious files scored ≈ 0 → 0/60 detected.
- **npz impossibility:** `document_malware_features.npz` (70,973×88) stores **no feature-name array**; its recorded `feature_names_sha256` (`291de8f23b…`) matches no current canonical serialization; rows are value-permutations of current-extractor output, and the permutation is unrecoverable due to value ties (`npz_provenance.json`). Consequently malicious features were **re-extracted fresh, in canonical order, from the same hash-verified on-disk samples** (`npz_used: false` in every artifact).
- **Fix implementation:** `repair_lib.py` — `vec_canonical()` (explicit name-based assembly), `validate_feature_names()`, `validate_matrix_alignment()`, `concatenate_aligned()` (raises `FeatureOrderError` on any mixed permutation). Every training block passes through the alignment guard. Windows-spawn-safety: pipeline wrapped in `main()` under `if __name__ == "__main__"`.

## 3. Files Modified / Created

- `experiments/govdocs1_macro_robustness/repair_v2/` — `repair_lib.py`, `retrain_repair.py`, `test_feature_order_regression.py`, `verify_integrity.py`, `model/` (9 joblibs), `cache/`
- `experiments/govdocs1_macro_robustness/audit/feature_order_repair_2026-11-12/` — all evidence: `npz_provenance.json`, `regression_tests_interim.txt`, `regression_tests_final.txt`, `pre_repair_artifact_hashes.json`, `original_artifacts_sha256_before_repair.json`, `retraining_manifest.json`, `data_integrity.json`, `split_manifest_excel.csv`, `split_manifest_word.csv`, `extraction_failures.json`, `repair_results.json`, `production_integrity_check.json`, `retrain_run.log`
- Reports: this file + dated addendum to `GOVDOCS1_MACRO_ROBUSTNESS_AND_DATA_RECONCILIATION_REPORT.md`
- **No historical artifact, evidence, or report was modified or deleted.**

## 4. Candidates Retrained (9)

All: `is_active=false`, `experimental=true`, seed `20261112`, canonical schema `21ea8c11811f05a1`, `version 0.2.0-repair`, `npz_used=false`. SHA-256 of each artifact recorded in `retraining_manifest.json`.

| Artifact (suffix) | Config | Threshold | Test MCC | FPR | FNR | ROC-AUC |
|---|---|---|---|---|---|---|
| excel_pilot_repro_full | lightgbm | 0.9834 | 0.9861 | 0.0038 | 0.0110 | 0.99893 |
| excel_pilot_repro_no_activex | lightgbm | 0.9842 | 0.9845 | 0.0038 | 0.0128 | 0.99898 |
| excel_pilot_repro_no_macro_core | lightgbm | 0.9646 | 0.9845 | 0.0051 | 0.0110 | 0.99922 |
| excel_macro_benign_included | xgboost | 0.0341 | 0.9737 | 0.0101 | 0.0165 | 0.99917 |
| excel_no_activex_plus_macro_benign | xgboost | 0.0312 | 0.9768 | 0.0101 | 0.0128 | 0.99911 |
| excel_no_macro_core_plus_macro_benign | random_forest | 0.1488 | 0.9710 | 0.0215 | 0.0037 | 0.99913 |
| word_pilot_repro_full | random_forest | 0.2570 | 0.9984 | 0.0000 | 0.0009 | 0.99998 |
| word_pilot_repro_no_activex | random_forest | 0.2204 | 0.9984 | 0.0000 | 0.0009 | 0.99999 |
| word_pilot_repro_no_macro_core | xgboost | 0.3993 | 0.9968 | 0.0000 | 0.0019 | 0.99999 |

Hyperparameters, configs, split policy (SHA-ordered 70/15/15 group split), threshold methodology (validation-MCC over a 197-quantile grid), and class definitions are unchanged from the original experiment.

## 5. Malicious-Side Validation — PRIMARY ACCEPTANCE ✅

60 SHA-256-verified real malicious CFB `.xls` files (same identities as the previous validation; hashes verified against the CIC manifest), scored through the declared canonical inference path:

| Candidate | Flagged | Min | Median | P95 | Max |
|---|---|---|---|---|---|
| excel_pilot_repro_full | **60/60** | 0.9730 | 1.0000 | 1.0000 | 1.0000 |
| excel_pilot_repro_no_activex | **60/60** | 0.9730 | 1.0000 | 1.0000 | 1.0000 |
| excel_pilot_repro_no_macro_core | **60/60** | 0.9573 | 0.9995 | 1.0000 | 1.0000 |
| excel_macro_benign_included | **60/60** | 0.9730 | 0.99997 | 0.99999 | 0.99999 |
| excel_no_activex_plus_macro_benign | **60/60** | 0.9730 | 1.0000 | 1.0000 | 1.0000 |
| excel_no_macro_core_plus_macro_benign | **60/60** | 0.9573 | 0.9995 | 1.0000 | 1.0000 |

Defective baselines reproduced under the same declared-order path: `macro_benign_included` 0/60 (median 1.62e-05, threshold 0.99998); `pilot_legacy_excel` 0/60 (median 2.06e-05). **Genuine detection is restored.**

## 6. Benign-Side Regression (freshly recomputed — not assumed)

| Population | macro_benign_included | no_activex+mb | no_macro_core+mb | pilot_repro_full |
|---|---|---|---|---|
| VAL_A macro holdout (4,218) | 86 (2.04%) | 88 (2.09%) | 235 (5.57%) | 3,437 (81.5%) |
| VAL_B unresolved macro xls (839) | 95 (11.3%) | 130 (15.5%) | 160 (19.1%) | 692 (82.5%) |
| Macro-free probe (2,000) | 20 (1.00%) | 20 (1.00%) | 55 (2.75%) | 5 (0.25%) |

**Critical interpretation:** the original "0% FPR" was itself a symptom of the defect — the defective models emitted an essentially constant score (median 1.6e-05) for *every* benign macro file because the macro feature signal was destroyed by column misalignment (confirmed in `ablation_and_robustness_results.json`: `macro_benign_included` VAL_A max = 1.6e-05). The repaired numbers are the first honest measurements from working models:

- `macro_benign_included` variants: non-zero but modest macro-benign FPR (2.0–2.1% holdout, 1.0% macro-free probe). VAL_B (unresolved, suspicious-hit-bearing files) is the hardest population at 11.3–15.5% — expected for unresolved-label evidence.
- `pilot_repro` variants (macro-free training, by design) flag most macro-bearing benign files — consistent with their design intent and the reason the `macro_benign_included` variants exist.
- The 4,218-file macro holdout was never used for training or threshold selection (verified: 0 overlap, 0 in any split).

## 7. Threshold and Model Evaluation

Threshold methodology preserved (validation-MCC, 197-quantile grid, permitted validation data only). The previous "MCC 1.000" was measured under internally-consistent-but-misaligned training data and is not comparable; repaired test MCCs of 0.97–0.998 with FPR 0.38–2.15% are genuine measurements. LightGBM's earlier degenerate behavior (malicious ≈ 1.0, benign ≈ constant tiny value) no longer governs candidate selection — the repaired best-config selection is spread across lightgbm/xgboost/random_forest with sane thresholds (0.03–0.98).

## 8. Data Integrity / Leakage

- Split sizes (excel family): train 6,236 / validation 1,336 / test 1,337 — pairwise disjoint ✅ (word: 7,086/1,518/1,519 ✅)
- Macro holdout (4,218): 0 overlap with benign pool, macro-train pool, malicious pool, or any split ✅
- 0 duplicate SHAs within any pool; 0 CIC↔govdocs cross-corpus duplicates ✅
- Govdocs benign pools contain 0 CIC and 0 Dike hashes ✅
- Malicious pools exactly reproduce the original npz-derived identities: excel 2,909/2,909, word 7,219/7,219; **0 extraction failures across all 19,170 hash-verified extractions** ✅
- Macro benign population 6,218 (train 2,000 / holdout 4,218) matches the recorded macro-robustness populations exactly (source breakdown identical to `ablation_and_robustness_results.json`).
- **Documented discrepancy:** `GOVDOCS1_MACRO_ROBUSTNESS_AND_DATA_RECONCILIATION_REPORT.md` line 123 states all 549 CIC∩Dike hashes were "excluded from the malicious pools," but the original experiment's own pre-activation evidence records `dike_overlap_excluded_from_malicious_pool: 0` with pool 2,909, i.e. the CIC malicious pools retained Dike-overlapping hashes. This repair preserves the original selection exactly (no silent sample removal) and therefore retains those identities; the metric in `data_integrity.json` was renamed to `dike_overlap_shas_in_cic_malicious_pool` with an explanatory note. This discrepancy should be resolved by independent review, and cross-dataset claims must exclude that overlap.

## 9. Production Integrity ✅

- Production artifact snapshot: **UNCHANGED** (checked against pre-task baseline)
- exp-011: present, in production snapshot, unchanged
- All 11 original defective experiment artifacts: **UNTOUCHED** (SHA-256 vs pre-repair baseline)
- All 9 repaired artifacts: `is_active=false`, canonical order declared and verified
- No commit, no push, no activation, no deployment

## 10. Artifacts and Evidence Locations

- Repaired models: `experiments/govdocs1_macro_robustness/repair_v2/model/`
- Evidence: `experiments/govdocs1_macro_robustness/audit/feature_order_repair_2026-11-12/`
- Machine-readable summary: `repair_results.json`, `retraining_manifest.json`, `production_integrity_check.json`
- Defect history: `docs/reports/GOVDOCS1_FINAL_PRE_ACTIVATION_VALIDATION_REPORT.md` (unchanged)

**FINAL RULE honored: no activation, no deployment, no production modifications. This task ends with validated experimental artifacts and an auditable report only.**
