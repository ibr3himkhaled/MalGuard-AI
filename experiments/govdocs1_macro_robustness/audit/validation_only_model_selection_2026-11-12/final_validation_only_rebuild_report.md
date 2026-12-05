# Final Report — Validation-Only Model Selection Rebuild (repair_v3)

**Date:** 2026-11-12
**Repair directory:** `experiments/govdocs1_macro_robustness/repair_v3_validation_selected_2026-11-12/`
**Evidence directory:** `experiments/govdocs1_macro_robustness/audit/validation_only_model_selection_2026-11-12/`
**Prior directories were confirmed non-existent before the run; neither overwrote any historical artifact.**

---

## FINAL DECISION: **PASS — VALIDATION-ONLY MODEL SELECTION REPAIRED**

All acceptance criteria are met (§7). No activation, no deployment, no production modification, no test-driven selection, no retroactive blind-evaluation claims.

---

## 1. Root cause and correction

- **Root cause:** `repair_v2/retrain_repair.py:451–459` selected each variant's best configuration (1 of 3 fixed configs) using **test-set** MCC/ROC-AUC (`met = _binary_metrics(y[te], …); score = (met["mcc"], …)`), instead of validation MCC. A secondary deviation: a local 197-quantile `_select_threshold` instead of the original `malguard.ml.training.binary_metrics.select_threshold`.
- **Correction:** the original functions are used directly (`fit_one`, `balanced_weights`, `CANDIDATE_CONFIGS`, `select_threshold` with `objective=validation MCC, name="mcc"`, `binary_metrics`), and selection is routed through `validation_only_selection_impl.select_best_config`, which reproduces `cic_trap4phish_train.py:326` exactly (`best = max(results, key=(val_mcc, val_f1))`) and raises **`TestMetricLeakError`** if any candidate result carries a test-metric key. See `original_methodology_comparison.md`.

## 2. Selection methodology — original vs repaired

| Aspect | Original | repair_v2 (defective) | repair_v3 |
|---|---|---|---|
| Config selection | validation MCC, ties by validation F1 | **test** MCC, ties by test ROC-AUC | validation MCC, ties by validation F1 (guarded) |
| Threshold | validation-MCC optimum via `select_threshold` | validation, but 197-quantile grid | validation-MCC optimum via original `select_threshold` |
| Test access | only after selection | computed inside the selection loop | Stage C only, after all 9 artifacts frozen |
| Seed | fixed per experiment | 20261112 | 20261112 (unchanged) |

## 3. The 27 configuration evaluations (validation-only)

Full tables: `configuration_comparison_excel.json`, `configuration_comparison_word.json` (per-config validation MCC/F1/precision/recall, threshold, seed, selected flag). Selected winners:

| Variant | Selected config | Val MCC | Val F1 | Threshold |
|---|---|---:|---:|---:|
| excel_pilot_repro_full | random_forest_binary | 0.9877 | 0.9928 | 0.4757 |
| excel_pilot_repro_no_activex | random_forest_binary | 0.9877 | 0.9928 | 0.4414 |
| excel_pilot_repro_no_macro_core | random_forest_binary | 0.9877 | 0.9928 | 0.4772 |
| excel_macro_benign_included | lightgbm_binary | 0.9846 | 0.9910 | 0.0053 |
| excel_no_activex_plus_macro_benign | lightgbm_binary | 0.9846 | 0.9910 | 0.0057 |
| excel_no_macro_core_plus_macro_benign | random_forest_binary | 0.9831 | 0.9901 | 0.1838 |
| word_pilot_repro_full | xgboost_binary | 1.0000 | 1.0000 | 0.9131 |
| word_pilot_repro_no_activex | xgboost_binary | 1.0000 | 1.0000 | 0.9106 |
| word_pilot_repro_no_macro_core | xgboost_binary | 1.0000 | 1.0000 | 0.8240 |

## 4. Threshold-selection evidence

`threshold_selection_evidence.json`: every threshold selected on the excel/word **validation split only** via the original `select_threshold` (midpoint-of-scores grid, ≤999 candidates, objective = MCC, `selected_on="validation"`). Candidates considered recorded per variant. No test data touched.

## 5. Feature ordering and regression tests

Canonical schema `21ea8c11811f05a1`, `FEATURE_NAMES[:88]`; `repair_lib` helpers reused (`concatenate_aligned` guard at training; name-based remap at inference). Full variants = exact canonical 88; ablated = exact canonical subsequences (87/77). **9/9 regression tests pass** (`regression_tests_final.txt`): 8 adapted feature-order tests + the new `test_selection_refuses_test_metrics_and_follows_validation_order` (test-metric keys → `TestMetricLeakError`; selection follows validation ordering; ties follow validation F1).

## 6. Dataset and split integrity

`dataset_integrity.json` / `split_integrity.json`: splits read from the authoritative manifests, not regenerated — excel 6236/1336/1337, word 7086/1518/1519, all counts match, all pair-wise disjoint. Excel test = 547 malicious / 790 benign; word test = 1071 malicious / 448 benign (verified from manifests). Macro holdout (4218) untouched and excluded from training/thresholds. **CIC∩Dike overlap discrepancy preserved and visible:** 413 unique hashes, 394 retained in pools, **0 excluded** (the historical "549 excluded" claim is false); no sample removed, replaced, or relabeled.

## 7. Final test metrics — `Validation-Selected Model — Previously Observed Test Evaluation`

The test split was previously inspected (config selection in repair_v2), so this is **not** a blind holdout; results are descriptive post-rebuild evaluations of frozen artifacts.

| Candidate | Config | Test MCC | FPR | FNR | Detection (mal) |
|---|---|---:|---:|---:|---:|
| excel_pilot_repro_full | random_forest | 0.9799 | 1.01% | 0.91% | 542/547 |
| excel_pilot_repro_no_activex | random_forest | 0.9815 | 1.01% | 0.73% | 543/547 |
| excel_pilot_repro_no_macro_core | random_forest | 0.9799 | 1.01% | 0.91% | 542/547 |
| excel_macro_benign_included | lightgbm | 0.9692 | 1.65% | 1.28% | 540/547 |
| excel_no_activex_plus_macro_benign | lightgbm | 0.9739 | 1.65% | 0.73% | 543/547 |
| excel_no_macro_core_plus_macro_benign | random_forest | 0.9693 | 2.03% | 0.73% | 543/547 |
| word_pilot_repro_full | xgboost | 0.9984 | 0.00% | 0.09% | 1070/1071 |
| word_pilot_repro_no_activex | xgboost | 0.9984 | 0.00% | 0.09% | 1070/1071 |
| word_pilot_repro_no_macro_core | xgboost | 0.9968 | 0.00% | 0.19% | 1069/1071 |

Full metrics (TP/FP/TN/FN, precision/recall/F1/ROC-AUC/accuracy, confusion matrices) in `excel_final_test_metrics.json` / `word_final_test_metrics.json`.

## 8. Comparison with historical results

`previous_results_comparison.json`. **7 of 9 variants changed configuration** under validation-only selection — direct evidence of how much the test-MCC-max rule was steering: for 7/9 variants the validation winner differed from the test winner. Test MCCs of the validation-selected models are slightly lower than the historical figures for the excel variants (e.g., pilot_repro_full 0.9799 vs historical 0.9861), as expected: repair_v2's numbers were a max-of-3-on-test. Word results are essentially identical (0.9984/0.9984/0.9968 vs 0.9984/0.9984/0.9968). Labels used throughout:

- Historical: **`Historically Test-Selected Results — Selection-Contaminated`**
- New: **`Validation-Selected Model — Previously Observed Test Evaluation`**

This is not presented as an unbiased head-to-head benchmark.

## 9. Production integrity

`production_integrity_check.json`: verified before Stage A and re-verified after Stage C —

- Production snapshot: **UNCHANGED** (before/after identical); exp-011 present.
- 11 original defective artifacts + 9 repair_v2 artifacts: **UNTOUCHED** (checksums match `pre_repair_artifact_hashes.json` and `retraining_manifest.json`).
- All 9 repair_v3 artifacts: `is_active=false`, `experimental=true`, post-Stage-C checksums match the Stage-B freeze checksums exactly (no post-test modification).
- No activation, deployment, commits, or pushes. No stop condition triggered.

## 10. Deliverables

19 files in the evidence directory: `validation_only_selection_implementation.py` is stored as `validation_only_selection_impl.py` in the repair directory (canonical implementation; both paths referenced), plus `original_methodology_comparison.md`, `configuration_comparison_excel.json`, `configuration_comparison_word.json`, `selected_configurations.json`, `validation_metrics.json`, `threshold_selection_evidence.json`, `canonical_feature_schema_validation.json`, `regression_tests_final.txt`, `dataset_integrity.json`, `split_integrity.json`, `training_manifest.json`, `model_checksums.json`, `excel_final_test_metrics.json`, `word_final_test_metrics.json`, `previous_results_comparison.json`, `production_integrity_check.json`, `audit_execution.log`, and this report. Models + manifests + implementation + regression suite live in `repair_v3_validation_selected_2026-11-12/` (`model/`, `rebuild_v3.py`, `validation_only_selection_impl.py`, `test_validation_selection_regression.py`).

## 11. Honest limitations

1. **Test exposure not erased:** the excel/word test splits were previously inspected; repair_v3's test figures are `Previously Observed Test Evaluation`, not blind.
2. **CIC∩Dike overlap retained:** 394 overlapping identities remain in the pools by design; cross-corpus generalization claims remain limited.
3. **A genuinely independent external holdout remains a separate future requirement.**

**FINAL RULE honored: methodological correctness, not test-MCC maximization — the validation-selected models were frozen before any test data was accessed, and no result was fed back.**
