# Original vs Repaired Model-Selection Methodology — repair_v3

**Date:** 2026-11-12
**Scope:** Exact comparison of the configuration-selection methodology between the original experiment, the defective repair (`repair_v2`), and this validation-only rebuild (`repair_v3`).

---

## 1. Root cause and correction

- **Original experiment** (`scripts/ml/cic_trap4phish_train.py`): *"stage 4 select on VALIDATION MCC; threshold = validation-MCC optimum"* (module docstring, line 18). Config selection at line 326: `best = max(results, key=lambda r: (r["val_metrics"].get("mcc", -1), r["val_metrics"].get("f1", 0)))` — validation MCC, ties by validation F1. Test metrics are computed only after selection (line 333).
- **Defect (repair_v2)** (`retrain_repair.py:451–459`): per variant, after validation threshold selection, the pipeline computed `met = _binary_metrics(y[te], model.predict_proba(Xk[te])[:, 1], thr)` and selected the config with `score = (met["mcc"], met["roc_auc"] or 0)` — **test-set MCC drove the config choice**, violating the preserved-methodology requirement. Documented in `audit/final_heldout_malicious_validation_550_2026-11-12/test_selection_bias_audit.json` (classification C).
- **Secondary deviation:** `retrain_repair.py:136–142` used a local `_select_threshold` with a 197-quantile grid instead of the original `malguard.ml.training.binary_metrics.select_threshold`.
- **Correction (repair_v3):** the original functions are used directly, and selection is routed through `validation_only_selection_impl.select_best_config`, which structurally refuses any result containing test-metric keys (`TestMetricLeakError`).

## 2. Faithful reproduction of the original sequence (per config)

| Step | Original (`cic_trap4phish_train.py`) | repair_v3 implementation |
|---|---|---|
| Fit | `fit_one(cfg, X_tr, y_tr, w_tr, X_val, y_val, seed)` (line 314) | same function, same call signature, seed 20261112 |
| Validation probabilities | `model.predict_proba(X_val)[:, 1]` (line 315) | same (`evaluate_config_on_validation`) |
| Threshold | `select_threshold(y_val, val_prob, objective=…mcc, name="mcc")` (lines 316–320) | identical call via the original `malguard.ml.training.binary_metrics.select_threshold` |
| Validation metrics | `asdict(binary_metrics(y_val, val_prob, threshold=thr))` (line 323) | identical |
| Selection | `best = max(results, key=(val_mcc, val_f1))` (line 326) | identical ordering inside `select_best_config` (guarded) |
| Test read | only after selection (lines 330–333) | deferred to Stage C, run only after all 9 artifacts are frozen |

Unchanged invariants: 3 fixed configs (`CANDIDATE_CONFIGS`: xgboost_binary, lightgbm_binary, random_forest_binary), seed 20261112, SHA-256 split assignments (excel 6236/1336/1337; word 7086/1518/1519), feature ablations and class definitions, macro-holdout exclusion, canonical schema `21ea8c11811f05a1` (`FEATURE_NAMES[:88]`), and the CIC∩Dike overlap accounting (394 retained / 0 excluded — preserved, not silently changed).

## 3. Structural safeguards in repair_v3

1. **Selection guard:** `select_best_config` raises `TestMetricLeakError` if any candidate result contains a key in `{test_metrics, test, test_mcc, test_f1, test_roc_auc, test_prob, y_test, test_pred, test_threshold_metrics}`. Regression-tested (`test_selection_refuses_test_metrics_and_follows_validation_order`).
2. **Stage separation:** Stage A (train + validate + select) never loads test labels; Stage B freezes artifacts (`is_active=False`, `experimental=True`) and records checksums; Stage C loads frozen artifacts from disk and evaluates the test splits, with results never fed back.
3. **Threshold evidence:** every threshold is recorded with its `ThresholdChoice` metadata (`selected_on="validation"`, objective MCC, candidates considered).

## 4. Prohibited implementation — never executed in repair_v3

```python
# REPAIR_V2 DEFECT (retrain_repair.py:456-457) — MUST NEVER RUN AGAIN:
met = _binary_metrics(y[te], model.predict_proba(Xk[te])[:, 1], thr)
score = (met["mcc"], met["roc_auc"] or 0)
```

No code path in `repair_v3_validation_selected_2026-11-12/` computes `_binary_metrics(y[te], …)` before `select_best_config`; Stage C metrics are computed on frozen artifacts and are consumed only for reporting (`previous_results_comparison.json`, `*_final_test_metrics.json`).

## 5. Labeling convention

- Historical repair_v2 test metrics: **`Historically Test-Selected Results — Selection-Contaminated`**.
- repair_v3 test metrics: **`Validation-Selected Model — Previously Observed Test Evaluation`** — the test split was previously inspected (config selection in repair_v2), so this is **not** a blind or external holdout; a genuinely independent external evaluation remains a separate future requirement.

## 6. Outcome

See `selected_configurations.json`, `configuration_comparison_{excel,word}.json`, and `final_validation_only_rebuild_report.md` for the 27 per-config validation results and the nine validation-selected winners.
