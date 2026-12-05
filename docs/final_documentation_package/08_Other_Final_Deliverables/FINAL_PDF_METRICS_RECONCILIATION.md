# Final PDF Metrics Reconciliation — Dedicated PDF Pipeline

**Date:** 2026-11-13
**Scope:** Read-only recomputation of the selected production candidate's metrics from saved evidence. **No retraining, no threshold tuning, no model changes.**

**Method (documented recomputation):** no per-row prediction file was saved by the training script, so metrics were **recomputed by running inference with the existing candidate artifact** `experiments/pdf_pipeline_2026-11-13/training/cand_lgb_leaves127_n800.joblib` (the artifact byte-identical to production `models/pdf_malware_candidate_v0.3.0.joblib`, SHA `b628f7aa…52f` provenance) over the stored feature matrices and labels in `dataset/pdf_integrated_dataset.npz`, at the **frozen threshold 0.03**. The frozen threshold was never re-selected, re-tuned, or compared against alternatives here. Per-row probabilities are archived at `audit/recomputed_probabilities.npz`; the test source mask at `audit/test_source_mask.npy`; source-specific results at `audit/recomputed_source_metrics.json`.

Every recomputed figure matches the values recorded in the production sidecar and `training_summary.json` to all displayed digits — the recorded metrics were accurate; only terminology and derived figures (FPR/FNR/specificity, previously unreported) are new here.

Definitions used: `FPR = FP/(FP+TN)`, `FNR = FN/(FN+TP)`, `Specificity = TN/(TN+FP)`. Benign = negative (0), malicious = positive (1). Confusion matrices computed from raw predictions and labels with `labels=[0,1]`, never from rounded percentages.

---

## 1. Validation split (selection evidence only, never a performance claim)

Threshold 0.03 was **selected on validation only** (MCC objective). Recorded and now exactly reproduced:

n = 8,853 (4,499 benign / 4,354 malicious)

| Actual \ Predicted | Benign | Malicious |
|---|---:|---:|
| **Benign** | TN 4,436 | FP 63 |
| **Malicious** | FN 78 | TP 4,276 |

Accuracy 0.984073 · Precision 0.985481 · Recall/TPR 0.982085 · Specificity/TNR 0.986000 · F1 0.983780 · **MCC 0.968142** · ROC-AUC 0.997217 · PR-AUC 0.997759 · FPR 0.014003 · FNR 0.017915

## 2. Test split (untouched until this evaluation; production decision metrics)

n = 8,957 (4,500 benign / 4,457 malicious), threshold 0.03

| Actual \ Predicted | Benign | Malicious |
|---|---:|---:|
| **Benign** | TN 4,387 | FP 113 |
| **Malicious** | FN 173 | TP 4,284 |

| Metric | Value |
|---|---:|
| Accuracy | 0.968070 |
| Precision | 0.974301 |
| Recall / TPR | 0.961185 |
| Specificity / TNR | 0.974889 |
| F1 | 0.967698 |
| MCC | 0.936218 |
| ROC-AUC | 0.993825 |
| PR-AUC | 0.994788 |
| **FPR** | **0.025111** (113 / 4,500) |
| **FNR** | **0.038815** (173 / 4,457) |

### 2.1 Test, EMBER2024 source only

n = 6,000 (3,000 / 3,000), threshold 0.03

| Actual \ Predicted | Benign | Malicious |
|---|---:|---:|
| **Benign** | TN 2,898 | FP 102 |
| **Malicious** | FN 150 | TP 2,850 |

Accuracy 0.958000 · Precision 0.965447 · Recall 0.950000 · Specificity 0.966000 · F1 0.957661 · **MCC 0.916117** · ROC-AUC 0.990389 · PR-AUC 0.991958 · **FPR 0.034000** · **FNR 0.050000**

### 2.2 Test, CIC-Trap4Phish 2025 source only

n = 2,957 (1,500 benign / 1,457 malicious), threshold 0.03

| Actual \ Predicted | Benign | Malicious |
|---|---:|---:|
| **Benign** | TN 1,489 | FP 11 |
| **Malicious** | FN 23 | TP 1,434 |

Accuracy 0.988502 · Precision 0.992388 · Recall 0.984214 · Specificity 0.992667 · F1 0.988284 · **MCC 0.977028** · ROC-AUC 0.998135 · PR-AUC 0.998456 · **FPR 0.007333** · **FNR 0.015786**

⚠ Label caveat (unchanged): CIC labels are benchmark/directory-derived, and its benign/malicious directories have different duplication structure (see dataset reconciliation); this figure is a benchmark-split result, not real-world performance.

## 3. EMBER Temporal Holdout (evaluation only) — corrected terminology

**This group is EMBER2024 `*_test.jsonl` weeks 7–12 — a temporal holdout from the same dataset source as training, held out in time. It is not an independently sourced external dataset, and it must not be cited as independent cross-dataset generalization evidence.** The former name `external_holdout` is a storage/manifest key only; all human-facing text now uses **EMBER Temporal Holdout (Evaluation Only)**.

Counts verified against `y_external_holdout`: n = 6,000 (3,000 benign + 3,000 malicious) ✓, threshold 0.03:

| Actual \ Predicted | Benign | Malicious |
|---|---:|---:|
| **Benign** | TN 2,882 | FP 118 |
| **Malicious** | FN 187 | TP 2,813 |

| Metric | Value |
|---|---:|
| Accuracy | 0.949167 |
| Precision | 0.959741 |
| Recall / TPR | 0.937667 |
| Specificity / TNR | 0.960667 |
| F1 | 0.948575 |
| MCC | 0.898571 |
| ROC-AUC | 0.978702 |
| PR-AUC | 0.982229 |
| **FPR** | **0.039333** (118 / 3,000) |
| **FNR** | **0.062333** (187 / 3,000) |

## 4. Universal baseline comparison (read-only)

The production universal model `models/xgboost_v1.0.joblib` (unchanged, SHA `a763c06f…c7ab8`) was scored **read-only** on the same untouched test split; the confusion matrices below are recomputed from its actual probabilities (ROC-AUC 0.977391, matching the recorded baseline):

### 4.1 At the historical recorded threshold 0.46

| Actual \ Predicted | Benign | Malicious |
|---|---:|---:|
| **Benign** | TN 4,281 | FP 219 |
| **Malicious** | FN 363 | TP 4,094 |

Accuracy 0.935023 · Precision 0.949223 · Recall 0.918555 · Specificity 0.951333 · F1 0.933637 · **MCC 0.870473** · **FPR 0.048667** · **FNR 0.081445**

### 4.2 At the actual previous serving boundary 0.50

| Actual \ Predicted | Benign | Malicious |
|---|---:|---:|
| **Benign** | TN 4,334 | FP 166 |
| **Malicious** | FN 439 | TP 4,018 |

Accuracy 0.932455 · Precision 0.960325 · Recall 0.901503 · Specificity 0.963111 · F1 0.929985 · **MCC 0.866480** · **FPR 0.036889** · **FNR 0.098497**

Universal's serving behavior is unchanged by this mission: its sidecar threshold remains recorded-only, and its actual PE boundary remains sklearn 0.5. The two baseline rows are historical evidence only.

## 5. Threshold provenance statement

- The PDF model's production threshold is **0.03**, frozen at selection time on the **validation split only**; it was applied unmodified to the test split and the temporal holdout here.
- The Universal model's thresholds (0.46 recorded / 0.50 served) are **baseline-context figures** from the pre-PDF-pipeline era and are not used by the PDF model.
- No metric above was derived from rounded percentages; all come from raw predictions vs stored labels.

## 6. Unresolved discrepancies

None. Every recomputed figure matches the previously recorded evidence exactly; the only corrections this audit makes are terminology and the addition of FPR/FNR/specificity figures, plus the source-attribution corrections in the dataset reconciliation report.
