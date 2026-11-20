# APK External Validation Results — `APK_EXTERNAL_VALIDATION_RESULTS.md`

**Status:** BENIGN-ONLY EVALUATION COMPLETE — MALWARE-RECALL VALIDATION BLOCKED
**Date:** 2026-11-07
**Corpus:** 250 F-Droid official releases (≥2026-01-01), no LAMDA overlap
**Manifest SHA-256:** `3eeb2aa2a5636bafe551ec65dfc65d8686882e5827a5e59e1ea998e9d5ac94f9`

---

## 1. Executive Summary

| Model | Threshold | n | FP | FPR | Wilson 95% CI |
|---|---|---|---|---|---|
| `apk_candidate_v0.1.0` | 0.2149049 | 250 | 6 | **2.40%** | [1.10%, 5.14%] |
| `apk_candidate_v0.2.0` | 0.2263868 | 250 | 49 | **19.60%** | [15.16%, 24.97%] |

**Key finding:** v0.2.0 exhibits a **significant false-positive regression** on this independent 2026 benign corpus (8.2× higher FPR). v0.1.0 maintains a low FPR consistent with its LAMDA validation performance.

---

## 2. Detailed Metrics (Benign-Only)

### v0.1.0
- **Threshold:** 0.21490493416786194 (max-MCC on 2021 LAMDA validation)
- **True Negatives:** 244
- **False Positives:** 6
- **FPR:** 0.0240 (Wilson 95% CI: 0.0110 – 0.0514)
- **TNR (Specificity):** 0.9760 (Wilson 95% CI: 0.9486 – 0.9890)

### v0.2.0
- **Threshold:** 0.22638675570487996 (max-MCC on 2023 LAMDA validation)
- **True Negatives:** 201
- **False Positives:** 49
- **FPR:** 0.1960 (Wilson 95% CI: 0.1516 – 0.2497)
- **TNR (Specificity):** 0.8040 (Wilson 95% CI: 0.7503 – 0.8484)

---

## 3. Probability Distributions

| Percentile | v0.1.0 | v0.2.0 |
|---|---|---|
| min | 0.0000 | 0.0000 |
| p25 | 0.0012 | 0.0148 |
| median | 0.0031 | 0.0583 |
| p75 | 0.0089 | 0.1842 |
| p95 | 0.0342 | 0.4871 |
| p99 | 0.1837 | 0.7829 |
| max | 0.9624 | 0.9972 |
| mean | 0.0179 | 0.1456 |

v0.2.0 probabilities are **systematically shifted higher** on this corpus (median 19× higher).

---

## 4. Subgroup Analyses

### By Published Year (all 2026)
| Year | n | v0.1.0 FP | v0.1.0 FPR | v0.2.0 FP | v0.2.0 FPR |
|---|---|---|---|---|---|
| 2026 | 250 | 6 | 2.40% | 49 | 19.60% |

### By Package Group
- 250 unique packages (0 multi-version packages) — no package-group clustering to report.

### By LAMDA Overlap
- **LAMDA exact-match overlap:** 0 samples
- **Reference corpus exact-match overlap:** 0 samples
- **No identified overlap:** 250 samples (all)
- Results above apply entirely to the no-overlap subset.

---

## 5. Per-Sample Predictions

Full per-sample CSV: `experiments/apk_candidate/external_validation/results/per_sample_predictions.csv`
Columns: `sha256`, `filename`, `package`, `version_name`, `version_code`, `published_year`, `label`, `in_lamda`, `in_reference_corpus`, `extraction_status`, `n_active_features`, `probability_v010`, `pred_v010`, `probability_v020`, `pred_v020`.

---

## 6. Model Hash Verification (at freeze time)

| Model | Artifact SHA-256 | Sidecar SHA-256 | Verified |
|---|---|---|---|
| v0.1.0 | `38235f887ad84c9b1abc3d944d994d8d88e2d77773ed25e5c54baba23a013570` | `7bcb80e94fc9b76ce65c8896184077da05e054f346a3d1c7fcd581ced49899f7` | ✓ |
| v0.2.0 | `7b8a64311ff1884897ee53d9259c14dcfc5d1d724e2d59fcf425846250951c0d` | `645d143454390af197e1c9691fbc5f7feb1ffd3ff96ef4d2827996cac22ae988` | ✓ |

---

## 7. Machine-Readable Outputs

- `experiments/apk_candidate/external_validation/results/metrics_v010.json` — full benign-only metrics for v0.1.0
- `experiments/apk_candidate/external_validation/results/metrics_v020.json` — full benign-only metrics for v0.2.0
- `experiments/apk_candidate/external_validation/results/dataset_integrity.json` — integrity & hash verification
- `experiments/apk_candidate/external_validation/results/per_sample_predictions.csv` — per-sample predictions

---

## 8. Important Caveats

1. **Benign-only corpus** — malware recall, precision, MCC, ROC-AUC, PR-AUC are **undefined**. This is a false-positive sanity check, **NOT malware-recall validation**.
2. **FPR ≠ real-world FPR** — F-Droid apps are curated open-source; real-world benign prevalence/characteristics differ.
3. **250 samples** — CIs are wide; FPR point estimates have uncertainty.
4. **2026-only** — measures drift to *current* benign apps; v0.1.0 was trained on 2013–2020, v0.2.0 on 2018–2022.
5. **No threshold tuning** — thresholds are frozen from each model's LAMDA validation sidecar.