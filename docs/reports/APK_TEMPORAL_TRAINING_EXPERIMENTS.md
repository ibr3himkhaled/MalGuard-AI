# APK Temporal Training Experiments — `APK_TEMPORAL_TRAINING_EXPERIMENTS.md`

**Status:** ALL THREE EXPERIMENTS COMPLETE — LEAK-FREE SPLITS, FULLY CSR-BASED
**Date:** 2026-11-06
**Feature contract:** official LAMDA Baseline, `feat_0..feat_4560`, binary, never modified.
**All model inputs are `scipy.sparse.csr_matrix`** (zeros=missing); dense runs are forbidden by contract (see root-cause report).

## Data Integrity (verified before training)

| Check | A | B | C |
|---|---|---|---|
| Train / Val / Test split | 2013–2020 / 2021 / 2022–2025 | 2013–2021 / 2022 / 2023–2025 | 2018–2022 / 2023 / 2024–2025 |
| Train n (malware) | 693,366 (283,922) | 774,521 (319,549) | 464,986 (204,565) |
| Val n (malware) | 81,155 (35,627) | 86,416 (41,648) | 54,354 (7,892) |
| Test n (malware) | 233,860 (50,357) | 147,444 (8,709) | 93,090 (817) |
| Duplicate hashes in splits | 0 | 0 | 0 |
| Hash overlap train↔val / train↔test / val↔test | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |

## Experiment A — Reference Baseline (frozen v0.1.0 artifact, re-evaluated no retraining)

Test (2022–2025): MCC **0.9210**, FPR **0.0113**, Recall 0.9184, ROC-AUC 0.9813, PR-AUC 0.9679.

Per-year test:

| Year | n | pos | MCC | FPR | Recall |
|---|---|---|---|---|---|
| 2022 | 86,416 | 41,648 | 0.9382 | 0.0152 | 0.9519 |
| 2023 | 54,354 | 7,892 | 0.8276 | 0.0101 | 0.7777 |
| 2024 | 48,427 | 794 | 0.5228 | 0.0100 | 0.5768 |
| 2025 | 44,663 | 23 | 0.0377 | 0.0098 | 0.1739 (4/23) |

## Experiment B — Updated Training Window (2013–2021 train, val 2022)

Threshold from validation (2022) only; xgboost_n_estimators=500, max_depth=8, lr=0.05, spw≈1.42.

| Model | Val MCC (2022) | Test MCC (2023–25 pooled) | FPR | Recall |
|---|---|---|---|---|
| XGBoost | 0.9464 | 0.7710 | 0.0151 | 0.8004 |
| LightGBM | 0.9436 | 0.7627 | 0.0172 | 0.8291 |

Per-year XGBoost test:

| Year | MCC | FPR | Recall |
|---|---|---|---|
| 2023 | 0.8286 | 0.0181 | 0.8211 |
| 2024 | 0.5006 | 0.0139 | 0.6134 |
| 2025 | 0.0319 | 0.0131 | 0.1739 (4/23) |

**Finding: adding 2021 to training gives no measurable improvement** on 2023–2025 vs A (pooled A 2023–25 MCC 0.7790 vs B 0.7710; both A and B deteriorate similarly on 2024–2025). This matches the drift analysis: 2021-era samples carry little of the modern-SDK token distribution that changes in 2023+.

## Experiment C — Recent Training Window (2018–2022 train, val 2023)

| Model | Val MCC (2023) | Test MCC (2024–25 pooled) | FPR | Recall | Precision |
|---|---|---|---|---|---|
| XGBoost | **0.8742** | **0.5089** | **0.0068** | 0.6022 | **0.4384** |
| LightGBM | 0.8670 | 0.4485 | 0.0105 | 0.6112 | 0.4067 |

Per-year XGBoost test (thr 0.226387, selected on val 2023 by max-MCC):

| Year | MCC | FPR | Recall | Precision |
|---|---|---|---|---|
| 2024 | 0.5918 | 0.0072 | 0.6121 | 0.5856 |
| 2025 | 0.0716 | 0.0064 | 0.2609 (6/23) | 0.0205 |

With the FPR≤1%-constrained threshold (0.205683, selected on val): 2024 MCC 0.5934 @ FPR 0.0089; 2025 MCC 0.0758 @ FPR 0.0087 — nearly identical ranking.

## Comparison on Identical Target Subset (2024+2025 pooled, n=93,090, pos=817)

| Candidate | MCC | FPR | Recall | Precision |
|---|---|---|---|---|
| A (v0.1.0) | 0.4292 | 0.0099 | 0.5655 | 0.3355 |
| B (XGBoost, same subset slice pooled) | 0.4048 | 0.0135 | 0.6010 | 0.2825 |
| C (XGBoost) | **0.5089** | **0.0068** | 0.6022 | **0.4384** |

*All pooled values derived from the exact pooled confusion matrices in `experiment_results.json`; no fabricated values. B's modern-regime FPR is worse than A's — B's larger training window dilutes its modern-era signal.

## Interpretation

1. Only Experiment C produces measurably better behavior in the modern regime — and it does so while *halving* FPR thanks to training on 2018–2022 (the most recent era containing representative modern benign samples).
2. Threshold-choice comparisons hold under both max-MCC and FPR≤1% constraints.
3. No experiment meaningfully improves 2025 (>0.08 MCC) — with 23 malware positives, per-year uncertainty is irreducible; not a model-selection result.
4. All three experiments were trained / evaluated under the sparse (CSR) input contract; probability distributions are non-degenerate (see `experiment_results.json` per-year `n_unique_prob`).

Machine-readable results: `experiments/apk_candidate/v020/experiment_results.json`, `experiment_results.json` per-year metrics, `final_comparison.json`.
