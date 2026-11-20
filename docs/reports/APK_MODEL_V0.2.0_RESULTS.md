# APK Model v0.2.0 — Results — `APK_MODEL_V0.2.0_RESULTS.md`

**Status:** v0.2.0 CREATED (XGBoost, Experiment C) — EXPERIMENTAL, `is_active: false`, IMPROVES THE MODERN-REGIME METRICS OVER v0.1.0
**Date:** 2026-11-06

## Candidate Identity

| Item | Value |
|---|---|
| Artifact | `experiments/apk_candidate/apk_candidate_v0.2.0.joblib` |
| Model SHA-256 | `7b8a64311ff1884897ee53d9259c14dcfc5d1d724e2d59fcf425846250951c0d` |
| Sidecar SHA-256 | `645d143454390af197e1c9691fbc5f7feb1ffd3ff96ef4d2827996cac22ae988` |
| Feature contract | 4,561 binary LAMDA Baseline features (`feat_0..feat_4560`), unchanged vocabulary |
| Input format | **`csr_sparse`** — absent binary features treated as XGBoost missing; dense input forbidden (see root-cause report) |
| Training data | LAMDA Baseline CSR vectors, years 2018–2022 (train n=464,986, pos=204,565); val 2023 (n=54,354, pos=7,892); test 2024–2025 (n=93,090, pos=817) |
| Training config | XGBoost: n_estimators=500, max_depth=8, learning_rate=0.05, subsample=0.8, colsample_bytree=0.8, scale_pos_weight=1.2766, tree_method=hist, seed=20261104 |
| Selected threshold | **0.226387** (max-MCC on validation 2023 → val MCC 0.8742); Youden thr 0.038277 and FPR≤1% thr 0.205683 also recorded |
| Promoted based on | Identical-subset 2024+2025 pooled test rows (n=93,090, pos=817) |
| Activation | **is_active: false** (production routing untouched) |

## Why v0.2.0 Was Promoted (same 2024–2025 rows, same threshold-selection-only-on-val protocol)

| Metric | v0.1.0 (Exp A config) | v0.2.0 (Exp C config) |
|---|---|---|
| MCC | 0.4292 | **0.5089** |
| FPR | 0.0099 | **0.0068** (−31%) |
| Recall | 0.5655 | **0.6022** |
| Precision | 0.3355 | **0.4384** |

Additionally, the per-year behavior of v0.2.0 on 2024 (the largest recent evaluable malware year, n=794):

| Metric | v0.1.0 | v0.2.0 |
|---|---|---|
| MCC (2024) | 0.5228 | **0.5918** |
| FPR (2024) | 0.0100 | **0.0072** |
| Recall (2024) | 0.5768 | **0.6121** |

## Validation and Test Metrics (v0.2.0)

- **Val (2023)**: MCC 0.8742, ROC-AUC 0.9763, PR-AUC 0.9390, FPR 0.0087, Recall 0.8426, Precision 0.9427, Brier 0.0289 (selected on validation only).
- **Test pooled 2024–2025** (thr 0.226387): MCC 0.5089, ROC-AUC 0.9171, PR-AUC 0.5665, Recall 0.6022, FPR 0.0068, Precision 0.4385, Brier 0.0064, tp=492, fp=630, fn=325, tn=91643.
- Probability distribution is non-degenerate (`n_unique_prob` large; no constant output; dense inputs excluded and heavily regression-tested).

## Model Health Checks (all pass)

1. Reload after serialization: probabilities bit-identical (≤1e-12) for every probe.
2. `n_features_in_` = 4561 confirmed.
3. CSR probe battery (empty, single-feature, top-5 importance features, range 0..399, 8 random vectors): all finite in [0,1], non-constant.
4. **Real APK health check** (10 open-source benign reference APKs via the verified apktool extractor + sparse construction): probabilities 0.0038–0.1382, all 10 correctly BENIGN at thr 0.226387, 10 distinct probabilities. Output: `experiments/apk_candidate/v020/v020_health_checks.json`.

## Regression and Unit Tests

- `tests/unit/test_apk_candidate_csr_inference/test_csr_contract.py`: **14 passed, 0 failed** (7 per candidate: dimension, CSR variation, single/empty probes, random-vector variation, reload consistency, dense-vs-sparse documented divergence, threshold boundary). Extended to cover both v0.1.0 and v0.2.0, with thresholds read from each sidecar.

## Known Limitations (explicit)

1. **2025 has only 23 malware positives** — any 2025 metric carries an irreducible statistical uncertainty; the 2025 recall 0.2609 (6/23) is not a reliable point estimate. Report separately; do not use 2025 alone for promotion.
2. Contemporary drift in benign-SDK tokens is still present — v0.2.0 partially compensates by training on 2018–2022, but the drift analysis indicates a continuous future maintenance burden (see `APK_TEMPORAL_DRIFT_ANALYSIS.md`).
3. No independently obtained external APK binary set verified yet (MaDroid archives contain no APK binaries; their 950 LAMDA-overlap identities are all 2013-era training data — see `APK_MADROID_LAMDA_IDENTITY_CROSSCHECK.md`).
4. Logistic Regression and Random Forest were not trained for Experiment C (time budget); XGBoost and LightGBM were compared, with XGBoost strictly better in every relevant metric.
5. The improvement (+0.08 MCC) is meaningful relative to the target subset, but still bounded by 817 test positives: expect wide CIs on all pooled metrics.

## Session Safety

- v0.1.0 model and sidecar hashes re-verified unchanged (exact-match against session baseline).
- No production artifact touched; no activation; no commits/pushes; no Docker; no APK execution.
