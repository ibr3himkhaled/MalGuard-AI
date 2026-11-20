# APK Candidate v0.1.0 — Constant-Prediction Root Cause Investigation

**Status:** ROOT CAUSE CONFIRMED — MODEL IS HEALTHY; FAILING EVALUATIONS WERE AN INFERENCE INPUT-FORMAT ARTIFACT
**Date:** 2026-11-06
**Scope:** `experiments/apk_candidate/apk_candidate_v0.1.0.joblib` (experimental, `is_active: false`)
**Production impact:** none (all production artifacts untouched)

## Confirmed Root Cause

The candidate model was **trained on a `scipy.sparse.csr_matrix`** (see `scripts/train_apk_models.py`, `load_data()` → csr from `lamda_baseline.npz`). In XGBoost's sparse input, a feature value that is not stored — including a logical 0 — is treated as **missing**. Every learned split in the booster therefore encodes "token present (1) vs absent (0/missing)", with a learned `missing` branch, e.g. tree 0 root: `0:[f2283<2.00001001] yes=1,no=2,missing=2` (thresholds land at `<2.00001` because, after the missing-vs-present distinction, the stored values are only 0/1).

All subsequent evaluations that reported a **constant prediction (0.993705 malicious)** fed **dense numpy arrays**:

- In a dense vector, every 0 is a *present* value of 0, and `0 < 2.00001` → the vector takes the identical "yes" branch at **every** split, giving the identical leaf path for **every** input (all-zeros, all-ones, random, and all 10 real reference APKs) — hence the identical probability.
- Training-time metrics, computed on the csr representation, were real and correct.

Evidence:

| Evaluation | Input format | Result |
|---|---|---|
| Sidecar `metrics` (val slice 2021, n=81,155) | csr | ACC 0.967359, MCC 0.933776, ROC-AUC 0.987677 |
| **Re-run of 2021 validation slice** | **csr** | **ACC 0.967359, MCC 0.933776, ROC-AUC 0.987677 — ratios tp/fp/tn/fn exactly 1.000000** |
| 10 reference APKs (dense) | dense | all 0.993705 malicious (constant) |
| 10 reference APKs (csr-converted) | **csr** | **10 distinct probabilities 0.004904–0.052933, all correctly BENIGN** |
| Probe battery (empty / [0] / [4560] / top-5 feats / 8 random csr vectors) | csr | all distinct, 0.068–0.986 range |

Reference corpus check (these APKs are known-benign open-source apps): predictions 0.005–0.053 → all classified benign. This is the first sane evaluation of the candidate on real APKs.

## Corrected Earlier Claims

- **Wrong:** "all 500 trees are single-node stumps" — the dump line-count check was faulty. Tree 0 has 405 nodes; node counts across 500 trees are 31–445; `n_single_leaf=0`.
- **Wrong:** "model is completely broken / produces identical output for every input" — only true when fed dense vectors.
- **Wrong:** "convert binary features to counts / retrain required" — training data is genuinely binary (nnz data values satisfy `==1.0` except a residual max of 2.0; fraction `>=2` nnz ≈ 0.0000). No feature-schema change is warranted.

## Secondary Findings

1. **Sidecar `metrics` are validation-slice metrics (n=81,155), not test metrics.** `save_model_artifacts()` stored `models[best]["val_metrics"]`. The test-set (2022–2025) numbers in `training_report.json`/`docs/reports/APK_MODEL_TRAINING_REPORT.md` were computed separately and remain as reported there; the sidecar should be corrected in a future candidate version (v0.2.0 must record which slice its metrics came from and its n).
2. The **temporal generalization concern stands unchanged** — it was measured on csr inference and is independent of this bug.
3. The 10 reference APKs now yield sensible benign predictions; the earlier "mechanics-only external validation" should be re-run with csr input and re-documented.

## Ruled-Out Hypotheses

- Labels misaligned / single-class training — ruled out (healthy val metrics reproduced from the artifact itself).
- Training matrix constant/degenerate — ruled out (75M nnz, all 1.0; per-class variance present).
- Binary-featuring inherently unsuitable — ruled out; the requirement is only that inference use the same sparse semantics as training.
- Serialization corruption — ruled out; artifact reproduces training-time metrics exactly.

## Required Remediation (inference integration)

- Every evaluation/inference path for this candidate must construct the sample as **csr (or accept sparse semantics)**: `csr_matrix(({1.0s}, [active feature indices], (1, 4561)))` — never a dense array.
- When the APK candidate is eventually integrated (production sidecar/model loader), the loader must implement the csr construction; document this contract in the sidecar (`input_format: csr_sparse, zeros=missing`).
- No retraining is required to obtain a functional model; however the already-planned **v0.2.0 recovery work (train/finalize Recent Data + record slice-explicit metrics, sidecar fix) remains relevant** for activation readiness and to correct the metrics-mix-up.

## Verified Production Safety

- No production model/sidecar/threshold/routing changed during this investigation; candidate remains byte-identical (hashes as previously verified) and inactive.
- Diagnostic scripts added under `scripts/` (`diag_rootcause_1..4.py`); no commits, no pushes, no destructive Git operations.

## Remaining Uncertainties

- Exact provenance of the single `max value = 2.0` training-matrix cell(s) (negligible count; does not affect conclusions).
- Distribution of sparse-format predictions over a larger external APK corpus — pending the 1Mobile pilot (extraction + csr-based candidate evaluation).
