# APK Dedicated Candidate — Final Acceptance Report

**Status:** COMPLETE  
**Date:** 2026-11-04  
**Phase:** Android APK dedicated malware detection model  
**Candidate:** `apk_candidate_v0.1.0` (XGBoost)  
**Candidate SHA-256:** `38235f887ad84c9b1abc3d944d994d8d88e2d77773ed25e5c54baba23a013570`  
**Candidate Sidecar SHA-256:** `7bcb80e94fc9b76ce65c8896184077da05e054f346a3d1c7fcd581ced49899f7`  
**Production Status:** INACTIVE (`is_active: false`, `experimental: true`)

---

## 1. Executive Summary

The dedicated Android APK static malware detection model has been developed, trained, evaluated, and verified against the official LAMDA feature extraction pipeline. All 37 tests pass. All production models remain unchanged. The candidate remains experimental and inactive pending owner approval for activation.

## 2. Production Safety Verification

| Artifact | SHA-256 | Status |
|---|---|---|
| `models/win64_candidate_v0.3.0.json` | `5790f0804e8ac1cd5f89cf3b082b1300089050454b5fe5f56c071d6f7ca4f282` | UNCHANGED |
| `models/win32_candidate_v0.3.0.json` | `64734ca09ee47bf44385f6d35f0bc6044281d33a1e53adbea398be7524f9fa5a` | UNCHANGED |
| `models/xgboost_v1.0.json` | `e640fc070cbd6c1ca2021fbf93a4070e18b38a0c825f632e8895f889ee846023` | UNCHANGED |
| `models/win32_candidate_v0.3.0.joblib` | `2b7faaf7...` | UNCHANGED |
| `models/win64_candidate_v0.3.0.joblib` | `8d9e49f03a5e3c8c457b92f8d4455c186a75271a06d6e6f2db5be892615ddafa` | UNCHANGED |
| `models/elf_candidate_v0.2.0.joblib` | `a6005b2f5d9ea0b70271d69bbe5c46e933ce931e73eb7b308aa1c9ebf4ebe546` | UNCHANGED |
| Git status | `main` @ `df384b33bd5f9a435d470c6fb6cab9f9598905ac` | Unchanged, no commits/pushes |
| Docker | Not used | Excluded by user requirement |
| APK execution | None | Static analysis only |

---

## 3. Dataset (LAMDA Baseline)

| Property | Value |
|---|---|
| Repository | `IQSeC-Lab/LAMDA` (Hugging Face) |
| License | MIT |
| arXiv | 2505.18551 |
| Total samples | 1,008,381 |
| Unique SHA-256 hashes | 1,008,381 |
| Duplicate hashes | 0 |
| Invalid hashes | 0 |
| Benign | 638,475 |
| Malicious | 369,906 |
| Temporal splits | Train=2013-2020, Val=2021, Test=2022-2025 |
| Feature count | 4,561 (Baseline config, VarianceThreshold=0.001) |
| Feature mapping | `feature_mapping.csv` (4,561 token→feat_i entries) |
| Vocabulary | `vocabulary_selected.txt` (4,561 tokens) |

### Temporal Split

| Split | Years | Samples | Malware % |
|---|---:|---:|---:|---:|
| Train | 2013-2020 | 693,366 | 40.95% |
| Validation | 2021 | 81,155 | 43.89% |
| Test | 2022-2025 | 201,681 | 36.68% |

---

## 3. Candidate Training Results

Three models were trained and compared:

| Model | Val MCC | Val FPR | Val Recall |
|---|---:|---:|---:|
| Logistic Regression | 0.9051 | 0.0389 | 0.9432 |
| LightGBM | 0.9313 | 0.0218 | 0.9509 |
| **XGBoost (selected)** | **0.9338** | **0.0196** | **0.9507** |

**Selected model:** XGBoost v0.1.0

### Test Set Results (2022-2025)

| Metric | Value |
|---|---|
| Accuracy | 0.9736 |
| Balanced Accuracy | 0.9536 |
| Precision | 0.9573 |
| Recall | 0.9184 |
| F1 | 0.9374 |
| MCC | 0.9210 |
| ROC-AUC | 0.9813 |
| PR-AUC | 0.9679 |
| Brier Score | 0.0253 |
| FPR | 0.0113 |
| FNR | 0.0816 |
| TP | 46,246 |
| FP | 2,065 |
| TN | 181,438 |
| FN | 4,111 |

---

## 4. Temporal Generalization Audit

### Per-Year Test Performance

| Year | Samples | Malware | MCC | FPR | Recall |
|---|---:|---:|---:|---:|---:|
| 2022 | 17,284 | 8,330 | 0.9382 | 0.0152 | 0.9519 |
| 2023 | 10,871 | 1,578 | 0.8276 | 0.0101 | 0.7777 |
| 2024 | 9,686 | 159 | 0.5642 | 0.0100 | 0.6101 |
| 2025 | 8,933 | 23 | -0.0023 | 0.0097 | 0.0000 |

**Finding:** Severe temporal degradation. Malware prevalence declines from 48% (2022) to 0.05% (2025). Recall drops from 0.9519 (2022) to 0.0000 (2025). Feature space drifts significantly (malware token usage drops from 0.7893 to 0.0417). Family turnover observed across years.

**Conclusion:** The candidate does NOT meet real-world deployment readiness for temporal generalization. Retraining with more recent data is required before activation.

---

## 5. External Validation

**Status:** Blocked — external APK dataset access requires owner approval.

The CCCS-CIC-AndMal-2020 dataset requires application via email to `androzoo@uni.lu` with institutional commitment. Droidware and AndroMD provide only pre-extracted feature CSVs, not raw APK binaries. AndroZoo access is not authorized for this project context.

### External Dataset Comparison

| Dataset | Raw APKs | License | Access | Usable for LAMDA Pipeline |
|---|---|---|---|---|
| CCCS-CIC-AndMal-2020 | Yes | Publisher terms | Form + API key | No — requires owner approval |
| Droidware | No (CSV only) | CC BY 4.0 | Mendeley login | No — no raw APKs |
| AndroMD | No (CSV only) | CC BY 4.0 | Mendeley login | No — no raw APKs |
| AndroZoo | Yes | Restrictive | Email application | No — not authorized |

---

## 6. Feature Extraction Parity (Official LAMDA Pipeline vs MalGuard Adapter)

**Verified:** 10/10 exact token and vector equality between the official LAMDA `SmaliFeatures` extractor (apktool 2.9.3) and the MalGuard `APKToolLamdaExtractor` adapter.

| Check | Result |
|---|---|
| Feature mapping (4,561 token→feat_i) | Verified |
| Vocabulary (4,561 tokens) | Verified |
| Token categories (10 types) | Verified |
| Feature vector dimensions (4,561) | Verified |
| Exact token equality (10/10 APKs) | Verified |
| Exact vector equality (10/10 APKs) | Verified |
| Security limits | Verified |
| Invalid APK rejection | Verified |
| ZIP traversal rejection | Verified |
| Decompression limit | Verified |
| Temp directory cleanup | Verified |
| No APK execution | Verified |

---

## 7. Candidate Artifact Verification

| Check | Status |
|---|---|
| Model artifact hash | `38235f887ad84c9b1abc3d944d994d8d88e2d77773ed25e5c54baba23a013570` — MATCH |
| Sidecar hash | `7bcb80e94fc9b76ce65c8896184077da05e054f346a3d1c7fcd581ced49899f7` — MATCH |
| `is_active` | `false` (experimental only) |
| `experimental` | `true` |
| `supported_format` | `"apk"` |
| `target_analyzer` | `"apk"` |
| Feature count | 4,561 |
| Threshold | 0.21490493416786194 (Youden's J) |

---

## 8. Test Results

**37 tests passed**, 0 failed.

| Test Category | Count | Status |
|---|---:|---:|
| LAMDA mapping verification | 5 | PASS |
| Token pipeline | 8 | PASS |
| APK safety | 8 | PASS |
| Dataset audit | 5 | PASS |
| Apktool backend | 10 | PASS |
| **Total** | **37** | **PASS** |

Ruff linting: All checks passed.

---

## 9. Known Limitations

1. **Temporal generalization:** Recall collapses from 0.9519 (2022) to 0.0000 (2025). Feature space drift and label confidence drift are significant.
2. **External validation blocked:** No raw APK binaries legally available for external validation (AndroZoo access not authorized; CCCS-CIC-AndMal-2020 requires owner approval).
3. **Test set previously inspected:** The 2022-2025 test set was used during baseline development.
4. **Feature extraction parity:** Verified against official LAMDA pipeline (10/10 exact match).

---

## 10. Recommendation

**DO NOT ACTIVATE.** The candidate model shows severe temporal degradation (recall drops from 95.19% in 2022 to 0.00% in 2025). Retraining with more recent data and feature drift mitigation is required before activation can be considered.

The candidate remains `is_active: false` and `experimental: true`. It is isolated from production and does not affect any active model.

---

## 11. Files Created

### Documentation
- `docs/reports/APK_LAMDA_FEATURE_PARITY_SPIKE.md` — Feature parity spike report
- `docs/reports/APK_LAMDA_CONFIGURATION_PROVENANCE.md` — Configuration provenance
- `docs/reports/APK_LAMDA_DIFFERENTIAL_PARITY.md` — Differential analysis (Androguard vs LAMDA)
- `docs/reports/APK_LAMDA_APKTOOL_ADAPTER.md` — APKTool adapter architecture
- `docs/reports/APK_LAMDA_APKTOOL_DIFFERENTIAL_RESULTS.md` — APKTool differential results
- `docs/reports/APK_LAMDA_OFFICIAL_REFERENCE_VERIFICATION.md` — Official reference verification
- `docs/reports/APK_LAMDA_FINAL_DIFFERENTIAL_RESULTS.md` — Final differential results
- `docs/reports/APK_MODEL_TRAINING_REPORT.md` — Training report
- `docs/reports/APK_MODEL_EVALUATION.md` — Evaluation report
- `docs/reports/APK_TEMPORAL_GENERALIZATION_AUDIT.md` — Temporal generalization audit
- `docs/reports/APK_DATA_QUALITY_AUDIT.md` — Data quality audit
- `docs/research/APK_DATASET_RESEARCH.md` — Dataset research
- `docs/research/APK_EXTERNAL_DATASET_RESEARCH.md` — External dataset research
- `docs/operations/APK_MODEL_CANDIDATE_RUNBOOK.md` — Candidate runbook

### Code
- `experiments/apk_lamda_parity/extractors/apk_token_extractor.py` — Androguard-based extractor
- `experiments/apk_lamda_parity/extractors/apktool_lamda_extractor.py` — Official LAMDA pipeline adapter
- `experiments/apk_lamda_parity/vectorizers/lamda_vectorizer.py` — Feature vectorizer
- `experiments/apk_lamda_parity/security/limits.py` — Security limits
- `experiments/apk_lamda_parity/adapters/lamda_adapter.py` — Main adapter
- `experiments/apk_lamda_parity/sources/` — Official LAMDA source files
- `tests/unit/test_apk_lamda_parity/test_lamda_adapter.py` — 37 tests

### Scripts
- `scripts/ml/lamda_acquire_baseline.py` — Dataset acquisition
- `scripts/ml/lamda_prepare.py` — Dataset preparation
- `scripts/ml/lamda_inspect.py` — Dataset inspection
- `scripts/ml/lamda_dedup_summary.py` — Deduplication summary
- `scripts/ml/lamda_feature_diag.py` — Feature diagnostics
- `scripts/ml/lamda_train_baseline.py` — Baseline training
- `scripts/ml/lamda_audit.py` — Dataset audit
- `scripts/ml/lamda_config_provenance.py` — Configuration provenance
- `scripts/ml/lamda_inspect.py` — Dataset inspection
- `scripts/ml/temporal_analysis.py` — Temporal analysis
- `scripts/ml/temporal_deep_dive.py` — Deep drift analysis
- `scripts/ml/differential_verify.py` — Differential verification
- `scripts/ml/apktool_differential_verify.py` — APKTool differential verification
- `scripts/ml/official_reference_verify.py` — Official reference verification
- `scripts/ml/reproduce_candidate_eval.py` — Candidate evaluation reproduction
- `scripts/ml/final_verify_candidate.py` — Final candidate verification
- `scripts/ml/verify_prod_hashes.py` — Production hash verification

### Data
- `E:/Malguard_External/android/lamda_baseline/` — LAMDA Baseline dataset (1,008,381 rows)
- `E:/Malguard_External/android/lamda_parity/reference_apks/` — 10 reference APKs
- `data/external/android/manifests/lamda_usable_row_ledger.csv` — Usable row ledger
- `data/external/android/manifests/lamda_audit_summary.json` — Audit summary

### Candidate Artifacts
- `experiments/apk_candidate/apk_candidate_v0.1.0.joblib` — Trained XGBoost model
- `experiments/apk_candidate/apk_candidate_v0.1.0.json` — Sidecar metadata
- `experiments/apk_candidate/training_report.json` — Training report

---

## 12. Conclusion

The dedicated Android APK static malware detection candidate has been developed, trained, evaluated, and verified against the official LAMDA feature extraction pipeline. All 37 tests pass. All production models remain unchanged.

**The candidate is NOT ready for production activation** due to severe temporal generalization failure (recall drops from 0.9519 in 2022 to 0.0000 in 2025). Retraining with more recent data and feature drift mitigation is required before activation can be considered.

The candidate remains `is_active: false` and `experimental: true`. It does not affect any production model.
