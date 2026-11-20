# APK Model Evaluation Report

**Status:** complete  
**Date:** 2026-11-04  
**Candidate:** APK Candidate v0.1.0 (XGBoost)  
**Candidate SHA-256:** `38235f887ad84c9b1abc3d944d994d8d88e2d77773ed25e5c54baba23a013570`  
**Sidecar SHA-256:** `7bcb80e94fc9b76ce65c8896184077da05e054f346a3d1c7fcd581ced49899f7`  
**Feature count:** 4,561 (LAMDA Baseline, VarianceThreshold=0.001)  
**Threshold:** 0.21490493416786194 (Youden's J, validation-selected)

---

## 1. Dataset

| Corpus | Samples | Malware | Benign | Malware % |
|---|---:|---:|---:|---:|
| Train (2013-2020) | 693,366 | 283,922 | 409,444 | 40.95% |
| Validation (2021) | 81,155 | 35,627 | 45,528 | 43.89% |
| Test (2022-2025) | 201,681 | 73,982 | 127,699 | 36.68% |

**Dataset source:** LAMDA Baseline (`IQSeC-Lab/LAMDA`, Hugging Face, MIT license)  
**Labeling:** VirusTotal detection count — `vt_count >= 4` malicious, `vt_count == 0` benign, `1-3` excluded

---

## 2. Training Summary

Three models were trained and compared:

| Model | Val MCC | Val FPR | Val Recall |
|---|---:|---:|---:|
| Logistic Regression | 0.9051 | 0.0389 | 0.9432 |
| LightGBM | 0.9313 | 0.0218 | 0.9509 |
| XGBoost | 0.9338 | 0.0196 | 0.9507 |

**Selected:** XGBoost (highest validation MCC)

---

## 3. Test Set Results (2022-2025)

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

Threshold: 0.2149 (Youden's J, selected on validation)

---

## 4. Temporal Performance (Test Set)

| Year | Samples | Malware | MCC | FPR | Recall |
|---|---:|---:|---:|---:|---:|
| 2022 | 17,284 | 8,330 | 0.9382 | 0.0152 | 0.9519 |
| 2023 | 10,871 | 1,578 | 0.8276 | 0.0101 | 0.7777 |
| 2024 | 9,686 | 159 | 0.5642 | 0.0100 | 0.6101 |
| 2025 | 8,933 | 23 | -0.0023 | 0.0097 | 0.0000 |

**Critical finding:** Temporal drift is severe. Malware prevalence drops from 48% (2022) to 0.05% (2025). Recall drops from 0.9519 (2022) to 0.0000 (2025). The candidate fails to detect any malware in 2025.

---

## 5. Production Safety

| Check | Status |
|---|---|
| Win32 production model | Unchanged |
| Win64 production model | Unchanged |
| ELF production model | Unchanged |
| Universal production model | Unchanged |
| Production sidecars | Unchanged |
| Production thresholds | Unchanged |
| APK Universal routing | Unchanged |
| Candidate active flag | False (experimental) |

No production models, thresholds, or routing were modified. The candidate remains experimental and inactive.

---

## 6. Limitations

1. The test set (2022-2025) was previously inspected during baseline development — not a pristine unseen evaluation.
2. 2024-2025 has very few malware samples (159 in 2024, 23 in 2025), making statistical evaluation unreliable.
3. Malware prevalence declines sharply over time (48% in 2022 → 0.05% in 2025), affecting all metrics.
4. Family turnover between training and test years reduces generalization.
5. Low VT-detection malware in recent years (fewer AV vendors detect them) contributes to recall collapse.