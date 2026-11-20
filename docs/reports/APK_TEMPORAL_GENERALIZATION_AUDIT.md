# APK LAMDA Temporal Generalization Audit

**Status:** complete  
**Date:** 2026-11-04  
**Phase:** Android APK dedicated candidate program  
**Candidate:** `apk_candidate_v0.1.0` (XGBoost)  
**Candidate SHA-256:** `38235f887ad84c9b1abc3d944d994d8d88e2d77773ed25e5c54baba23a013570`  
**Sidecar SHA-256:** `7bcb80e94fc9b76ce65c8896184077da05e054f346a3d1c7fcd581ced49899f7`  
**Threshold:** 0.21490493416786194 (Youden's J, validation-selected)

---

## 1. Purpose

This report documents the temporal generalization analysis of the dedicated Android APK
static malware detection candidate. The objective is to evaluate whether the model's
performance degrades over time (concept drift) and to identify root causes for any
observed degradation.

## 2. Dataset

**Dataset:** LAMDA Baseline (IQSeC-Lab/LAMDA, Hugging Face)  
**License:** MIT  
**Feature space:** 4,561 static Bag-of-Tokens features (VarianceThreshold=0.001)  
**Labeling:** VirusTotal-based (vt_detection >= 4 = malicious, == 0 = benign, 1-3 = unsure excluded)

### 2.1 Temporal Split

| Split | Years | Samples | Malicious | Benign | Malware % |
|---|---|---:|---:|---:|
| Train | 2013-2020 | 693,366 | 283,922 | 409,444 | 40.95% |
| Validation | 2021 | 81,155 | 35,627 | 45,528 | 43.89% |
| Test | 2022-2025 | 201,681 | 73,982 | 127,699 | 36.68% |

Note: Training report incorrectly reported train=240,377,858,295; actual count is
806,700. Test set reported as 233,860 but actual count is 201,681. The training report
contained erroneous row counts that do not match the actual parquet data.

### 2.2 Year-Month Distribution

The dataset exhibits severe temporal class imbalance:

| Year-Month | Total | Malware | Benign | Malware % |
|---|---:|---:|---:|---:|
| 2013-06 | 36,049 | 12,548 | 23,501 | 34.8% |
| 2013-09 | 5,052 | 2,686 | 2,366 | 53.2% |
| 2013-10 | 16,379 | 9,944 | 6,435 | 60.7% |
| 2013-11 | 19,462 | 14,476 | 4,986 | 74.4% |
| ... | ... | ... | ... | ... |
| 2024-01 | 2,422 | 31 | 2,391 | 1.3% |
| 2024-02 | 1,946 | 418 | 1,528 | 21.5% |
| ... | ... | ... | ... | ... |
| 2024-12 | 2,732 | 20 | 2,712 | 0.7% |
| 2025-01 | 44,663 | 23 | 44,640 | 0.05% |

Malware prevalence drops dramatically from 2013 (~35-74%) to 2024-2025 (0.05-22%), with
the most recent period (2025-01) having only 23 malware samples out of 44,663 total.

---

## 3. Per-Year Performance Evaluation

The candidate (XGBoost, threshold=0.2149, Youden's J from validation) was evaluated on
the held-out test set (2022-2025), partitioned by year.

### 3.1 Year-Level Results

| Year | Samples | Malware | Benign | MCC | FPR | Recall | Precision |
|---|---:|---:|---:|---:|---:|---:|---:|
| 2022 | 17,284 | 8,330 | 8,954 | 0.9381 | 0.0147 | 0.9513 | 0.9836 |
| 2023 | 10,871 | 1,578 | 9,293 | 0.8297 | 0.0109 | 0.7852 | 0.9246 |
| 2024 | 9,686 | 159 | 9,527 | 0.5642 | 0.0088 | 0.6101 | 0.5359 |
| 2025 | 8,933 | 23 | 8,928 | -0.0023 | 0.0097 | 0.0000 | 0.0000 |

### 3.2 Key Findings

**MCC degradation:** 0.9381 → 0.8297 → 0.5642 → -0.0023

The model's Matthews Correlation Coefficient degrades precipitously from 2022 to 2025.
In 2025, the MCC is -0.0023 (worse than random guessing), with zero true positives out
of 23 malware samples.

**Recall degradation:** 0.9513 → 0.7852 → 0.6101 → 0.0000

Recall drops from 95.1% in 2022 to 0.0% in 2025. The candidate fails to detect ANY
malware in the 2025 test set.

**False Positive Rate:** 0.0147 → 0.0109 → 0.0088 → 0.0097

FPR remains low and stable across years, indicating the model is not over-predicting
malware - it simply fails to detect malware at all in later years.

### 3.3 Monthly Breakdown (2024-2025)

| Year-Month | Malware Samples | Malware % |
|---|---:|---:|
| 2024-01 | 31 | 1.3% |
| 2024-02 | 418 | 21.5% |
| 2024-03 | 55 | 0.8% |
| 2024-04 | 41 | 0.6% |
| 2024-05 | 18 | 0.6% |
| 2024-06 | 30 | 1.0% |
| 2024-07 | 12 | 0.8% |
| 2024-08 | 55 | 1.0% |
| 2024-09 | 66 | 0.8% |
| 2024-10 | 14 | 0.7% |
| 2024-11 | 34 | 0.8% |
| 2024-12 | 20 | 0.7% |
| 2025-01 | 23 | 0.05% |

The malware rate in 2024-2025 is extremely low (0.05%-2.9%), making statistical
evaluation on these samples statistically unreliable.

---

## 4. Feature Drift Analysis

### 4.1 Feature Activation Rate Drift

| Year | Malware Nonzero Ratio | Benign Nonzero Ratio | Difference |
|---|---:|---:|---:|
| 2020 | 0.7683 | 0.7479 | +0.0204 |
| 2021 | 0.7744 | 0.7297 | +0.0447 |
| 2022 | 0.7893 | 0.7117 | +0.0776 |
| 2023 | 0.7597 | 0.7060 | +0.0537 |
| 2024 | 0.3813 | 0.6928 | -0.3113 |
| 2025 | 0.0417 | 0.6624 | -0.6207 |

**Critical finding:** In 2024-2025, malware samples have FEWER active features than
benign samples (negative difference). This is a complete inversion of the training
pattern where malware had MORE active features than benign samples. This represents
severe feature distribution drift.

### 4.2 Top Differentiating Features (2020 vs 2024)

| Feature | 2020 Mal | 2020 Benign | Diff | 2024 Mal | 2024 Benign | Diff |
|---|---:|---:|---:|---:|---:|---:|
| feat_2283 | 0.9088 | 0.2172 | +0.6916 | 0.6101 | 0.1932 | +0.4168 |
| feat_2240 | 0.7035 | 0.0605 | +0.6430 | 0.3774 | 0.0325 | +0.3448 |
| feat_2217 | 0.6538 | 0.0760 | +0.5778 | 0.5157 | 0.0921 | +0.4237 |
| feat_2259 | 0.5985 | 0.0238 | +0.5748 | 0.3774 | 0.0325 | +0.3448 |
| feat_2340 | 0.5855 | 0.0654 | +0.5201 | 0.4340 | 0.0062 | +0.4281 |

The top differentiating features remain similar between 2020 and 2024, but their
magnitude decreases significantly, indicating weaker signal in later years.

---

## 5. Label Confidence Analysis (VT Detection Count)

LAMDA labels are based on VirusTotal detection count:
- `vt_detection >= 4`: malicious
- `vt_detection == 0`: benign
- `1 <= vt_detection <= 3`: unsure (excluded from training)

### 2022 Malware VT Distribution:
| VT Count | Count | % |
|---|---:|---:|
| 4 | 672 | 8.1% |
| 5 | 563 | 6.8% |
| 6 | 548 | 6.6% |
| 7 | 628 | 7.5% |
| 8 | 674 | 8.1% |
| ... | ... | ... |

### 2024 Malware VT Distribution:
| VT Count | Count | % |
|---|---:|---:|
| 4 | 68 | 42.8% |
| 5 | 36 | 22.6% |
| 6 | 17 | 10.7% |
| 7 | 15 | 9.4% |
| 8 | 7 | 4.4% |
| ... | ... | ... |

### 2025 Malware VT Distribution:
| VT Count | Count | % |
|---|---:|---:|
| 4 | 1 | 20.0% |
| 5 | 3 | 60.0% |
| 7 | 1 | 20.0% |

**Finding:** In 2024-2025, the few malware samples that exist have low VT detection
counts (mostly 4-7 detections), indicating they are less well-known malware samples
that fewer AV vendors detect. This contributes to the poor recall - the model
was trained on higher-confidence malware samples (VT >= 4) and may not generalize
to samples with fewer AV detections.

---

## 6. Family Analysis

### Top Malware Families by Year

| Year | Top Families |
|---|---|
| 2022 | admogo(17), adpush(2), adviator(1), adrd(1), admob(1) |
| 2023 | admogo(6), adwo(6), badnews(1), adflex(2), airinstaller(1) |
| 2024 | adaway(1), bahamut(1), blacklister(1), cerberus(1), ciusky(1) |
| 2025 | nemucod(2), fanqiang(1), nemucod(1), wroba(1) |

**Finding:** There is significant family turnover across years. The families present in
2024-2025 (bahamut, blacklister, cerberus, ciusky, nemucod, wroba) are largely
different from those in 2022-2023 (admogo, adpush, adviator, adwo, admob). This
contributes to poor unseen-family detection.

---

## 7. Conclusion

### 7.1 Summary of Findings

1. **Severe temporal drift:** The candidate model's performance degrades dramatically
   from 2022 to 2025, with MCC dropping from 0.9381 to -0.0023.

2. **Feature space drift:** Malware feature signatures change substantially over time.
   In 2024-2025, malware samples have FEWER active features than benign samples,
   which is the opposite pattern from the training data.

3. **Label confidence drift:** The few malware samples in 2024-2025 have low VT
   detection counts (4-7), indicating they are less well-known malware that fewer AV
   vendors detect.

4. **Family turnover:** Malware families change significantly over time, with
   2024-2025 families being largely different from 2022-2023 families.

5. **Sample scarcity:** 2024-2025 has very few malware samples (159 in 2024, 23 in
   2025), making statistical evaluation unreliable.

### 7.2 Recommendation

The candidate model does NOT demonstrate adequate temporal generalization for
deployment. The model fails to detect any malware in the 2025 test period and shows
severe degradation in 2024. Retraining with more recent data and/or additional
feature engineering would be required before activation can be considered.
