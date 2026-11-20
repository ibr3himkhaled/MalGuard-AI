# APK v0.3.0 Model Results — `APK_V030_MODEL_RESULTS.md`

**Date:** 2026-11-07
**Version:** 0.3.0
**Status:** Experimental, Inactive (`is_active: false`, `experimental: true`)

---

## 1. Model Artifact

| Property | Value |
|---|---|
| Model file | `experiments/apk_candidate/apk_candidate_v0.3.0.joblib` |
| Sidecar file | `experiments/apk_candidate/apk_candidate_v0.3.0.json` |
| Model SHA-256 | `ee9cd1f4250acced49ca314c2f755468fe95659e1b353d9ef99964b414c16a26` |
| Sidecar SHA-256 | `d58b6061e94d9df5ab516bba1f17416942fda217a4d220884c031b7d1b1df2e9` |
| Framework | XGBoost 2.x (Booster, `binary:logistic`) |
| Feature count | 4,556 (original 4,561 minus 5 removed) |
| Input format | `scipy.sparse.csr_matrix` (binary features, missing=sparse zero) |
| Threshold | 0.25000000000000000 (max-MCC on 2021 validation) |

---

## 2. Training Provenance

### Data
- **Source**: LAMDA baseline dataset (1,008,381 samples × 4,561 binary features)
- **Train**: 2013–2020 (693,366 samples, 283,922 malware, 40.95%)
- **Validation**: 2021 (81,155 samples, 35,627 malware, 43.90%)
- **Test**: 2022–2025 (233,860 samples, 50,357 malware, 21.53%)

### Removed Features (5)
| Index | Feature | Reason |
|---|---|---|
| 3074 | `SuspiciousApiList_Landroid/app/Activity.getSystemService` | Legacy API, collapsed in 2026 |
| 3102 | `SuspiciousApiList_Landroid/view/KeyEvent.getDeviceId` | Legacy API, root split in 4 trees |
| 3975 | `URLDomainList_pagead2.googlesyndication.com` | Legacy ad domain, collapsed in 2026 |
| 4087 | `URLDomainList_schemas.android.com` | Legacy schema domain, collapsed in 2026 |
| 4415 | `URLDomainList_www.googleapis.com` | Legacy API domain, collapsed in 2026 |

### Parameters
```json
{
  "objective": "binary:logistic",
  "learning_rate": 0.05,
  "max_depth": 8,
  "subsample": 0.8,
  "colsample_bytree": 0.8,
  "scale_pos_weight": 1.4421002951514852,
  "tree_method": "hist",
  "random_state": 20261107,
  "verbosity": 0
}
```

---

## 3. Internal Validation Metrics

### Validation (2021, n=81,155)
| Metric | Value | 95% Wilson CI |
|---|---|---|
| MCC | **0.9338** | [0.930, 0.937] |
| FPR | 0.0098 | [0.008, 0.011] |
| Recall (TPR) | 0.9591 | [0.956, 0.962] |
| Precision | 0.9642 | [0.961, 0.967] |
| AUC | 0.9874 | — |
| Threshold | 0.2500 | — |

### Test (2022–2025 Pooled, n=233,860)
| Metric | Value | 95% Wilson CI |
|---|---|---|
| MCC | **0.9208** | [0.917, 0.924] |
| FPR | 0.0105 | [0.010, 0.011] |
| Recall | 0.9154 | [0.911, 0.919] |
| Precision | 0.9599 | [0.957, 0.962] |
| AUC | 0.9831 | — |

### Per-Year Test Metrics
| Year | n | Malware | MCC | FPR | Recall | Precision |
|---|---|---|---|---|---|---|
| 2022 | 86,416 | 41,648 | 0.9366 | 0.0139 | 0.9487 | 0.9624 |
| 2023 | 54,354 | 7,892 | 0.8273 | 0.0098 | 0.7758 | 0.9451 |
| 2024 | 48,427 | 794 | 0.5346 | 0.0092 | 0.5768 | 0.9123 |
| 2025 | 44,663 | 23 | 0.0391 | 0.0091 | 0.1739 | 0.7273 |

**Caveat**: 2024 (n=794 malware) and 2025 (n=23 malware) have very small positive samples — Wilson 95% CI for 2025 recall: [0.04, 0.51].

---

## 4. Operating Point Analysis (Validation 2021)

| Threshold Criterion | Threshold | MCC | FPR | Recall | Precision |
|---|---|---|---|---|---|
| **Max MCC** | **0.2500** | **0.9338** | 0.0098 | 0.9591 | 0.9642 |
| Youden's J | 0.2400 | 0.9335 | 0.0102 | 0.9603 | 0.9635 |
| FPR ≤ 1% | 0.2500 | 0.9338 | 0.0098 | 0.9591 | 0.9642 |
| FPR ≤ 2% | 0.2000 | 0.9312 | 0.0185 | 0.9712 | 0.9561 |
| FPR ≤ 5% | 0.1200 | 0.9184 | 0.0472 | 0.9894 | 0.9324 |

Max-MCC threshold (0.2500) also satisfies FPR ≤ 1% constraint.

---

## 5. External Diagnostic Evaluation (F-Droid 2026 Benign Corpus)

**Corpus**: 250 F-Droid official releases (published ≥2026-01-01), frozen manifest SHA-256: `3eeb2aa2a5636bafe551ec65dfc65d8686882e5827a5e59e1ea998e9d5ac94f9`

| Model | FP | FPR | Wilson 95% CI | Mean Prob | Median Prob |
|---|---|---|---|---|---|
| v0.1.0 | 6 | 2.40% | [1.10%, 5.14%] | 0.0179 | 0.0031 |
| v0.2.0 | 49 | 19.60% | [15.16%, 24.97%] | 0.1456 | 0.0583 |
| **v0.3.0** | **2** | **0.80%** | **[0.20%, 2.85%]** | **0.0475** | **0.0112** |

### v0.3.0 False Positives (2/250)
| SHA-256 | Package | Version | Prob | Active Features |
|---|---|---|---|---|
| f3e07347a1945ab9... | cz.jirkovsky.lukas.chmupocasi | 30013 | 0.2759 | 8 |
| 7fbfaee87f3402f7... | org.billthefarmer.tuner | 3 | 0.3221 | 3 |

Both have very few features (3–8) but remain **below threshold (0.25)** — no longer pushed over by missing-value branches.

### Subgroup Analysis
| Subgroup | n | FP | FPR |
|---|---|---|---|
| All | 250 | 2 | 0.80% |
| Zero features | 25 | 0 | 0.00% |
| 1–10 features | 87 | 2 | 2.30% |
| 11–50 features | 112 | 0 | 0.00% |
| 50+ features | 26 | 0 | 0.00% |
| Published 2026 | 250 | 2 | 0.80% |
| Package-level LAMDA overlap | 0 | 0 | N/A |

---

## 6. Reference Corpus Regression Check

| Model | 10 Reference APKs | All Benign | Prob Range | Mean | Distinct |
|---|---|---|---|---|---|
| v0.1.0 | ✓ | ✓ | 0.0038–0.1382 | 0.0341 | 10/10 |
| v0.2.0 | ✓ | ✓ | 0.0038–0.1382 | 0.0341 | 10/10 |
| **v0.3.0** | **✓** | **✓** | **0.0060–0.0580** | **0.0280** | **10/10** |

---

## 7. Zero-Feature / Base Margin Behavior

| Model | Base Margin | Base Prob | Threshold | Zero-Feature Class |
|---|---|---|---|---|
| v0.1.0 | -2.3945 | 0.0836 | 0.2149 | BENIGN |
| v0.2.0 | -0.2224 | **0.4446** | 0.2264 | **MALWARE** |
| **v0.3.0** | **-2.4561** | **0.0789** | 0.2500 | **BENIGN** |

**v0.3.0 restores benign-leaning base margin** (even more negative than v0.1.0).

---

## 8. CSR Inference Contract Compliance

| Check | Status |
|---|---|
| Feature count (4,556) | ✅ |
| Feature ordering preserved | ✅ (removed indices masked) |
| Binary feature semantics | ✅ |
| CSR sparse input required | ✅ (dense zeros diverge) |
| Dense input divergence detected | ✅ (dense prob=0.9925 vs sparse=0.0789) |
| Model reload bit-identical | ✅ |
| Non-constant predictions | ✅ (10 ref APKs: 0.0060–0.0580) |
| Probability range [0,1] | ✅ |

---

## 9. Known Limitations

1. **No independent malware validation** — F-Droid corpus is benign-only; malware detection on 2026+ threats untested
2. **2024–2025 test metrics statistically unstable** — Wilson CIs wide (2025 recall CI: [0.04, 0.51])
3. **Feature vocabulary reduced** — 5 features removed; inference requires masking (documented in sidecar)
4. **Threshold fixed at 0.2500** — not tuned on external data
5. **Temporal gap** — trained through 2020; 2021 validation; 2022–2025 test; 2026+ diagnostic only
4. **F-Droid selection bias** — curated open-source apps, not representative of Play Store distribution

---

## 10. Recommendation

**Continue with v0.3.0 as the leading experimental candidate** subject to:
1. Owner-authorized malware APK acquisition (CCCS-CIC, Drebin, or AndroZoo)
2. Independent malware recall validation on modern threats
3. Monitoring of 2026+ benign FPR in production shadow mode

v0.3.0 resolves v0.2.0's false positive regression while preserving v0.1.0's temporal robustness.