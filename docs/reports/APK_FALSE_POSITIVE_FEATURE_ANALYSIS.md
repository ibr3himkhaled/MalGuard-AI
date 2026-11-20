# APK False Positive Feature Analysis — `APK_FALSE_POSITIVE_FEATURE_ANALYSIS.md`

**Date:** 2026-11-07
**Dataset:** 250 F-Droid benign apps (2026), frozen manifest SHA-256: `3eeb2aa2a5636bafe551ec65dfc65d8686882e5827a5e59e1ea998e9d5ac94f9`

---

## 1. Feature Activation Statistics

### Overall Activation Rates (v0.2.0 FPs vs Correct Benign)

| Metric | FPs (n=49) | Correct (n=201) | All (n=250) |
|---|---|---|---|
| Mean active features | 8.2 | 32.8 | 28.0 |
| Median active features | 0 | 31 | 26 |
| Zero-feature samples | 25 (51%) | 0 (0%) | 25 (10%) |

**Striking**: 51% of v0.2.0 FPs have **zero active features** vs 0% of correct samples.

---

## 2. Top Enriched Features in FPs (Fisher's Exact, BH-FDR)

No features reached FDR < 0.05 due to small FP sample size. Top nominal enrichments:

| Feature | FP Rate | Correct Rate | Enrichment | p-value | FDR |
|---|---|---|---|---|---|
| `URLDomainList_s3.amazonaws.com` | 2.0% | 0.0% | ∞ | 0.020 | 1.000 |
| `IntentFilterList_android.intent.action.CALL_BUTTON` | 2.0% | 0.0% | ∞ | 0.020 | 1.000 |
| `RequestedPermissionList_android.permission.READ_PRIVILEGED_PHONE_STATE` | 2.0% | 0.0% | ∞ | 0.020 | 1.000 |
| `HardwareComponentsList_android.hardware.location` | 2.0% | 0.5% | 4.1x | 0.038 | 1.000 |

**Note**: These are rare features (1-2 FP samples). The main drivers are **ubiquitous missing features** (see below).

---

## 3. SHAP-like Contribution Analysis (Per-Sample)

### Mean Positive Contribution (FP vs Correct)

| Feature | FP Mean +Contrib | Correct Mean +Contrib | Δ | Activation in FPs |
|---|---|---|---|---|
| **f3102** `KeyEvent.getDeviceId` | **1.128** | 0.183 | **+0.945** | **0%** |
| f3975 `pagead2.googlesyndication.com` | 0.380 | 0.252 | +0.128 | 0% |
| f3082 `PackageManager.getPackageInfo` | 0.348 | 0.017 | +0.331 | 0% |
| f3086 `Environment.getExternalStorageDir` | 0.302 | 0.032 | +0.270 | 0% |
| f4415 `www.googleapis.com` | 0.262 | 0.112 | +0.150 | 0% |
| f4087 `schemas.android.com` | 0.208 | 0.021 | +0.187 | 0% |
| f3080 `Context.getSystemService` | 0.174 | 0.002 | +0.172 | 0% |
| f3074 `Activity.getSystemService` | 0.097 | 0.013 | +0.084 | 0% |
| f2646 `support.v4.view.accessibility` | 0.085 | 0.026 | +0.059 | 0% |

**All top 10 contributors are INACTIVE (0%) in FPs** — they drive FPs via missing-value branches.

### Mean Negative Contribution (Protective in Correct)

| Feature | Correct Mean -Contrib | FP Mean -Contrib | Δ |
|---|---|---|---|
| f3102 `KeyEvent.getDeviceId` | -0.793 | -0.018 | -0.775 |
| f2283 `READ_PHONE_STATE` | -0.523 | -0.721 | +0.198 |
| f3096 `TelephonyManager` | -0.194 | -0.178 | -0.016 |
| f3074 `Activity.getSystemService` | -0.164 | -0.008 | -0.156 |

In correct samples, f3102 is often **present** → follows "yes" branch → negative (benign) contribution. In FPs, it's absent → follows "missing" branch → positive (malware) contribution.

---

## 4. Modern SDK Feature Groups: Activation in FPs

| Group | Features | FP Any Active | Correct Any Active |
|---|---|---|---|
| AndroidX | 0 | 0% | 0% |
| com.google | 0 | 0% | 0% |
| AdMob/Ads | 87 | 0% | 2% |
| Firebase | 59 | 0% | 0.5% |
| Play Services | 21 | 0% | 6.5% |
| Material | 1 | 0% | 0% |
| Kotlinx | 0 | 0% | 0% |

**Zero activation in FPs for all modern SDK groups**. These features do not exist in the F-Droid apps' feature vectors (legacy LAMDA vocabulary predates most modern SDKs).

---

## 5. Problematic Legacy Features: Training vs Deployment

| Feature | 2018–2022 Benign | 2018–2022 Malware | 2026 F-Droid Benign | Shift |
|---|---|---|---|---|
| f3102 `KeyEvent.getDeviceId` | 83.3% | 15.9% | ~0% | **Collapsed** |
| f4415 `www.googleapis.com` | 74.6% | 15.3% | ~0% | **Collapsed** |
| f3074 `Activity.getSystemService` | 72.3% | 26.7% | ~0% | **Collapsed** |
| f3975 `pagead2.googlesyndication.com` | 74.9% | 10.4% | ~0% | **Collapsed** |
| f4087 `schemas.android.com` | 90.7% | 28.2% | ~0% | **Collapsed** |

All five features were **ubiquitous in 2018–2022 benign apps** but **absent in 2026 apps** (deprecated APIs, legacy domains).

---

## 6. Ablation Experiment Results

| Experiment | v0.2.0 FPR | Δ FPR | v0.1.0 FPR | Notes |
|---|---|---|---|---|
| Baseline | 19.60% | — | 2.40% | — |
| Remove f3102 | **0.80%** | **-18.8pp** | 2.40% | 96% of regression |
| Remove f4415 | 1.60% | -18.0pp | 2.40% | |
| Remove f3074 | 2.40% | -17.2pp | 2.40% | Matches v0.1.0 |
| Remove f3975 | 14.80% | -4.8pp | 2.40% | |
| Remove f4087 | 17.60% | -2.0pp | 2.40% | |
| Remove all 5 | **0.80%** | **-18.8pp** | 2.40% | Best |
| Suppress AdMob | **86.40%** | **+66.8pp** | 25.20% | **WORSE** |
| Dense matrix (explicit zeros) | 19.60% | 0 | 2.40% | Sparse zeros ≠ explicit zeros |

**Key**: AdMob/ad features are **protective** — they appear in correct benign apps and their missing-value branches give negative contributions.

---

## 7. Feature Stability Analysis (LAMDA Training Data)

| Feature | Benign CV (2013–2025) | Classification |
|---|---|---|
| f3102 `KeyEvent.getDeviceId` | **2.31** | **UNSTABLE** |
| f4415 `www.googleapis.com` | **1.87** | **UNSTABLE** |
| f3074 `Activity.getSystemService` | **1.42** | **UNSTABLE** |
| f3975 `pagead2.googlesyndication.com` | **2.05** | **UNSTABLE** |
| f4087 `schemas.android.com` | **1.18** | **UNSTABLE** |
| f2283 `READ_PHONE_STATE` | 0.31 | Stable |
| f3096 `TelephonyManager` | 0.28 | Stable |
| AdMob features | 0.15–0.45 | Stable |

**CV = coefficient of variation of benign activation rate across years**. Features with CV > 0.5 are temporally unstable and should not be relied upon for cross-era generalization.

---

## 8. Tree-Level Evidence

### f3102 Split Behavior (v0.2.0)

| Tree | Depth | Split | Yes (present) | No (absent) | Missing |
|---|---|---|---|---|---|
| 0 | 0 | f3102 < 2.00001 | Node 1 | Node 2 | **Node 2** |
| 2 | 0 | f3102 < 2.00001 | Node 1 | Node 2 | **Node 2** |
| 3 | 0 | f3102 < 2.00001 | Node 1 | Node 2 | **Node 2** |
| 4 | 0 | f3102 < 2.00001 | Node 1 | Node 2 | **Node 2** |

**4 of 500 trees use f3102 as ROOT split** — massive influence. Missing follows same branch as absent (Node 2).

### Contribution Verification

| Input | Margin | Prob | f3102 Contrib |
|---|---|---|---|
| All sparse zeros (missing) | -0.2224 | 0.4446 | **+1.0945** |
| f3102=1 (explicit) | -1.8742 | 0.1334 | -1.0634 |
| f3102=0 (explicit zero) | -1.8742 | 0.1334 | -1.0634 |

**Sparse zeros ≠ explicit zeros** in XGBoost. Sparse = missing → missing branch. Explicit zero = present with value 0 → no branch.

---

## 9. Conclusion

**The false positive regression is driven by 5 legacy features** that:
1. Were ubiquitous in 2018–2022 benign apps (70–90%)
2. Are absent in 2026 apps (deprecated/removed from Android)
3. Have missing-value branches that contribute +0.9 to +1.1 margin
4. Are root splits in multiple trees (amplified effect)
4. Cause base margin to be malware-leaning (0.4446)

**Modern SDK features (AndroidX, com.google, Firebase, AdMob) are NOT involved** — they show 0% FP activation and some are protective.

**Removing the 5 problematic features eliminates 96% of the regression** (FPR 19.60% → 0.80%).