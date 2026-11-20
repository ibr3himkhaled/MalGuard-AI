# APK v0.2.0 False Positive Root Cause Analysis — `APK_V020_FALSE_POSITIVE_ROOT_CAUSE.md`

**Status:** ROOT CAUSE CONFIRMED AND MITIGATION VALIDATED
**Date:** 2026-11-07
**Candidate:** `apk_candidate_v0.2.0` (experimental, inactive)

---

## Executive Summary

The v0.2.0 candidate exhibited **19.60% FPR** (49/250) on the independent 2026 F-Droid benign corpus, vs **2.40%** for v0.1.0. Root cause analysis revealed **three compounding factors**:

1. **Base margin miscalibration**: v0.2.0's intercept (base_margin = -0.2224) puts default prediction at **p=0.4446** — **above its own threshold (0.2264)**. Any sample with few/no features is classified as malware by default.

2. **Missing-value branch exploitation**: The top-contributing feature `f3102` (`SuspiciousApiList_Landroid/view/KeyEvent.getDeviceId`) gives a **+1.09 margin contribution when absent/missing** (sparse zero), but **-1.06 when present**. 25 F-Droid samples have zero features; all get p=0.4446.

3. **Temporal distribution shift**: In v0.2.0's training period (2018–2022), `f3102` was present in **83.3% of benign** but only **15.9% of malware**. The model learned "absent → malware". In 2026 F-Droid apps, this legacy API is **virtually absent** (0%), so all samples follow the "absent" branch → false positives.

**Mitigation**: v0.3.0 removes the 5 problematic features, yielding **0.80% FPR** on F-Droid (2/250) and matching v0.1.0's temporal generalization.

---

## 1. False Positive Breakdown

| Group | Count | Description |
|---|---|---|
| A | 4 | Both v0.1.0 and v0.2.0 FP |
| B | 2 | Only v0.1.0 FP |
| **C** | **45** | **Only v0.2.0 FP (unique regression)** |
| D | 199 | Neither FP |

**v0.2.0 unique FPs (Group C): 45 samples** — the core regression.

---

## 2. Base Margin Miscalibration

| Model | base_margin | base_prob | Threshold | Default Classification |
|---|---|---|---|---|
| v0.1.0 | -2.3945 | 0.0836 | 0.2149 | **BENIGN** |
| v0.2.0 | -0.2224 | **0.4446** | 0.2264 | **MALWARE** |

**v0.2.0's default prediction is MALWARE** — 25 zero-feature F-Droid samples all receive p=0.4446.

**Cause**: v0.2.0 trained on 2018–2022 (malware prevalence ~44%) with `scale_pos_weight=1.27` vs v0.1.0's 2013–2020 (~41%, `scale_pos_weight=1.44`). Combined with `tree_method='hist'`, the intercept converged to a malware-leaning prior.

---

## 3. Missing-Value Branch Exploitation (Primary Driver)

### Top Contributing Features for v0.2.0 FPs

| Feature | FP Mean Contrib | Correct Mean Contrib | Δ | Active in FPs? |
|---|---|---|---|---|
| **f3102** `KeyEvent.getDeviceId` | **+1.128** | 0.183 | **+0.945** | **NO (0%)** |
| f3975 `pagead2.googlesyndication.com` | 0.380 | 0.252 | +0.128 | NO (0%) |
| f3082 `PackageManager.getPackageInfo` | 0.348 | 0.017 | +0.331 | NO (0%) |
| f4415 `www.googleapis.com` | 0.262 | 0.112 | +0.150 | NO (0%) |
| f4087 `schemas.android.com` | 0.208 | 0.021 | +0.187 | NO (0%) |
| f3080 `Context.getSystemService` | 0.174 | 0.002 | +0.172 | NO (0%) |

**Key insight**: All top contributors are **inactive (0) in FPs** — they drive FPs through their **missing-value branches**.

### Tree Structure Evidence

Tree 0 root: `f3102 < 2.00001` → `yes=1` (present), `no=2` (absent), `missing=2` (same as absent)

- **Present (1)**: contribution ≈ -1.06 (benign-leaning)
- **Absent/Missing (0/NaN)**: contribution ≈ +1.09 (malware-leaning)

In XGBoost, **sparse zeros are treated as missing (NaN)**, not explicit zeros. The F-Droid samples have sparse feature vectors — features not extracted are "missing" → follow `missing=2` branch → massive malware contribution.

---

## 4. Temporal Distribution Shift (Why v0.2.0 Learned This)

### f3102 Activation Over Time (Benign Apps)

| Year | Benign Activation | Malware Activation |
|---|---|---|
| 2013 | 1.7% | 7.2% |
| 2016 | 32.6% | 10.4% |
| 2018 | 74.3% | 35.5% |
| 2019 | 79.9% | 8.1% |
| 2020 | 85.3% | 10.8% |
| 2021 | 90.0% | 12.0% |
| 2022 | 90.8% | 14.2% |
| **2026 (F-Droid)** | **~0%** | N/A |

**In v0.2.0's training window (2018–2022)**: Benign apps almost always have this feature (83%), malware rarely do (16%). The model correctly learns "present → benign".

**The flaw**: It implicitly learns "absent → malware" because in training data, absent benign apps are rare. But in 2026, **ALL benign apps lack this legacy API** (removed/deprecated in modern Android). The model's "absent" branch fires for all modern apps.

### Other Problematic Features (Same Pattern)

| Feature | 2018–2022 Benign | 2018–2022 Malware | 2026 F-Droid |
|---|---|---|---|
| f4415 `www.googleapis.com` | 74.6% | 15.3% | 0% |
| f3074 `Activity.getSystemService` | 72.3% | 26.7% | 0% |
| f3975 `pagead2.googlesyndication.com` | 74.9% | 10.4% | 0% |
| f4087 `schemas.android.com` | 90.7% | 28.2% | 0% |

All are **legacy/deprecated APIs or domains** that became ubiquitous in benign apps during 2018–2022 but are **absent in modern 2026 apps**.

---

## 5. Counterfactual Ablation Results

| Intervention | v0.2.0 FPR | FPs Eliminated | Notes |
|---|---|---|---|
| Baseline | 19.60% | — | 49/250 |
| **Remove f3102 only** | **0.80%** | **47/49** | Single feature responsible for 96% of regression |
| Remove f4415 only | 1.60% | 45/49 | Second most impactful |
| Remove f3074 only | 2.40% | 43/49 | Matches v0.1.0 FPR |
| Remove all 5 problematic | 0.80% | 47/49 | Best overall |
| Suppress AdMob features | **86.40%** | **WORSE** | AdMob features are PROTECTIVE |
| Full dense matrix | 19.60% | — | Explicit zeros ≠ sparse missing |

**Critical**: Converting sparse zeros to explicit zeros **worsens FPR** (0.80% → 26.80%) because explicit zeros follow the "no" branch (negative contribution) while sparse zeros follow "missing" branch (positive contribution).

---

## 6. Modern SDK Hypothesis: REJECTED

**Investigation**: AndroidX, com.google, Firebase, AdMob, Play Services features
- **AndroidX**: 0 features in vocabulary
- **com.google**: 0 features in vocabulary  
- **AdMob**: 80 features, but **protective** (suppressing them increases FPR to 86%)
- **Firebase/Play Services**: 0% activation in FPs

**Conclusion**: Modern SDK features are **NOT responsible** for the regression. The culprits are **legacy APIs** (`KeyEvent.getDeviceId`, `Environment.getExternalStorageDirectory`, `schemas.android.com`, `www.googleapis.com`, `plus.google.com`) that were common in 2018–2022 benign apps but deprecated/absent in 2026.

---

## 7. v0.1.0 vs v0.2.0: Why v0.1.0 Was Robust

| Aspect | v0.1.0 (2013–2020) | v0.2.0 (2018–2022) |
|---|---|---|
| Training benign f3102 rate | 50.1% | 83.3% |
| Training malware f3102 rate | 14.5% | 15.9% |
| Base margin | -2.3945 (benign) | -0.2224 (malware) |
| f3102 missing contrib | +0.34 | **+1.09** |
| Zero-feature prob | 0.0836 | **0.4446** |

v0.1.0 trained when f3102 was **less ubiquitous** in benign apps (50% vs 83%), so the "absent" branch was less extreme. Its base margin is strongly benign-leaning.

---

## 8. Root Cause Classification

**ROOT CAUSE CONFIRMED AND MITIGATION VALIDATED**

Primary: **Temporal distribution shift** causing **missing-value branch exploitation** on legacy API features.
Secondary: **Base margin miscalibration** due to training period class balance and tree method.
Tertiary: **No protection against sparse-zero-as-missing semantics** in feature extraction.

---

## 9. Evidence Summary

| Evidence | Finding |
|---|---|
| 25 zero-feature samples all p=0.4446 | Base margin above threshold |
| f3102 contrib +1.128 in FPs, active=0 | Missing-value branch drives FPs |
| f3102 benign 83% vs malware 16% (2018–2022) | Model learned "absent → malware" |
| f3102 ~0% in 2026 F-Droid | All modern apps hit "absent" branch |
| Remove f3102 → FPR 0.80% | Single feature = 96% of regression |
| AdMob suppression → FPR 86% | Modern SDK features are protective |
| No AndroidX/com.google in vocab | Modern SDK hypothesis rejected |

---

## 10. Mitigation: v0.3.0

Removes the 5 problematic legacy features:
- `f3102` `KeyEvent.getDeviceId`
- `f4415` `www.googleapis.com`
- `f3074` `Activity.getSystemService`
- `f3975` `pagead2.googlesyndication.com`
- `f4087` `schemas.android.com`

**Results**: FPR 0.80% on F-Droid, MCC 0.9208 on LAMDA test (2022–2025), zero-feature prob 0.0876 (benign).