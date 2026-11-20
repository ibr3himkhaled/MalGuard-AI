# APK Temporal Drift Analysis — `APK_TEMPORAL_DRIFT_ANALYSIS.md`

**Status:** COMPLETE — DRIFT QUANTIFIED, ROOT-LEVEL FEATURE PATTERNS IDENTIFIED
**Date:** 2026-11-06
**Data:** LAMDA Baseline 1,008,381 rows × 4,561 binary features (CSR). Machine-readable outputs in `experiments/apk_candidate/v020/`.

## 1. Class Prevalence by Year (measured)

| Year | n | Malware | Prevalence |
|---|---|---|---|
| 2013 | 86,431 | 44,383 | 51.4% |
| 2014 | 101,183 | 45,756 | 45.2% |
| 2016 | 109,193 | 45,134 | 41.3% |
| 2017 | 99,144 | 21,359 | 21.5% |
| 2018 | 104,292 | 39,350 | 37.7% |
| 2019 | 91,050 | 41,585 | 45.7% |
| 2020 | 102,073 | 46,355 | 45.4% |
| 2021 | 81,155 | 35,627 | 43.9% |
| 2022 | 86,416 | 41,648 | 48.2% |
| 2023 | 54,354 | 7,892 | 14.5% |
| 2024 | 48,427 | 794 | **1.64%** |
| 2025 | 44,663 | 23 | **0.05%** |

Two structural problems for evaluation in 2024–2025:
1. **Positive-class collapse**: 794 malware in 2024, only **23 malware in 2025** — any 2025 recall metric carries an irreducibly-large uncertainty (95% CI on recall with n=23 is at best ±19 pp even at observed recall 1.0).
2. **Covariate shift** (below) degrades the model on new-year samples of *both* classes.

## 2. Feature Activation Drift (PSI vs 2013–2020 training baseline)

Mean per-feature Population Stability Index per year (CSR means; features always-active in both periods yield degenerate NaN and are excluded by construction):

| Year | Benign mean-PSI | Malware mean-PSI |
|---|---|---|
| 2013 (base) | 0.036 | 0.034 |
| 2018 | 0.004 | 0.023 |
| 2021 | (degenerate) | 0.048 |
| 2022 | 0.058 | 0.017 |
| 2023 | 0.086 | 0.055 |
| 2024 | 0.116 | 0.105 |
| 2025 | 0.124 | 0.175 |

**Drift is monotonic after 2022 in BOTH classes**, and by 2024–2025 exceeds typical "major shift" PSI thresholds (0.25 cumulative on any single feature would be dramatic; the *mean per-feature* 0.1–0.17 means many individual features have large PSI).

## 3. Top Drifting Feature Groups (with official vocabulary names)

For every test year, the **same modern-SDK token group** dominates:

| Token | p in 2013–2020 | p 2022 | p 2023 | p 2024 | p 2025 |
|---|---|---|---|---|---|
| `RequestedPermissionList_com.google…` (f2382) | 0.000 | 0.46·0.47 | 0.63; 0.23(mal) | 0.67; 0.46(mal) | 0.67; 0.57(mal) |
| `RequestedPermissionList_android….…` (f2263) | 0.000 | — | 0.51; 0.14(mal) | 0.71; 0.43(mal) | 0.72; 0.74(mal) |
| `SuspiciousApiList_Landroidx/core…` (f3109) | 0.000 | 0.33 | 0.49; 0.14(mal) | 0.53; 0.24(mal) | — |
| `IntentFilterList_androidx.profil…` (f1894) | 0.000 | — | — | 0.54; 0.23(mal) | 0.66; 0.52(mal) |
| `BroadcastReceiverList_androidx.p…` (f1402) | 0.000 | — | — | 0.54; 0.23(mal) | 0.66; 0.52(mal) |
| `URLDomainList_admob-gmats.uc.r.a…` (f3167) | 0.000 | 0.31 | — | — | — |
| `URLDomainList_ns.adobe.com` (f3928) | 0.019 | 0.63 | — | — | — |
| `IntentFilterList_androidx.work.d…` (f1897) | 0.002 | 0.40 | — | — | — |

Single-feature PSI values reach **PSI ≈ 10** in 2024/2025 (e.g., f2263 in 2025 benign PSI=10.71, f2263 in 2025 malware PSI=10.98).

### Interpretation

1. **The drift is real, systematic, and grows with sample year** — it is not an artifact of class label noise.
2. Identical modern-SDK feature appearances in both classes in later years means these tokens are **non-discriminative once drifted** (activation nearly equal in malware and benign) — parameter re-tuning alone will not restore their signal.
3. The top drifting tokens come from "Benign-market-SDK packing" style semiotic components mentioned in the LAMDA vocabulary: androidx artifacts, admob/adobe endpoints, used permission lists — these are characteristic of **modern app toolchains** that disappear from static BoW when the training era excludes 2013-era apps.
4. This pattern explains the v0.1.0 temporal collapse better than a pure class-prevalence artifact: modern-period samples land in training-unseen regions of the binary feature space.

## 4. What Does NOT Change

- Total feature dimensionality is constant (4,561).
- Vocabulary ordering is fixed; this analysis never modified features.
- Older-era drift is small (2013–2019 PSI ≈ 0.004–0.03) and non-cumulative.

## 5. Consequences for Training Design (feeding Experiments B and C)

- **Experiment B** (train 2013–2021) moves the decision boundary's reference year forward by only 1 year (2021 PSI still low); it is expected to help somewhat on 2023 but little on 2024–2025.
- **Experiment C** (train 2018–2022) concentrates training on modern-era samples near the target regime; its validation (2023) is a stronger temporal match to 2024–2025.
- **Feature-retention rule**: PSI-shift alone does not justify dropping features (explicit task constraint). Features must remain intact; selection changes require experiment-level evidence elsewhere.

## 6. Files

- `experiments/apk_candidate/v020/drift_analysis.json` — per-year n/positives/prevalence, top-20 PSI features per year/class, mean PSI values.
- `experiments/apk_candidate/v020/split_integrity.json` — leakage checks per experiment (0 duplicates, 0 overlap).
