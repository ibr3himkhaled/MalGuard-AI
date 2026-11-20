# v0.1.0 vs v0.2.0 External Comparison — `APK_V010_V020_EXTERNAL_COMPARISON.md`

**Date:** 2026-11-07
**Corpus:** 250 F-Droid official releases (≥2026-01-01), benign-only
**Manifest SHA-256:** `3eeb2aa2a5636bafe551ec65dfc65d8686882e5827a5e59e1ea998e9d5ac94f9`
**Update (2026-11-08):** the malware side of this comparison was later partly addressed by a 30-sample MalwareBazaar batch (`APK_V030_MALWARE_EVALUATION.md`); it is not a validation study and does not change the benign-side conclusions here.

---

## 1. Direct Comparison Table

| Metric | v0.1.0 | v0.2.0 | Δ (v0.2.0 − v0.1.0) | Interpretation |
|---|---|---|---|---|
| Threshold | 0.2149 | 0.2264 | +0.0115 | v0.2.0 uses slightly higher threshold |
| n (benign) | 250 | 250 | — | Identical frozen corpus |
| True Negatives | 244 | 201 | **−43** | v0.2.0 misclassifies 43 more benign apps |
| False Positives | 6 | 49 | **+43** | v0.2.0 FPR **8.2× higher** |
| FPR | 2.40% | 19.60% | **+17.2 pp** | Significant regression |
| FPR Wilson 95% CI | [1.10%, 5.14%] | [15.16%, 24.97%] | — | Non-overlapping CIs → statistically significant |
| TNR (Specificity) | 97.60% | 80.40% | **−17.2 pp** | v0.2.0 much less specific |
| Median probability | 0.0031 | 0.0583 | **+19×** | Systematic upward shift |
| Mean probability | 0.0179 | 0.1456 | **+8.1×** | |

---

## 2. Does v0.2.0 Improve External Malware Recall?

**UNKNOWN / NOT TESTED** — No authorized malware APK binaries could be obtained (see `APK_EXTERNAL_DATASET_SOURCE_RESEARCH.md`). Malware-recall validation is **blocked by data access**.

---

## 3. Does v0.2.0 Reduce False Positives?

**NO — OPPOSITE EFFECT.** v0.2.0 **increases FPR from 2.4% to 19.6%** on this independent benign corpus. The regression is large (17.2 pp), statistically significant (non-overlapping Wilson CIs), and systematic (entire probability distribution shifts up).

---

## 4. Does v0.2.0 Improve MCC?

**UNDEFINED** — MCC requires both classes; benign-only corpus has no malware samples.

---

## 5. Does v0.2.0 Preserve Useful Benign Classification?

**NO.** v0.2.0 produces 49 false positives out of 250 benign apps (1 in 5). v0.1.0 produces only 6 (1 in 42). The false-positive burden makes v0.2.0 **unusable for deployment** on current-era benign apps without retraining or threshold adjustment (which is prohibited by the experimental protocol).

---

## 6. Consistency Across Data Sources

Only one source (F-Droid) was accessible. Within this source:
- All 250 apps are 2026 releases
- All 250 are unique packages
- No LAMDA overlap
- The FPR regression is uniform across the corpus (no subgroup where v0.2.0 outperforms v0.1.0)

---

## 7. Overfitting to LAMDA's Temporal Distribution?

**EVIDENCE OF OVERFITTING / POOR GENERALIZATION TO MODERN BENIGN APPS.**

| Model | LAMDA Training Period | LAMDA Val Period | External (2026 benign) FPR |
|---|---|---|---|
| v0.1.0 | 2013–2020 | 2021 | **2.40%** |
| v0.2.0 | 2018–2022 | 2023 | **19.60%** |

Key observations:
- v0.2.0 trained on **more recent data (2018–2022)** but evaluates **worse** on **even more recent benign apps (2026)**.
- The "modern-SDK" feature drift identified in `APK_TEMPORAL_DRIFT_ANALYSIS.md` (`androidx.*`, `com.google.*`, admob tokens active at 40–72% in 2022–2025 apps of **both classes**) means these features became **non-discriminative** — present in almost all modern apps regardless of label.
- v0.2.0, trained on the era where these tokens first surged, likely learned **spurious associations** between modern-SDK tokens and malware (because malware prevalence was higher in that era). When applied to 2026 benign apps where the same tokens are ubiquitous, it fires falsely.
- v0.1.0, trained earlier (2013–2020), never saw these tokens at high frequency; they remain rare/absent in its learned trees (splits at `< 2.00001` on binary features), so they don't trigger false positives.

This is a classic **temporal overfitting / distribution shift** failure: the model learned era-specific correlations that don't hold in the next era.

---

## 8. Mandatory Result Category

**BLOCKED BY DATA ACCESS** (malware side) + **PARTIAL VALIDATION** (benign side shows **regression**).

Per §12: *"A benign-only evaluation is useful as a limited false-positive sanity check, but it must never be presented as successful malware detection validation."*

The benign-only FPR sanity check **reveals a significant regression in v0.2.0** that was not visible on the LAMDA temporal test set (which only went to 2024–2025, and had only 23 malware in 2025).

---

## 9. Recommendation

**Keep v0.1.0 as the safer experimental baseline. Do not promote v0.2.0.**

Rationale:
- v0.1.0 maintains low FPR (2.4%) on independent 2026 benign apps — robust to temporal drift.
- v0.2.0 shows 19.6% FPR on the same corpus — an 8× regression indicating poor generalization to the current benign distribution.
- Malware-side external validation remains blocked; no evidence that v0.2.0's LAMDA MCC improvement (0.4292 → 0.5089 on 2024+2025) translates to real malware recall.
- The root cause is likely **temporal overfitting to modern-SDK tokens** that became non-discriminative post-2022.

**Next steps (owner decision required):**
1. Obtain authorized malware APK binaries (CCCS-CIC form / Drebin email / AndroZoo key application).
2. Retrain with explicit temporal-robustness regularization (e.g., feature PSI filtering, domain-adversarial training, or reweighting to downweight era-specific tokens).
3. Re-evaluate on independent corpus once malware access is granted.

---

## 10. Artifact Preservation Verification

All protected artifacts remain byte-identical:
- `experiments/apk_candidate/apk_candidate_v0.1.0.joblib` — SHA-256 `38235f88…`
- `experiments/apk_candidate/apk_candidate_v0.1.0.json` — SHA-256 `7bcb80e9…`
- `experiments/apk_candidate/apk_candidate_v0.2.0.joblib` — SHA-256 `7b8a6431…`
- `experiments/apk_candidate/apk_candidate_v0.2.0.json` — SHA-256 `645d1434…`
- Production Win32/Win64/ELF/Universal models — untouched

No model activated. No threshold changed. No commits/pushes.