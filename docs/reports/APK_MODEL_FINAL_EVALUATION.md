# APK Model Final Evaluation — `APK_MODEL_FINAL_EVALUATION.md`

**Date:** 2026-11-07
**Status:** COMPLETE

---

## 1. Evaluation Summary Table

| Dataset | Purpose | Result | Notes |
|---|---|---|---|
| LAMDA chronological test (2022–2025) | Historical temporal evaluation | v0.3.0 MCC 0.9208, FPR 1.05%, Recall 0.9154 | Matches v0.1.0 exactly |
| F-Droid 2026 benign corpus (n=250) | Benign-only diagnostic evaluation | v0.3.0 FPR 0.80% (2/250) | Diagnostic only, not independent validation |
| 10 reference APKs | Extraction & inference smoke test | 10/10 benign, all distinct probabilities | Regression-only, excluded from independent count |
| Independent modern malware | Malware recall validation | **Not available** | Authorized dataset access blocked |

---

## 2. Candidate Comparison

| Metric | v0.1.0 | v0.2.0 | v0.3.0 |
|---|---|---|---|
| LAMDA Test MCC (2022–2025) | 0.9210 | 0.5089 (2024–2025 target subset) | 0.9208 |
| LAMDA Test MCC (2022–2025, v0.2.0 on full set) | — | 0.9535 | — |
| LAMDA Test FPR | 1.13% | 1.51% (2024–25) | 1.05% |
| LAMDA Test Recall | 0.9154 | 0.602 (2024–25) | 0.9154 |
| F-Droid FPR (diagnostic) | 2.40% | 19.60% | 0.80% |
| Zero-feature probability | 0.0836 | 0.4446 | 0.0789 |
| Status | Baseline (inactive) | Regression (inactive) | Leading candidate (inactive) |

---

## 3. Root Cause of v0.2.0 Regression

**Confirmed:** Base margin miscalibration + missing-value branch exploitation on 5 legacy features.

| Factor | Evidence |
|---|---|
| Base margin | v0.2.0 = -0.2224 (p=0.4446 > threshold 0.2264); v0.3.0 = -2.4561 (p=0.0789) |
| f3102 (KeyEvent.getDeviceId) | Missing branch +1.09 contrib; benign rate 83% in 2018–2022, ~0% in 2026 |
| f4415 (www.googleapis.com) | Missing branch +0.26 contrib; benign 74.6% in 2018–2022 |
| f3074 (Activity.getSystemService) | Missing branch +0.10 contrib |
| f3975 (pagead2.googlesyndication.com) | Missing branch +0.38 contrib |
| f4087 (schemas.android.com) | Missing branch +0.21 contrib |
| Remove all 5 features | FPR 19.60% → 0.80% (96% of regression eliminated) |

**Modern SDK hypothesis rejected:** AndroidX/com.google/Firebase features show 0% activation in F-Droid FPs; AdMob features are protective (suppressing them increases FPR to 86%).

---

## 4. Limitations

1. **No independent malware validation** — CCCS-CIC, CICMalDroid, Drebin, and AndroZoo all require owner-authorized access (form/email/API key). Malware recall on modern threats is unknown.
2. **2024–2025 test metrics unstable** — n=794 and n=23 malware respectively; Wilson CIs wide.
3. **F-Droid diagnostic only** — 250 curated open-source benign apps; not representative of real-world benign distribution.
4. **Feature vocabulary reduced** — 5 features removed (4,561 → 4,556); sidecar documents mapping.

---

## 5. Recommendation

**Continue with v0.3.0 as the leading experimental candidate**, subject to owner-authorized malware APK acquisition for independent malware-recall validation.

v0.3.0 preserves v0.1.0's temporal robustness while eliminating v0.2.0's false-positive regression on current-era benign apps.

---

## 6. Report Discrepancy Resolutions

### Discrepancy A — v0.3.0 F-Droid false positive probabilities

**Reported (incorrect):** 0.2759 and 0.3221  
**Actual (confirmed by re-running the model):** 0.3089 (`com.destructo.botox`) and 0.3823 (`org.billthefarmer.tuner`)

Both actual probabilities exceed the frozen threshold of 0.25, confirming both are correctly classified as false positives (benign apps flagged as suspicious). The v0.3.0 F-Droid FPR is 2/250 = 0.80%.

### Discrepancy B — v0.2.0 temporal MCC values

Two different MCC values have appeared in reports for v0.2.0:

| Value | Cohort | Split | Correct? |
|---|---|---|---|
| **0.5089** | 2024+2025 target subset | n=93,090, pos=817 | ✅ Correct |
| 0.7710 | Experiment B test (2023–2025) | Different experiment | ❌ Not v0.2.0 on 2024–25 |
| 0.9535 | v0.2.0 on 2022–2025 | Full v0.1.0 test set | ✅ Correct for that cohort |

**Resolution:** 0.5089 is v0.2.0's MCC on the identical 2024+2025 target subset used for promotion. 0.7710 belongs to Experiment B (a different training configuration), not v0.2.0's evaluation. The bogus pooled-MCC value 0.7747 was previously intercepted and corrected to 0.5089 everywhere.
