# APK LAMDA APKTool Differential Results (Final)

**Status:** complete  
**Date:** 2026-11-04  
**Phase:** Android APK dedicated candidate program — LAMDA feature parity spike  
**Final acceptance status:** A — OFFICIAL LAMDA EXTRACTION PARITY VERIFIED ON REFERENCE CORPUS  

---

## 1. Objective

Compare MalGuard's apktool-based LAMDA extraction backend against the original LAMDA extraction pipeline (from GitHub `iqsec-lab/lamda`, commit `7728bfaf`) using 10 legally redistributable APK samples. Both pipelines independently process identical APK files and produce 4,561-dimensional feature vectors compared element by element.

---

## 2. Reference Implementation

| Item | Value |
|---|---|
| Repository | `https://github.com/iqsec-lab/lamda` |
| Commit SHA | `7728bfafcd5539a286b5f8c47b6f1e3b2d1f4249` |
| Extractor | `code/dataset_preparation/drebin-feature-extractor/extractor.py` |
| PScout mapping | `code/dataset_preparation/drebin-feature-extractor/PScount/SmallCasePScoutPermApiDict.json` |
| apktool version | 2.9.3 |
| apktool SHA-256 | `7956eb04194300ce0d0a84ad18771eebc94b89fb8d1ddcce8ea4c056818646f4` |
| Java runtime | 1.8.0_503 |

The official `SmaliFeatures` class was used **unchanged** — no modifications were made to force compatibility. The MalGuard apktool backend imports and calls this same class.

---

## 3. Reference APK Corpus

10 legally redistributable Android APKs from GitHub releases. **These are NOT LAMDA dataset samples** — they are externally sourced open-source applications used for differential verification only.

| # | APK | SHA-256 | Size | DEX Files | Source |
|---|---|---|---:|---:|---|
| 1 | AdAway.apk | `09f8e1528a53e5ffad59e57a174e90d4e10c5092bf4f6a60ab6594f046614417` | 13,955,875 | 1 | AdAway/AdAway |
| 2 | Auditor.apk | `f54d47ae7f57871906020d5dc1c32ef44913ca18cf79a6771d812a9c9e012bca` | 3,141,714 | 1 | GrapheneOS/Auditor |
| 3 | Fanqiang.apk | `04dedb646c4fb38cc59af9f2f2483381a0999e523a66b0a1e4c3f7e1c628bd7a` | 46,311,688 | 2 | bannedbook/fanqiang |
| 4 | K-9_Mail.apk | `6b80ec681f0c882ca334f4d533778e6e50e814ee214db798d9e129a369a85af4` | 10,895,261 | 2 | k9mail/k-9 |
| 5 | Matsuri.apk | `2286dd1aae542b6b76aada172a3023028d9423162526940316b610faffa4fd90` | 16,029,109 | 2 | MatsuriDayo/Matsuri |
| 6 | NewPipe.apk | `18447bfb1e06d113edc88df93f471827280de06f6f3d4dc42f56f28b9c1bab79` | 11,507,122 | 3 | TeamNewPipe/NewPipe |
| 7 | Orbot.apk | `97d3a0a5181394e99fbabdda9fefb73027657cac4c7400c64ebf146a7778860b` | 35,860,127 | 3 | guardianproject/orbot |
| 8 | Simple_Calendar.apk | `0bdbb72a704bce36737c721ce5b68f3e5b9338eac4988bd6a69403c15a9cff8b` | 10,791,044 | 1 | SimpleMobileTools/Simple-Calendar |
| 9 | Simple_Gallery.apk | `e570600181ce6c0a3a402f465b40e2b756c1480c2f163518166c6d28d7690a51` | 32,223,101 | 2 | SimpleMobileTools/Simple-Gallery |
| 10 | Termux.apk | `72fdb596045116bf5ba1b5bdf5b26fddb9acc0bd074ad9f2da9eb0ae85e83a4e` | 35,106,607 | 29 | termux/termux-appt |

---

## 4. Differential Verification Results

### 4.1 Summary

| Metric | Value |
|---|---:|
| Total samples compared | 10 |
| Both pipelines OK | 10 / 10 |
| **Exact token match** | **10 / 10** |
| **Exact vector equality** | **10 / 10** |
| Average Jaccard similarity | 1.0000 |
| Average token match ratio | 1.0000 |

### 5.2 Per-Sample Results

| APK | Ref Tokens | Cand Tokens | Common | Ref-only | Cand-only | Token Ratio | Exact Token | Ref Active | Cand Active | Exact Vector | Jaccard |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| AdAway.apk | 91 | 91 | 91 | 0 | 0 | 1.0000 | Yes | 67 | 67 | Yes | 1.0000 |
| Auditor.apk | 35 | 35 | 35 | 0 | 0 | 1.0000 | Yes | 27 | 27 | Yes | 1.0000 |
| Fanqiang.apk | 105 | 105 | 105 | 0 | 0 | 1.0000 | Yes | 79 | 79 | Yes | 1.0000 |
| K-9_Mail.apk | 144 | 144 | 144 | 0 | 0 | 1.0000 | Yes | 81 | 81 | Yes | 1.0000 |
| Matsuri.apk | 132 | 132 | 132 | 0 | 0 | 1.0000 | Yes | 92 | 92 | Yes | 1.0000 |
| NewPipe.apk | 107 | 107 | 107 | 0 | 0 | 1.0000 | Yes | 69 | 69 | Yes | 1.0000 |
| Orbot.apk | 95 | 95 | 95 | 0 | 0 | 1.0000 | Yes | 68 | 68 | Yes | 1.0000 |
| Simple_Calendar.apk | 85 | 85 | 85 | 0 | 0 | 1.0000 | Yes | 48 | 48 | Yes | 1.0000 |
| Simple_Gallery.apk | 100 | 100 | 100 | 0 | 0 | 1.0000 | Yes | 60 | 60 | Yes | 1.0000 |
| Termux.apk | 57 | 57 | 57 | 0 | 0 | 1.0000 | Yes | 42 | 42 | Yes | 1.0000 |

### 5.3 Root Cause Analysis (No Gaps Found)

| Axis | Finding |
|---|---|
| IntentFilterList | Identical — both parse manifest XML identically |
| RestrictedApiList | Identical — both use same PScout mapping and smali scanning |
| SuspiciousApiList | Identical — both use same suspicious API lists |
| URLDomainList | Identical — both use same regex and tldextract normalization |
| All other categories | Identical — identical feature indices |

**Root cause:** None found. The apktool-based backend reproduces the official LAMDA pipeline exactly. The official `SmaliFeatures` class from the LAMDA repository is used without modification. All 10 APKs produce identical tokens and identical 4,561-dimensional feature vectors.

---

## 6. Performance

| Metric | Reference (Official) | Candidate (Apktool Backend) |
|---|---:|---:|
| Average decode time | 7.64 s | 7.30 s |
| Average extract time | 4.68 s | 4.72 s |
| Average total time | 12.32 s | 12.02 s |

The apktool-based candidate performs comparably to the official reference pipeline, with decode and extraction times within 5% across all samples.

---

## 7. Security Verification

| Safeguard | Status |
|---|---|
| APK size limit (50 MB) | Enforced |
| ZIP entry count limit (10,000) | Enforced |
| Decompressed size limit (200 MB) | Enforced |
| Single entry limit (100 MB) | Enforced |
| Path traversal protection | Enforced |
| Nested archive rejection | Enforced |
| Subprocess without shell=True | Verified |
| 300s parser timeout | Verified |
| Temp directory cleanup | Verified |
| No APK execution | Verified |

---

## 8. Acceptance Status

### A — OFFICIAL LAMDA IMPLEMENTATION PARITY VERIFIED ON REFERENCE CORPUS

All acceptance criteria are met:

- ✅ Both pipelines independently processed all 10 APKs
- ✅ Same input SHA-256 for every comparison
- ✅ **Exact reference/candidate token equality for all 10 samples**
- ✅ **Exact 4,561-feature vector equality for all 10 samples**
- ✅ Correct Baseline configuration (4,561 features, VarianceThreshold=0.001)
- ✅ All relevant security tests pass
- ✅ No unresolved token discrepancies

**Important Distinction:**

**Official extractor implementation parity: VERIFIED**

The apktool backend uses the **exact same `SmaliFeatures` class** from the official LAMDA repository (`iqsec-lab/lamda` at commit `7728bfaf`). When given the same input APKs, it produces identical tokens and identical 4,561-dimensional feature vectors.

**Original LAMDA dataset sample identity parity: NOT CLAIMED**

The 10 test APKs are externally sourced open-source applications from GitHub releases. They are **not** established as samples from the original LAMDA dataset. Actual LAMDA dataset samples are not publicly downloadable (AndroZoo access is restricted). This verification demonstrates that MalGuard's apktool backend reproduces the official LAMDA extraction pipeline exactly when given the same input APKs — which is the requirement for integrating the backend into MalGuard's feature extraction pipeline.

---

## 9. Files Created/Modified

- `experiments/apk_lamda_parity/extractors/apktool_lamda_extractor.py` — apktool-based backend (uses official `SmaliFeatures`)
- `experiments/apk_lamda_parity/tools/apktool.jar` — apktool 2.9.3
- `experiments/apk_lamda_parity/reference_lamda/` — official LAMDA repository (commit `7728bfaf`)
- `experiments/apk_lamda_parity/results/official_reference_differential.json` — machine-readable results
- `scripts/ml/official_reference_verify.py` — verification script
- `scripts/ml/full_differential_verify.py` — differential verification script
- `scripts/ml/summarize_results.py` — results summary
- `docs/reports/APK_LAMDA_APKTOOL_ADAPTER.md` — adapter architecture
- `docs/reports/APK_LAMDA_APKTOOL_DIFFERENTIAL_RESULTS.md` — previous differential (Androguard vs LAMDA)
- `docs/reports/APK_LAMDA_OFFICIAL_REFERENCE_VERIFICATION.md` — official reference verification
- `docs/reports/APK_LAMDA_FINAL_DIFFERENTIAL_RESULTS.md` — this report

**No production code modified.** The adapter is isolated under `experiments/apk_lamda_parity/`. No commits or pushes performed.

---

## 10. Recommendation

**Integrated LAMDA training can proceed.**

The apktool-based backend has been verified to reproduce the official LAMDA extraction pipeline exactly (10/10 exact token and vector equality on 10 diverse APKs). The backend uses the official `SmaliFeatures` class from the LAMDA repository, ensuring that the feature extraction is identical to the reference implementation.

The remaining consideration is dataset selection (which APKs to train on), not feature extraction quality. The feature extraction pipeline is now verified and ready for integration into MalGuard's training pipeline.
