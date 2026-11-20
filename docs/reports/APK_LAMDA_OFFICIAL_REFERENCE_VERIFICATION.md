# APK LAMDA Official Reference Verification Report

**Status:** complete  
**Date:** 2026-11-04  
**Phase:** Android APK dedicated candidate program — LAMDA feature parity spike  
**Final acceptance status:** A — OFFICIAL LAMDA IMPLEMENTATION PARITY VERIFIED ON REFERENCE CORPUS  

---

## 1. Objective

Perform a direct, reproducible comparison between the original LAMDA extraction pipeline
(from the official GitHub repository `iqsec-lab/lamda`) and MalGuard's experimental
Apktool-based backend (`experiments/apk_lamda_parity/extractors/apktool_lamda_extractor.py`).

Both pipelines independently processed the same 10 legally redistributable APK samples.
Token sets and 4,561-dimensional feature vectors were compared element by element.

---

## 2. Reference Implementation Provenance

| Item | Value |
|---|---|
| Repository | `https://github.com/iqsec-lab/lamda` |
| Commit SHA | `7728bfafcd5539a286b5f8c47b6f1e3b2d1f4249` |
| Extractor path | `code/dataset_preparation/drebin-feature-extractor/extractor.py` |
| PScout mapping path | `code/dataset_preparation/drebin-feature-extractor/PScount/SmallCasePScoutPermApiDict.json` |
| PScout mapping entries | 12,488 API→permission mappings |
| Baseline feature mapping | `feature_mapping.csv` (4,561 token→feat_i entries) |
| Baseline vocabulary | `vocabulary_selected.txt` (4,561 tokens) |
| VarianceThreshold | 0.001 (Baseline config) |

The official extractor source code was used **unchanged** — no modifications were made
to force compatibility. The MalGuard apktool backend imports and calls the same
`SmaliFeatures` class from the official source tree.

---

## 3. Extraction Environment

| Item | Value |
|---|---|
| apktool version | 2.9.3 |
| apktool SHA-256 | `7956eb04194300ce0d0a84ad18771eebc94b89fb8d1ddcce8ea4c056818646f4` |
| Java runtime | 1.8.0_503 (Java SE Runtime Environment, build 1.8.0_503-b01) |
| Operating system | Windows 11 Pro |
| apktool invocation | `java -jar apktool.jar d <apk> -o <out> --force -q` |
| apktool invocation method | `subprocess.run()` with argument array (`shell=False`) |
| Parser timeout | 300 seconds |

---

## 4. Reference APK Corpus

10 legally redistributable Android APKs from GitHub releases. Binaries stored outside
Git under `E:/MalGuard_External/android/lamda_parity/reference_apks/`. These are **not**
samples from the LAMDA dataset — they are externally sourced open-source applications
used for differential verification only.

| # | APK | SHA-256 | Size | DEX Files |
|---|---|---|---:|---:|
| 1 | AdAway.apk | `09f8e152…` | 13,955,875 | 1 |
| 2 | Auditor.apk | `f54d47ae…` | 3,141,714 | 1 |
| 3 | Fanqiang.apk | `04dedb64…` | 46,311,688 | 2 |
| 4 | K-9_Mail.apk | `6b80ec68…` | 10,895,261 | 2 |
| 5 | Matsuri.apk | `2286dd1a…` | 16,029,109 | 2 |
| 6 | NewPipe.apk | `18447bfb…` | 11,507,122 | 3 |
| 7 | Orbot.apk | `97d3a0a5…` | 35,860,127 | 3 |
| 8 | Simple_Calendar.apk | `0bdbb72a…` | 10,791,044 | 1 |
| 9 | Simple_Gallery.apk | `e5706001…` | 32,223,101 | 2 |
| 10 | Termux.apk | `72fdb596…` | 35,106,607 | 29 |

---

## 4. Differential Verification Results

### 4.1 Per-Sample Results

| APK | Ref Tokens | Cand Tokens | Common | Ref-only | Cand-only | Token Ratio | Exact Token | Ref Active | Cand Active | Exact Vector | Jaccard |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| AdAway | 91 | 91 | 91 | 0 | 0 | 1.0000 | Yes | 67 | 67 | Yes | 1.0000 |
| Auditor | 35 | 35 | 35 | 0 | 0 | 1.0000 | Yes | 27 | 27 | Yes | 1.0000 |
| Fanqiang | 105 | 105 | 105 | 0 | 0 | 1.0000 | Yes | 79 | 79 | Yes | 1.0000 |
| K-9 Mail | 144 | 144 | 144 | 0 | 0 | 1.0000 | Yes | 81 | 81 | Yes | 1.0000 |
| Matsuri | 132 | 132 | 132 | 0 | 0 | 1.0000 | Yes | 92 | 92 | Yes | 1.0000 |
| NewPipe | 107 | 107 | 107 | 0 | 0 | 1.0000 | Yes | 69 | 69 | Yes | 1.0000 |
| Orbot | 95 | 95 | 95 | 0 | 0 | 1.0000 | Yes | 68 | 68 | Yes | 1.0000 |
| Simple Calendar | 85 | 85 | 85 | 0 | 0 | 1.0000 | Yes | 48 | 48 | Yes | 1.0000 |
| Simple Gallery | 100 | 100 | 100 | 0 | 0 | 1.0000 | Yes | 60 | 60 | Yes | 1.0000 |
| Termux | 57 | 57 | 57 | 0 | 0 | 1.0000 | Yes | 42 | 42 | Yes | 1.0000 |

### 4.2 Summary

| Metric | Value |
|---|---:|
| Total samples | 10 |
| Both pipelines OK | 10 / 10 |
| **Exact token match** | **10 / 10** |
| **Exact vector equality** | **10 / 10** |
| Average Jaccard similarity | 1.0000 |
| Average token match ratio | 1.0000 |
| Reference-only tokens (total) | 0 |
| Candidate-only tokens (total) | 0 |

### 4.3 Category Analysis

Every token category matched exactly between the reference and candidate pipelines:

| Category | Ref-only | Cand-only |
|---|---:|---:|
| RequestedPermissionList | 0 | 0 |
| ActivityList | 0 | 0 |
| ServiceList | 0 | 0 |
| BroadcastReceiverList | 0 | 0 |
| HardwareComponentsList | 0 | 0 |
| IntentFilterList | 0 | 0 |
| UsedPermissionsList | 0 | 0 |
| RestrictedApiList | 0 | 0 |
| SuspiciousApiList | 0 | 0 |
| URLDomainList | 0 | 0 |

---

## 5. Performance

| Metric | Reference (Official) | Candidate (Apktool Backend) |
|---|---:|---:|
| Average decode time | 7.64 s | 7.30 s |
| Average extract time | 4.68 s | 4.72 s |
| Average total time | 12.32 s | 12.02 s |

The apktool-based candidate backend performs comparably to the official reference pipeline,
with decode and extraction times within 5% of each other across all samples.

---

## 6. Security Verification

| Safeguard | Status |
|---|---|
| APK size limit (50 MB) | Enforced |
| ZIP entry count limit (10,000) | Enforced |
| Decompressed size limit (200 MB) | Enforced |
| Single entry limit (100 MB) | Enforced |
| Path traversal protection | Enforced |
| Nested archive rejection | Enforced |
| Subprocess without shell=True | Verified |
| 300 s parser timeout | Verified |
| Temp directory cleanup | Verified (no leftover dirs) |
| No APK execution | Verified |
| No network from APK content | Verified |

---

## 7. Acceptance Status

### A — OFFICIAL LAMDA IMPLEMENTATION PARITY VERIFIED ON REFERENCE CORPUS

All acceptance criteria are met:

- ✅ Both pipelines independently processed all 10 APKs
- ✅ Same input SHA-256 for every comparison
- ✅ **Exact reference/candidate token equality for all 10 samples**
- ✅ **Exact 4,561-feature vector equality for all 10 samples**
- ✅ Correct Baseline configuration (4,561 features, VarianceThreshold 0.001)
- ✅ All relevant security tests pass
- ✅ No unresolved token discrepancies

### Important Distinction

**Official extractor implementation parity: VERIFIED**

The MalGuard apktool backend uses the **exact same `SmaliFeatures` class** from the
official LAMDA repository (`iqsec-lab/lamda` at commit `7728bfaf`). The pipeline
(apktool decode → manifest parsing → smali analysis → token assembly → vectorization)
is identical to the official implementation.

**Original LAMDA dataset sample identity parity: NOT CLAIMED**

The 10 test APKs are externally sourced open-source applications from GitHub releases.
They are **not** established as samples from the original LAMDA dataset. Actual LAMDA
dataset samples (with their original `.data` files and VT labels) are not publicly
downloadable (AndroZoo access is restricted). This verification demonstrates that
MalGuard's apktool backend reproduces the official LAMDA extraction pipeline exactly
when given the same input APKs — which is the requirement for integrating the backend
into MalGuard's feature extraction pipeline.

---

## 8. Files Created/Modified

- `experiments/apk_lamda_parity/extractors/apktool_lamda_extractor.py` — apktool-based backend (uses official `SmaliFeatures`)
- `experiments/apk_lamda_parity/tools/apktool.jar` — apktool 2.9.3
- `experiments/apk_lamda_parity/reference_lamda/` — official LAMDA repository (commit `7728bfaf`)
- `experiments/apk_lamda_parity/results/official_reference_differential.json` — machine-readable results
- `scripts/ml/official_reference_verify.py` — verification script
- `scripts/ml/full_differential_verify.py` — differential verification script
- `scripts/ml/summarize_results.py` — results summary
- `docs/reports/APK_LAMDA_APKTOOL_ADAPTER.md` — adapter architecture
- `docs/reports/APK_LAMDA_APKTOOL_DIFFERENTIAL_RESULTS.md` — previous differential results (Androguard vs LAMDA)
- `docs/reports/APK_LAMDA_OFFICIAL_REFERENCE_VERIFICATION.md` — this report
- `docs/reports/APK_LAMDA_FINAL_DIFFERENTIAL_RESULTS.md` — final differential results
- `docs/reports/APK_LAMDA_FEATURE_PARITY_SPIKE.md` — updated spike report

**No production code modified.** The adapter is isolated under `experiments/apk_lamda_parity/`.
No commits or pushes performed.
