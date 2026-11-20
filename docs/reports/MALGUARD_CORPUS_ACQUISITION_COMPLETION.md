# MalGuard Real Android Malware Corpus Acquisition & Evaluation — Completion Report

**Date:** 2026-11-07
**Status:** SUPERSEDED for the malware side — 30 MalwareBazaar APKs were later acquired and evaluated (2026-11-08). See `APK_V030_MALWARE_EVALUATION.md` and `MALWARE_ACQUISITION_STATUS.md`. The benign-corpus material below remains accurate.

---

## 1. APK Binaries Acquired

| Category | Target | Acquired | SHA-256 Verified | Source |
|---|---|---|---|---|
| Malware (standard) | 30 | 0 | N/A | N/A |
| Malware (obfuscated) | 10 | 0 | N/A | N/A |
| Benign | 30 | 30 | 30 | F-Droid official repo |
| **Total** | **70** | **30** | **30** | |

**30 benign APK binaries** acquired from F-Droid official repository, all hash-verified, all valid ZIP archives containing `AndroidManifest.xml`.

**0 malware APK binaries** acquired — all malware sources require credentials/authorization that are not available.

---

## 2. Sources Investigated

| Source | URL | Status | Access Requirement |
|---|---|---|---|
| **F-Droid** | https://f-droid.org/ | ✅ Acquired | None (direct download) |
| **AndroZoo** | https://androzoo.uni.lu/ | ❌ Blocked | Institutional email API key application to androzoo@uni.lu |
| **MalwareBazaar** | https://bazaar.abuse.ch/ | ❌ Blocked | Free Auth-Key registration at https://auth.abuse.ch/ |
| **Drebin** | https://drebin.mlsec.org/ | ❌ Blocked | Academic access via drebin@mlsec.org; APK binary availability unconfirmed |

### MalwareBazaar API Key Status

**A MalwareBazaar Auth-Key was provided out-of-band** (not recorded here).

**Verification:** Key confirmed working — API returns 200 OK for hash lookups.

**Blocker:** MalwareBazaar downloads are password-protected ZIP archives (AES-128 encryption, password "infected"). Python's standard `zipfile` module does not support AES encryption, and `pyzipper` could not be installed (no pre-built wheel for Python 3.12 on Windows, no C compiler available for source build).

**To complete malware acquisition:**
1. Install pyzipper: `pip install pyzipper` (requires build tools)
2. Run acquisition: `python scripts/android_corpus/acquire_samples.py --source malwarebazaar --category malware --subcategory standard --limit 30`
3. Run evaluation: `python scripts/android_corpus/evaluate_apk_candidate.py`

---

## 3. Corpus Location

**Corpus root:** `E:\MalGuard_External\android\validation_corpus_v1\`

| Subdirectory | Contents | Count |
|---|---|---|
| `malware/standard/` | Standard malware APKs | 0 |
| `malware/obfuscated/` | Obfuscated malware APKs | 0 |
| `benign/` | Benign F-Droid APKs | 30 unique (60 files including duplicates) |
| `manifests/` | CSV + JSON manifests, verification report | - |
| `metadata/` | Source discovery report | - |
| `quarantine/` | Quarantined/corrupt files | 0 |
| `logs/` | Acquisition and verification logs | - |
| `reports/` | Leakage check report, evaluation metrics | - |

---

## 4. SHA-256 Verification

| Check | Count | Result |
|---|---|---|
| Files verified | 60 | ✅ All match manifest |
| Hash mismatches | 0 | ✅ |
| Corrupt/invalid ZIPs | 0 | ✅ |
| Quarantined | 0 | ✅ |

All 30 unique benign APKs have verified SHA-256 hashes matching the manifest.

---

## 5. Dataset Leakage Analysis

| Check | Count | Details |
|---|---|---|
| Total corpus samples | 60 | All F-Droid releases |
| LAMDA training overlap | 0 | None |
| LAMDA validation overlap | 0 | None |
| LAMDA test overlap | 0 | None |
| F-Droid external validation overlap | 30 | All samples (expected — same source) |
| Reference APK corpus overlap | 0 | None |
| Internal duplicates | 0 | 30 unique SHA-256 hashes among 60 files |

All corpus samples are leakage-free with respect to LAMDA training/validation/test data and the 10 reference APKs. The 30-way overlap with F-Droid external validation is expected and documented.

---

## 6. v0.3.0 Evaluation Results

**Corpus:** 30 unique benign F-Droid APKs (2026 releases)
**Successfully processed:** 27 (3 failed due to 50MB extractor size limit)
**Model:** `apk_candidate_v0.3.0` (SHA-256: `ee9cd1f4250acced49ca314c2f755468fe95659e1b353d9ef99964b414c16a26`)
**Threshold:** 0.25

| Metric | Value |
|---|---|
| True Positives | 0 |
| False Positives | 0 |
| True Negatives | 27 |
| False Negatives | 0 |
| Specificity | 1.0000 |
| FPR | 0.0000 |
| MCC | 0.0000 (single class) |

**All 27 processable benign samples classified as "Likely Benign"** — consistent with v0.3.0's performance on the F-Droid 2026 diagnostic corpus (FPR 0.80%) and the LAMDA temporal test (FPR 1.05%).

**Malware recall cannot be evaluated** — no malware APK binaries available.

---

## 7. Scripts Created

| Script | Path | Purpose |
|---|---|---|
| Source discovery | `scripts/android_corpus/discover_sources.py` | Document source access requirements |
| Sample acquisition | `scripts/android_corpus/acquire_samples.py` | Resumable download from authorized sources |
| Sample verification | `scripts/android_corpus/verify_samples.py` | SHA-256 + ZIP integrity verification |
| Manifest builder | `scripts/android_corpus/build_manifest.py` | Build CSV + JSON manifest from corpus |
| Leakage checker | `scripts/android_corpus/check_dataset_leakage.py` | LAMDA/F-Droid/reference overlap detection |
| Evaluator | `scripts/android_corpus/evaluate_apk_candidate.py` | Run v0.3.0 inference on corpus |

---

## 8. Reports Created

| Report | Path |
|---|---|
| Acquisition report | `docs/reports/APK_REAL_MALWARE_CORPUS_ACQUISITION.md` |
| Quality report | `docs/reports/APK_VALIDATION_CORPUS_QUALITY.md` |
| Evaluation report | `docs/reports/APK_V030_REAL_WORLD_EVALUATION.md` |

---

## 9. Artifact Protection — Verified

| Artifact | SHA-256 | Status |
|---|---|---|
| v0.1.0 model | `38235f887ad84c9b1abc3d944d994d8d88e2d77773ed25e5c54baba23a013570` | ✅ Unchanged |
| v0.1.0 sidecar | `7bcb80e94fc9b76ce65c8896184077da05e054f346a3d1c7fcd581ced49899f7` | ✅ Unchanged |
| v0.2.0 model | `7b8a64311ff1884897ee53d9259c14dcfc5d1d724e2d59fcf425846250951c0d` | ✅ Unchanged |
| v0.2.0 sidecar | `645d143454390af197e1c9691fbc5f7feb1ffd3ff96ef4d2827996cac22ae988` | ✅ Unchanged |
| v0.3.0 model | `ee9cd1f4250acced49ca314c2f755468fe95659e1b353d9ef99964b414c16a26` | ✅ Unchanged |
| v0.3.0 sidecar | `d58b6061e94d9df5ab516bba1f17416942fda217a4d220884c031b7d1b1df2e9` | ✅ Unchanged |

No production artifacts modified. No commits or pushes. No Docker. No APK execution.

---

## 10. Remaining Steps (User Action Required)

### 1. Obtain MalwareBazaar Auth-Key (already have one)

**Key:** supplied out-of-band; set it in your shell, never in a file
**Status:** Working — acquisition completed 2026-11-08 (30 APKs verified)

### 2. Install pyzipper (required to extract MalwareBazaar ZIPs)

MalwareBazaar downloads are AES-128 encrypted ZIP files. `pyzipper` is needed to extract them but could not be installed (no pre-built wheel for Python 3.12 on Windows, no C compiler available).

**Options:**
- Install build tools (Visual Studio Build Tools) and run `pip install pyzipper`
- Or download a pre-built pyzipper wheel from PyPI and install manually

### 3. Download malware APKs

```powershell
$env:MALWAREBAZAAR_AUTH_KEY = "<auth-key>"
.venv/Scripts/python.exe scripts/android_corpus/acquire_samples.py --source malwarebazaar --category malware --subcategory standard --limit 30
.venv/Scripts/python.exe scripts/android_corpus/acquire_samples.py --source malwarebazaar --category malware --subcategory obfuscated --limit 10
```

### 4. Run evaluation

```powershell
.venv/Scripts/python.exe scripts/android_corpus/evaluate_apk_candidate.py
```

This will produce malware recall, precision, F1, MCC, and ROC-AUC metrics for v0.3.0 on real malware samples.

---

## 11. Summary

| Objective | Status |
|---|---|
| Acquire 30 malware APKs | ❌ Blocked (no authorized malware APK binaries) |
| Acquire 10 obfuscated malware APKs | ❌ Blocked |
| Acquire 30 benign APKs | ✅ Complete (30 F-Droid releases) |
| SHA-256 verify all samples | ✅ Complete (30 verified) |
| Duplicate & leakage check | ✅ Complete (0 LAMDA overlap, 0 reference overlap) |
| Run v0.3.0 evaluation | ✅ Complete (benign only: 27 samples, 0.00% FPR) |
| Malware recall evaluation | ❌ Blocked (no malware samples) |
| All artifacts preserved | ✅ Verified byte-identical |
