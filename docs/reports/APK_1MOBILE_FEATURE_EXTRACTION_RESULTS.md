# 1Mobile Feature Extraction Results — `APK_1MOBILE_FEATURE_EXTRACTION_RESULTS.md`

**Status:** FEATURE EXTRACTION NOT PERFORMED — NO APK BINARIES AVAILABLE
**Date:** 2026-11-06

## Summary of Attempt

Per the task plan, the LAMDA-compatible apktool backend (`experiments/apk_lamda_parity/`, apktool 2.9.3, official `SmaliFeatures`, feature mapping 4,561 binary features, vocabulary_selected.txt) was to be applied to extracted APKs from the two 1Mobile archives.

**Zero APK files exist in either archive** (see `APK_REAL_DATASET_1MOBILE_AUDIT.md`). The archives contain only SQLite-exported dynamic syscall traces (Falco-style event CSVs, one per sample SHA-256).

## Measured Extraction Accounting

| Item | Count |
|---|---|
| APKs found in archives | **0** (of 4,946 total entries) |
| APKs extracted | **0** |
| APKs decoded with apktool | **0** |
| LAMDA 4,561-dim vectors generated | **0** |
| Decoding failures | 0 (nothing to decode) |
| Extraction timeouts | 0 |
| Malware samples represented | 2,302 (dynamic CSV only) |
| Benign samples represented | 2,644 (dynamic CSV only) |
| SHA-256 identity overlap with LAMDA baseline | 950 (713 malware + 237 benign); labels consistent, 0 conflicts |
| Same-SHA cross-archive conflicts | **0** |

No feature extraction statistics (activation frequency, per-sample active features, diversity metrics) can be reported, because no APK feature vector was or could be produced. **No metrics were fabricated.**

## Why the CSVs Cannot Be Used for the APK Candidate

- Data modality is incompatible: syscall traces are per-event dynamic behavior records; LAMDA features are static code/permission Bag-of-Tokens derived from APK smali + manifest.
- The APK candidate's feature contract (`feat_0 … feat_4560`, 4,561 binary features, LAMDA Baseline vocabulary) requires the APK binary.
- Training the APK candidate on syscall-derived features would silently change the analyzer's semantic (static → dynamic) and break the CSR/Bow contract.

## Required Input to Unblock

Real APK binaries for any of the 4,946 MaDroid sample identities would enable:

1. Static extraction via the verified apktool pipeline.
2. Sparse (CSR) LAMDA BoW vectors.
3. Experiment A (1Mobile-only) and Experiment C (LAMDA + 1Mobile combined), including a MAJOR added benefit: 950 overlap identities would give **direct, label-verified static evaluation** of the frozen v0.1.0 candidate and any v0.2.0 candidate.

Candidate sources for obtaining APKs were previously surveyed in `docs/research/APK_EXTERNAL_DATASET_RESEARCH.md`; obtaining raw APKs requires owner-authorized access (e.g., CCCS-CIC form, AndroZoo key) or direct local delivery of APK files.
