# APK Validation Corpus Quality Report — `APK_VALIDATION_CORPUS_QUALITY.md`

**Date:** 2026-11-07
**Status:** COMPLETE

---

## 1. Corpus Composition

| Category | Count | Confidence | Source |
|---|---|---|---|
| Malware (standard) | 0 | N/A | N/A |
| Malware (obfuscated) | 0 | N/A | N/A |
| Benign | 30 | Medium | F-Droid official repo |
| **Total** | **30** | | |

All 30 benign samples are F-Droid official releases published on or after 2026-01-01.

---

## 2. SHA-256 Verification

| Check | Count | Percentage |
|---|---|---|
| Files verified | 30 | 100% |
| Hash matches manifest | 30 | 100% |
| Hash mismatches | 0 | 0% |
| Corrupt/invalid ZIP | 0 | 0% |
| Quarantined | 0 | 0% |

Every APK in the corpus has a verified SHA-256 that matches the manifest record. All files are valid ZIP archives containing `AndroidManifest.xml`.

---

## 3. Duplicate Analysis

| Check | Count |
|---|---|
| Internal duplicates (within corpus) | 0 |
| Duplicates with F-Droid external validation | 30 (all samples are from F-Droid) |
| Duplicates with LAMDA dataset | 0 |
| Duplicates with reference APK corpus | 0 |

All 30 corpus samples overlap with the F-Droid external validation corpus (expected — they were copied from that source). No duplicates with LAMDA training/validation/test data or the 10 reference APKs.

---

## 4. Label Evidence

| Label | Count | Confidence | Evidence |
|---|---|---|---|
| Benign | 30 | Medium | F-Droid official release with published source code |

All benign samples are F-Droid-approved free software applications with published source code. Label confidence is "medium" (not "high") because VirusTotal detection results are not available for all samples, and "benign by construction" is a strong but not absolute guarantee.

---

## 5. Date Distribution

All 30 samples are F-Droid releases published on or after 2026-01-01. Exact publication dates vary by package and are recorded in the manifest.

---

## 6. Leakage Analysis

| Dataset Checked | Overlap Count | Overlap Samples |
|---|---|---|
| LAMDA training (2013–2020) | 0 | None |
| LAMDA validation (2021) | 0 | None |
| LAMDA test (2022–2025) | 0 | None |
| F-Droid external validation | 30 | All samples (expected — same source) |
| Reference APK corpus (10) | 0 | None |
| Internal duplicates | 0 | None |

All 30 corpus samples are leakage-free with respect to LAMDA and reference datasets. The 30-way overlap with F-Droid external validation is expected and documented.

---

## 7. Manifest Files

| File | Path |
|---|---|
| CSV manifest | `E:\MalGuard_External\android\validation_corpus_v1\manifests\apk_validation_manifest.csv` |
| JSON manifest | `E:\MalGuard_External\android\validation_corpus_v1\manifests\apk_validation_manifest.json` |
| Verification report | `E:\MalGuard_External\android\validation_corpus_v1\manifests\verification_report.json` |
| Leakage report | `E:\MalGuard_External\android\validation_corpus_v1\reports\leakage_check_report.json` |

---

## 8. Known Limitations

1. **This corpus contains no malware samples** - All 30 corpus samples are benign. Malware recall is not measured here; a separate 30-sample MalwareBazaar batch is recorded in `APK_V030_MALWARE_EVALUATION.md` and is not a validation study.
2. **Small sample size** — 30 samples is below the target of 30 malware + 30 benign. Metrics from this corpus have limited statistical power.
3. **Medium confidence only** — Benign labels are "medium" confidence (F-Droid official release, no VirusTotal confirmation for all samples).
4. **Size-limited extraction** — 7 of 60 manifest samples failed extraction due to APK size exceeding the 50MB extractor limit.

---

## 9. Remaining Steps (User Action Required)

1. Obtain AndroZoo API key (email `androzoo@uni.lu` from institutional address)
2. Obtain MalwareBazaar Auth-Key (register at https://auth.abuse.ch/)
3. Re-run malware acquisition: `python scripts/android_corpus/acquire_samples.py --source malwarebazaar --category malware --subcategory standard --limit 30`
4. Re-run evaluation: `python scripts/android_corpus/evaluate_apk_candidate.py`
