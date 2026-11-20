# APK Model Training v0.2.0 — Status — `APK_MODEL_TRAINING_V0.2.0.md`

**Status:** NOT EXECUTED — BLOCKED BY DATA MODALITY (no APK binaries in the 1Mobile archives)
**Date:** 2026-11-06

## Executive Answer to the Task Questions

### `How many APKs were actually found in each archive?`
**2,302 malware CSVs and 2,644 benign CSVs; 0 APK binaries in either archive.**

### `How many were successfully decoded?`
**0** — nothing to decode.

### `How many unique samples remained after deduplication?`
All 4,946 SHA-256 identifiers are unique (0 duplicates within each archive, 0 cross-archive). **Same-SHA cross-archive conflicts: 0** (nothing to quarantine).

### `How many samples were used for training?`
**0** — the required static LAMDA feature representation cannot be produced from syscall-trace CSVs, and training the APK candidate on dynamic features was explicitly ruled out.

### `Which models were trained?`
**None** as v0.2.0 candidates. No new `.joblib` artifact was created; `apk_candidate_v0.1.0` remains byte-identical and `is_active: false`.

### `Which model performed best on held-out data?`
**Not applicable / not measured for v0.2.0** — no 1Mobile-derived training set exists.

### `Did the new 1Mobile dataset improve upon the existing baseline?`
**Not assessable** — the new dataset cannot enter the LAMDA feature pipeline. No metric can truthfully be claimed either way.

### `What are the false-positive and false-negative rates?`
**Not measurable from the new data** for the APK candidate. Confirmed facts only:
- v0.1.0 (existing model, CSR inference contract, validation slice 2021, n=81,155): previously reported val MCC 0.933776, ACC 0.967359, ROC-AUC 0.987677 — unchanged and re-verified from the artifact during this session.
- On the 10 labeled open-source benign reference APKs, using correct csr input: FPR 0/10; on MaDroid identities there is no APK binary to test.

### `Did the sparse inference regression tests pass?`
The **CSR inference contract was verified** (sparse input reproduces training metrics exactly; 10 distinct predictions for the 10 reference APKs). The *new-dataset regression suite* was not implemented, because there is no new dataset.

### `Was a new v0.2.0 candidate created?`
**No.** No artifact at `experiments/apk_candidate/apk_candidate_v0.2.0.joblib` exists. No fabricated model was committed.

### `What limitations remain?`
1. **No APK binaries in the MaDroid 1Mobile archives** — the dataset on Zenodo (DOI 10.5281/zenodo.7997398) ships per-sample dynamic syscall-trace CSVs, one per APK identity. Raw AndroidPackage binaries are not part of the record; the file format is not reformatted APK data.
2. Therefore the static LAMDA 4,561-feature vector **cannot be generated** for any of these 4,946 samples.
3. Provisional labels (malware/benign by archive membership) are only weakly evidenced by lookups — 950/2,302 malware names and 237/2,644 benign names exist in the LAMDA dataset with **matching labels (0 conflicts)** — but identities without an APK cannot be statically evaluated.

## Why We Did Not Force a Model

- Manufacturing a training set by treating syscall CSV rows as LAMDA features would violate the task rules ("Do not replace the 231-dim universal vector…; do not use MaDroid's runtime system-call sequences"), break the 4,561-feature contract, and produce a semantically invalid "static" candidate.
- Manufacturing anuncios, metrics, or FPR/FNR estimates from unlabeled data would violate the no-fabrication rule.
- Keeping v0.1.0 untouched was required and is done (artifact SHA-256 `38235f88…`, sidecar `7bcb80e9…`, unchanged).

## Concrete Remediation Options (owner decision required)

To actually proceed toward a v0.2.0 candidate, one of these must supply real APK binaries:

1. **Owner-authorized external access**: submit the CCCS-CIC-AndMal-2020 / CICMalDroid-2020 access form, email Drebin authors, or apply for an AndroZoo API key per `docs/research/APK_EXTERNAL_DATASET_RESEARCH.md`.
2. **Owner-provided APK binaries locally** — any collection of AndroidPackage files with verifiable identity allows the verified static pipeline to run immediately; together with the 950 verified LAMDA-overlap identities from MaDroid, direct cold-start cross-dataset evaluation of any future candidate becomes possible.
3. **A different static dataset with actual APKs** (e.g., volunteering APKs from an internal set).

Until then, the APK candidate remains experimental and inactive; no further training on 1Mobile data is possible.

## Session Safety Summary

- Production artifacts (Win32 `64734ca0…`, Win64 `5790f080…`, Universal `e640fc07…`, ELF `a6005b2f…`) changed: **none**.
- Candidate v0.1.0 `.joblib` / `.json`: unchanged; `is_active: false`.
- Git commits/pushes: **none**; no destructive Git operations.
- Docker: not used. APK execution/dynamic analysis: not performed (no APK present).
