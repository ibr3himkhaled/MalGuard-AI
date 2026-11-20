# MaDroid ↔ LAMDA Identity Crosscheck — `APK_MADROID_LAMDA_IDENTITY_CROSSCHECK.md`

**Status:** COMPLETE — ALL 950 IDENTITY MATCHES RESOLVE TO LAMDA YEAR 2013 (TRAINING DATA OF v0.1.0)
**Date:** 2026-11-06
**Data source:** verified SHA-256 manifests of the two 1Mobile archives + `lamda_baseline_meta.npz`

## Method

The 1Mobile archives contain **dynamic syscall-trace CSVs named by APK SHA-256** (no APK binaries — see `APK_REAL_DATASET_1MOBILE_AUDIT.md`). These SHA-256 identifiers were joined against the LAMDA Baseline dataset's sample hashes to determine, per identity: LAMDA year, split membership per experiment configuration A/B/C, agreement of the two label sources, and whether v0.1.0's training set already contained them.

Machine-readable output: `experiments/apk_candidate/v020/madroid_identity_crosscheck.json` (one record per matched identity, including `year`, `year_month`, split-inclusion flags).

## Results

| Item | Malware archive | Benign archive | Total |
|---|---|---|---|
| Identities in archive | 2,302 | 2,644 | 4,946 |
| Matched in LAMDA dataset | **713** | **237** | **950** |
| Label conflicts vs LAMDA | **0** | **0** | **0** |
| LAMDA year distribution | | | 2013: 950 (100%) |
| In v0.1.0 training set (2013–2020) | 713 | 237 | **950 (100%)** |
| In v0.1.0 validation/test (2021+) | 0 | 0 | **0** |

Per experiment:

| Experiment | Training set contains the 950 identities |
|---|---|
| A (train 2013–2020) | **Yes — all 950** |
| B (train 2013–2021) | **Yes — all 950** |
| C (train 2018–2022) | **No** |

## Conclusions

1. **The identity matches are confirmed genuine** — identical SHA-256 bytes were ingested by both LAMDA (2013) and MaDroid. The two sources agree on the label for every single overlap; zero conflicts.
2. **The 950 samples are not an external evaluation set.** Their sample identities and labels were part of the 2013 slice of the v0.1.0 (Experiment A) and Exp B 2013-2021 training data, and their static feature vectors (were the binaries available) would likewise originate from training data. Using them in any "held-out" claim would produce training contamination.
3. Because the CSVs contain no APK bytes, **identity is the only verifiable attribute**: nothing about features decodability can be learned from these files.
4. Only Experiment C (2018–2022 train) excludes all of them; but that exclusion has no bearing on the trace CSVs since those are dynamic-modality data and are out of the static candidate's domain anyway.

## Statistical Limitations

- The overlap is one-way (single year 2013) and asymmetric: 713/2,302 (31.0%) of MaDroid malware identities appear in LAMDA 2013, versus 237/2,644 (9.0%) of benign identities.
- No conclusion about generalization to modern malware years can be drawn from any of these files — they are all from 2013 and none of them are feature-bearing.
