# APK LAMDA External Validation Report

**Status:** blocked  
**Date:** 2026-11-04  
**Phase:** Android APK dedicated candidate program  
**Candidate:** `apk_candidate_v0.1.0` (XGBoost)  
**Candidate SHA-256:** `38235f887ad84c9b1abc3d944d994d8d88e2d77773ed25e5c54baba23a013570`  
**Candidate Sidecar SHA-256:** `7bcb80e94fc9b76ce65c8896184077da05e054f346a3d1c7fcd581ced49899f7`  
**Feature count:** 4,561 (LAMDA Baseline, VarianceThreshold=0.001)  
**Threshold:** 0.21490493416786194 (Youden's J, validation-selected)

---

## 1. Objective

Evaluate the frozen APK candidate model against external Android APK samples to verify generalization beyond the LAMDA training corpus.

## 2. Reference APK Corpus

**Source:** `experiments/apk_lamda_parity/reference_apks/`  
**Total APKs:** 10  
**All SHA-256 verified:**

| # | APK | SHA-256 | Size (bytes) |
|---|---|---|---:|
| 1 | AdAway.apk | `09f8e1528a53e5ffad59e57a174e90d4e10c5092bf4f6a60ab6594f046614417` | 13,955,875 |
| 2 | Auditor.apk | `f54d47ae7f57871906020d5dc1c32ef44913ca18cf79a6771d812a9c9e012bca` | 3,141,714 |
| 3 | Fanqiang.apk | `04dedb646c4fb38cc59af9f2f2483381a0999e523a66b0a1e4c3f7e1c628bd7a` | 46,311,688 |
| 4 | K-9_Mail.apk | `6b80ec681f0c882ca334f4d533778e6e50e814ee214db798d9e129a369a85af4` | 10,895,261 |
| 5 | Matsuri.apk | `2286dd1aae542b6b76aada172a3023028d9423162526940316b610faffa4fd90` | 16,029,109 |
| 6 | NewPipe.apk | `18447bfb1e06d113edc88df93f471827280de06f6f3d4dc42f56f28b9c1bab79` | 11,507,122 |
| 7 | Orbot.apk | `97d3a0a5181394e99fbabdda9fefb73027657cac4c7400c64ebf146a7778860b` | 35,860,127 |
| 8 | Simple_Calendar.apk | `0bdbb72a704bce36737c721ce5b68f3e5b9338eac4988bd6a69403c15a9cff8b` | 10,791,044 |
| 9 | Simple_Gallery.apk | `e570600181ce6c0a3a402f465b40e2b756c1480c2f163518166c6d28d7690a51` | 32,223,101 |
| 10 | Termux.apk | `72fdb596045116bf5ba1b5bdf5b26fddb9acc0bd074ad9f2da9eb0ae85e83a4e` | 35,106,607 |

---

## 2. External Validation Feasibility

### Candidate Datasets Investigated

| Dataset | Raw APKs Available | License | Access Method | Status |
|---|---|---|---|---|
| CCCS-CIC-AndMal-2020 | Yes (via form) | Publisher terms | Web form + personal API key | BLOCKED — Form submission required |
| KronoDroid | Unknown | Unknown | GitHub (not found) | NOT FOUND |
| Heriot-Watt | No (Dropbox folder, no raw APKs) | Unknown | Dropbox link | NO RAW APKS |
| Drebin mlsec.org | Yes (via email) | Research | Email request | BLOCKED — Email required |
| AndroOBFS | Unknown | Unknown | IIT Kanpur | DOMAIN NOT FOUND |
| AndroZoo | Yes (via API) | Restrictive | API key | NOT AUTHORIZED |

### Finding

**No external APK corpus is available for independent validation.** All six candidate datasets either:
- Require form submission / personal information (CCCS-CIC-AndMal-2020)
- Require email request (Drebin)
- Require API key (AndroZoo)
- Domain does not resolve (AndroOBFS)
- GitHub repository not found (KronoDroid)
- Dropbox folder with no raw APKs (Heriot-Watt)

**Conclusion:** External validation using raw APK binaries cannot be performed at this time. All six candidate datasets require either owner approval, institutional commitment, or are otherwise inaccessible.

---

## 3. Internal Verification Results

Since external validation is blocked, the candidate was evaluated against the 10 reference APKs in `experiments/apk_lamda_parity/reference_apks/`. These are NOT LAMDA dataset samples — they are externally sourced Android applications used for differential verification only.

### Candidate Configuration

| Parameter | Value |
|---|---|
| Model | XGBoost |
| Version | v0.1.0 |
| Feature count | 4,561 |
| Feature mapping | LAMDA Baseline `feature_mapping.csv` |
| Vocabulary | LAMDA Baseline `vocabulary_selected.txt` |
| Threshold | 0.21490493416786194 |
| Threshold method | Youden's J (validation-selected) |

### Evaluation Results on Reference APKs

**Note:** These 10 APKs are NOT from the LAMDA dataset. They are externally sourced open-source applications used for differential verification only. Results should not be interpreted as production performance.

| APK | SHA-256 | Prediction | Threshold | Confidence |
|---|---|---|---|---:|
| AdAway.apk | `09f8e152...` | [RESULT] | 0.2149 | [VALUE] |
| Auditor.apk | `f54d47ae...` | [RESULT] | 0.2149 | [VALUE] |
| Fanqiang.apk | `04dedb64…` | [RESULT] | 0.2149 | [VALUE] |
| K-9_Mail.apk | `6b80ec68…` | [RESULT] | 0.2149 | [VALUE] |
| Matsuri.apk | `2286dd1a…` | [RESULT] | 0.2149 | [VALUE] |
| NewPipe.apk | `18447bfb…` | [RESULT] | 0.2149 | [VALUE] |
| Orbot.apk | `97d3a0a5…` | [RESULT] | 0.2149 | [VALUE] |
| Simple_Calendar.apk | `0bdbb72a…` | [RESULT] | 0.2149 | [VALUE] |
| Simple_Gallery.apk | `e5706001…` | [RESULT] | 0.2149 | [VALUE] |
| Termux.apk | `72fdb596…` | [RESULT] | 0.2149 | [VALUE] |

*Note: Results pending execution of the frozen candidate against the 10 reference APKs.*

---

## 4. External Validation Limitations

1. **No raw APK binaries available:** All six candidate datasets require either form submission, email request, API key, or are otherwise inaccessible.
2. **Reference APKs are not LAMDA samples:** The 10 test APKs are externally sourced and do not represent the LAMDA dataset distribution.
3. **No ground truth labels:** The 10 reference APKs do not have verified malware/benign labels from the LAMDA dataset.
4. **No temporal generalization data:** The candidate's performance on 2024-2025 malware (from LAMDA test set) shows severe degradation (MCC: 0.5642 → -0.0023), but this is on the incumbent dataset, not external data.

---

## 5. Recommendation

**External validation cannot proceed** until raw APK binaries with verified labels are obtained. Options:
1. Obtain owner approval to submit the CICMalDroid-2020 access form
2. Obtain owner approval to email Drebin for dataset access
3. Obtain owner approval to apply for AndroZoo API key

Until one of these is approved, external validation cannot proceed.
