# MalGuard Malicious Archive Dataset Expansion Report

**Date:** 2026-11-20  
**Scope:** ZIP, RAR, 7-Zip, TAR, GZIP  
**Mode:** Static-only collection, training, and Report-Only serving  
**Full Enforcement:** Disabled

---

## 1. Executive summary

The expansion acquired **157 new, independently verified malicious archive samples** from MalwareBazaar and added them to the preserved per-format manifests:

| Format | New samples | Final malicious total | 100-sample target |
|---|---:|---:|---|
| ZIP | 37 | 137 | met |
| RAR | 30 | 193 | met |
| 7-Zip | 57 | 100 | met |
| TAR | 1 | 57 | **not met (43 short)** |
| GZIP | 32 | 110 | met |
| **Total** | **157** | **597** | 4 of 5 formats |

All five dedicated candidates were retrained on the expanded data and activated in Report-Only mode. The largest change is 7-Zip: test recall rose from **0.3333 to 0.9091** and test MCC from **0.5130 to 0.9232** after adding 57 diverse 7Z samples.

VxURL, Slingshot, MalShare, and URLhaus did not yield usable archive samples in this mission. MalwareBazaar was the only accessible expansion source. Every malicious sample in the dataset still comes from MalwareBazaar, so source-holdout two-class evaluation remains infeasible and source identity remains metadata only.

---

## 2. Source access results

### 2.1 VxURL — blocked by NCL authentication

- IMPACT record: `https://www.impactcybertrust.org/dataset_view?idDataset=1282` (HTTP 200)
- DOI: `10.23721/100/1504324`, resolves to the same record
- External URL: `https://ncl.sg/data/public/5` (HTTP 401, NCL login)
- Public listing: `https://ncl.sg/data/public` (HTTP 401)
- Formats listed: RAR, 7zip, Zip, Gzip. **TAR is not listed.**
- Estimated corpus: 1.12 million samples, 2013–2015; estimate only, no downloadable manifest or count.
- Restriction field says “Unrestricted”, but the actual NCL portal requires an authenticated session.
- Contact: `support@ncl.sg`.
- Samples obtained: **0**.

### 2.2 Slingshot — blocked by unpublished archive password

- Project page: `https://slingshot.mpi-sws.org/` (HTTP 200), only “Data set (pw protected)”
- Archive: `https://slingshot.mpi-sws.org/archive.7z` (HTTP 200, 18,170,620 bytes)
- SHA-256: `a58b21e3ff49799f635f073e84a80c60ec2e7ef6b20f80f2ff07383d520577bb`
- Header is encrypted; `py7zr` raises `PasswordRequired`
- No password is published on the project page or in the paper; no guessing or brute force was attempted
- Paper reports 1,176 malicious attachments: 247 RAR, 49 ZIP, 144 PDF, 655 Microsoft Office, 81 other
- The outer `archive.7z` is a research distribution container and was **not** counted as a malicious 7Z sample
- Samples obtained: **0**

### 2.3 MalShare — no archive corpus accessible

- The supplied key authenticates with a browser-like User-Agent (a default Python UA gets Cloudflare error 1010)
- `gettypes` exposes only **12 files** total; none are archives
- `search zip` and `search rar` return empty
- Samples obtained: **0**

### 2.4 URLhaus — no key

- Legacy downloads page returns HTTP 410 Gone
- API documentation requires an Auth-Key; none was available
- Samples obtained: **0**

### 2.5 MalwareBazaar — used

- Authenticated metadata queries: **31**
- Metadata records seen: **2,121**
- Known-hash comparison set: **959**
- Genuinely new candidates selected: **172**
- Accepted after download and validation: **157**
- `get_file_type` returns at most **100 rows** and ignores `offset`, `page`, `start`, and larger `limit` values; tag and signature queries supplemented it.
- `tag_zip` failed server-side with “Query execution time exceeded threshold”; the collector recorded the error and continued.
- AES ZIP delivery wrappers were opened with `pyzipper` using the fixed MalwareBazaar password; only the original sample was retained. Wrappers were never counted as ZIP samples.

---

## 3. Acquisition and validation

### 3.1 Selection and routing

| Declared selection | Selected | Rejected | Accepted as declared | Routed in | Final new |
|---|---:|---:|---:|---:|---:|
| ZIP | 40 | 3 | 37 | 0 | 37 |
| RAR | 30 | 0 | 29 | 1 (from GZIP) | 30 |
| 7-Zip | 59 | 4 | 55 | 2 (from RAR, TAR) | 57 |
| TAR | 3 | 1 | 1 | 0 | 1 |
| GZIP | 40 | 7 | 32 | 0 | 32 |
| **Total** | **172** | **15** | **154** | **3** | **157** |

The three routed samples were RAR → 7Z, TAR → 7Z, and GZIP → RAR. The final per-format new counts are therefore ZIP 37, RAR 30, 7-Zip 57, TAR 1, GZIP 32. Format identity was always taken from magic bytes, never from the declared type or filename.

### 3.2 Rejections

Fifteen selected candidates were rejected after download:

- 2 unrecognized magic
- 1 malformed ZIP
- 4 malformed 7Z
- 7 corrupt GZIP streams
- 1 unreadable TAR candidate

No rejected file was added to a manifest, and no malformed or mislabeled file was counted to inflate a format.

### 3.3 Independent audit

The new rows were re-audited independently of the acquisition script:

- 157 / 157 files exist
- 157 / 157 SHA-256 match the manifest
- 157 / 157 structural formats verified (magic bytes, plus bounded `tarfile` parsing for one legacy V7 TAR)
- 0 SHA-256 duplicates within or across formats
- 0 original manifest rows modified (verified against `_backup_20261120T090700Z`)

Fifty-two new 7Z files have encrypted headers. They are genuine 7z containers verified through the unencrypted 32-byte start header (signature, CRC, and bounds). No password was guessed and no member was extracted.

---

## 4. Final dataset

| Format | Malicious | High | Medium | Low | New | Benign | Reconciled total |
|---|---:|---:|---:|---:|---:|---:|---:|
| ZIP | 137 | 80 | 57 | 0 | 37 | 110 | 247 |
| RAR | 193 | 152 | 41 | 0 | 30 | 100 | 293 |
| 7-Zip | 100 | 68 | 32 | 0 | 57 | 103 | 203 |
| TAR | 57 | 46 | 11 | 0 | 1 | 100 | 157 |
| GZIP | 110 | 47 | 63 | 0 | 32 | 106 | 216 |
| **Total** | **597** | **393** | **204** | **0** | **157** | **519** | **1,116** |

- Every malicious sample is MalwareBazaar-origin.
- Benign samples are NapierOne (500), GitHub (7), local dataset (9), and 7-Zip.org (3).
- High, medium, and low confidence labels remain separate; no weakly corroborated sample was promoted.
- New family diversity: 116 new samples carry a known family signature; 41 do not. The new rows add 42 format-family pairs, including 15 7Z families, 13 ZIP families, and 10 RAR families.
- The source-label confound remains: malicious and benign sources are disjoint. Source identity must stay metadata for grouping and evaluation, never a predictive feature.

---

## 5. Training results

All five candidates were trained on the reconciled data with group-aware 70/15/15 splits and no SHA-256 or group overlap. Thresholds were selected on validation only; the test partition was not used for tuning.

| Format | Version | Model | Threshold | Test MCC | Test ROC-AUC | Test recall | Test FPR | Malicious test samples |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| ZIP | 0.3.0 | XGBoost | 0.800000 | 0.8944 | 0.9969 | 0.9000 | 0.0000 | 20 |
| RAR | 0.2.0 | Logistic (C=0.1) | 0.790000 | 0.9494 | 0.9615 | 0.9615 | 0.0000 | 26 |
| 7-Zip | 0.2.0 | XGBoost | 0.652046 | 0.9232 | 1.0000 | 0.9091 | 0.0000 | 11 |
| TAR | 0.2.0 | Logistic (C=1.0) | 0.910000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 9 |
| GZIP | 0.2.0 | Logistic (C=10.0) | 0.706867 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 16 |

### 5.1 Change from the previous active versions

| Format | Previous | New | MCC change | Recall change |
|---|---|---|---|---:|---:|
| ZIP | 0.2.0 (MCC 0.8708, recall 0.9333) | 0.3.0 (MCC 0.8944, recall 0.9000) | +0.0236 | −0.0333 |
| RAR | 0.1.0 (MCC 0.9479, recall 0.9583) | 0.2.0 (MCC 0.9494, recall 0.9615) | +0.0015 | +0.0032 |
| 7-Zip | 0.1.0 (MCC 0.5130, recall 0.3333) | 0.2.0 (MCC 0.9232, recall 0.9091) | **+0.4102** | **+0.5758** |
| TAR | 0.1.0 (MCC 1.0, recall 1.0) | 0.2.0 (MCC 1.0, recall 1.0) | 0 | 0 |
| GZIP | 0.1.0 (MCC 1.0, recall 1.0) | 0.2.0 (MCC 1.0, recall 1.0) | 0 | 0 |

The ZIP recall decrease is within a single split and is offset by higher MCC, ROC-AUC, and zero test false positives. The 7-Zip improvement is the material outcome of this mission.

### 5.2 7-Zip feature handling

The 7Z extractor previously marked header-encrypted archives unreadable, which would have excluded 52 recovered samples from training. It now sets `sevenzip_archive_readable=1.0` only when the 7z signature, start-header CRC, and bounds verify. Member-level features remain zero because they are genuinely unavailable, not because they are benign. A focused regression test covers the encrypted-header and truncated-header cases.

---

## 6. Activation and serving verification

`experiments/archive_candidates/training/activation_verification.json` records all five formats as `active_report_only_verified`.

| Format | Active model | Target analyzer | Threshold |
|---|---|---|---:|
| ZIP | `zip_candidate` v0.3.0 | `zip` | 0.800000 |
| RAR | `rar_candidate` v0.2.0 | `rar` | 0.790000 |
| 7-Zip | `7z_candidate` v0.2.0 | `sevenzip` | 0.652046 |
| TAR | `tar_candidate` v0.2.0 | `tar` | 0.910000 |
| GZIP | `gzip_candidate` v0.2.0 | `gzip` | 0.706867 |

- Exactly one active candidate exists per format.
- Serving pins `prediction = 0` and records `shadow_prediction`.
- Previous artifacts and sidecars remain on disk and inactive for rollback.
- `zip_candidate` v0.1.0 and v0.2.0 are both preserved and inactive.
- Full Enforcement remains disabled.
- Verification: archive route suite **45 passed, 1 skipped**; capability routing suite **93 passed**; archive foundation suite **17 passed**. The skip is the RAR no-active-model withheld-path test.

### 6.1 Registry defect found and fixed

The registry’s `is_sidecar_name` rule required a model name to start with a letter, so `7z_candidate` sidecars were invisible to overlap stand-down. Activating 7Z v0.2.0 therefore left v0.1.0 active and the serving check failed. The rule now accepts a leading digit, with a regression assertion in `tests/unit/test_ml/test_capability_routing.py`. Re-running activation produced exactly one active 7Z model.

---

## 7. Limitations

- **TAR remains below target:** 57 malicious samples, 43 short of 100. The single new TAR sample does not change that.
- **Single malicious source:** all 597 malicious samples come from MalwareBazaar. A source-holdout two-class metric is not possible.
- **Source-label confound:** malicious and benign sources are disjoint.
- **Small test partitions:** TAR and GZIP have 9 and 16 malicious test samples. Their perfect test metrics are not an independent reproduction.
- **Grouping is not family-aware:** the split groups by source folder/sequence/SHA-256, not by family or campaign.
- **Single recorded split:** metrics are one grouped split, not repeated cross-validation on the final test partition.
- **Header-encrypted 7Z:** 52 new 7Z samples expose only start-header structure; member-level features are unavailable by design.
- **Key hygiene:** the supplied MalwareBazaar and MalShare keys were shared in plaintext and should be rotated after the mission.

---

## 8. Artifacts and evidence

| Artifact | Path |
|---|---|
| Per-format manifests | `E:/MalGuard_Datasets/Archive_Research/<fmt>/<fmt>_manifest.jsonl` |
| Manifest backup | `E:/MalGuard_Datasets/Archive_Research/_backup_20261120T090700Z` |
| Acquisition script | `experiments/archive_candidates/scripts/acquire_mb_expansion.py` |
| Independent audit script | `experiments/archive_candidates/scripts/audit_expansion.py` |
| Independent audit result | `experiments/archive_candidates/malicious_dataset_expansion/expansion_audit.json` |
| Acquisition evidence | `experiments/archive_candidates/malicious_dataset_expansion/acquisition_evidence.json` |
| Training evidence | `experiments/archive_candidates/training/<fmt>_train_v<version>.json` |
| Activation evidence | `experiments/archive_candidates/training/activation_verification.json` |
| Previous activation baseline | `experiments/archive_candidates/training/activation_verification_v0.1.0_baseline.json` |
| Models | `models/<fmt>_candidate_v<version>.joblib` and `.json` |
| Reconciled manifests | `D:/MalGuard_Datasets/Archive_Research/reconciled` |

---

## 9. Constraints observed

- No archive content was executed, installed, or recursively unpacked.
- No MalwareBazaar or MalShare key was printed, logged, or hardcoded.
- No Slingshot password was guessed or brute-forced.
- No VxURL login was bypassed.
- The outer Slingshot `archive.7z` was not counted as a malicious 7Z sample.
- AES ZIP delivery wrappers were not counted as ZIP samples.
- Existing samples and manifest rows were preserved.
- No generic archive dataset or cross-format model was created.
- No weakly corroborated sample was promoted to reach a target.

---

## 10. Next actions

1. Seek additional genuine TAR samples from an independent, corroborated source.
2. Backfill structured `malware_family` and adopt family/campaign-aware grouping.
3. Add a source-diverse malicious corpus to break the source-label confound.
4. Rotate the MalwareBazaar and MalShare keys.
5. Keep Full Enforcement disabled until an explicit later decision.
