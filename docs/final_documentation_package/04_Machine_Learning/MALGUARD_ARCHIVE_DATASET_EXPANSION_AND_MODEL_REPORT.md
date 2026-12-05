# MalGuard Archive Dataset Expansion and Model Report

**Date:** 2026-11-20
**Scope:** ZIP, RAR, 7-Zip, TAR, GZIP archive candidates
**Status:** Five independent Report-Only models trained, registered, activated, and served. Full enforcement remains disabled.

---

## 1. Executive summary

| Format | Candidate | Version | State | Target analyzer | Threshold |
|---|---|---|---|---|---|
| ZIP | `zip_candidate` | **0.2.0** | Active / Report-Only | `zip` | 0.615109 |
| RAR | `rar_candidate` | 0.1.0 | Active / Report-Only | `rar` | 0.760000 |
| 7-Zip | `7z_candidate` | 0.1.0 | Active / Report-Only | `sevenzip` | 0.937710 |
| TAR | `tar_candidate` | 0.1.0 | Active / Report-Only | `tar` | 0.740000 |
| GZIP | `gzip_candidate` | 0.1.0 | Active / Report-Only | `gzip` | 0.713461 |

- NapierOne `tiny` packages supplied **100 provenance-verified benign archives per format** (500 total). Every outer package SHA-256 was verified against NapierOne's published hash file; every inner archive passed magic-byte and bounded-structure validation; **0 invalid and 0 duplicate** inner samples.
- Existing E: inventory was reconciled with the new D: inventory: **959 total samples** (ZIP 210, RAR 263, 7-Zip 146, TAR 156, GZIP 184), **0 SHA-256 duplicates**, **0 unresolved paths**.
- All five models use group-aware 70/15/15 splits by source-folder sequence. No group or SHA-256 crosses a split.
- ZIP v0.2.0 replaced v0.1.0 only after passing training, artifact validation, activation, and real serving checks. **ZIP v0.1.0 artifact, sidecar, and `zip_train.json` evidence are preserved for rollback.**
- A real 7-Zip serving defect was found and fixed: identification returned `sevenzip` while the target map was keyed by `7z`, causing every 7-Zip upload to degrade to `unavailable`. The route now resolves through `FORMAT_BY_TARGET`, and a regression test covers it.
- Every active candidate declares `report_only: true`; serving pins `prediction = 0` and records the would-be verdict in `shadow_prediction`. Nothing is enforced.

---

## 2. Constraints observed

- Static, bounded inspection only. No archive member was executed, installed, or extracted beyond the outer NapierOne distribution ZIP wrapper. Inner archive contents were never unpacked.
- New downloads were written only to `D:`. Existing `E:` data was read-only.
- No sample was uploaded for scanning.
- `MALWAREBAZAAR_AUTH_KEY` and `MALSHARE_API_KEY` were not present in this session's environment or `.env`; no new MalwareBazaar or MalShare API calls were made. Existing MalwareBazaar samples from the prior acquisition remain the malicious source.
- No labels, samples, metrics, or artifacts were fabricated. Formats without defensible two-class data would have remained static-only; all five had sufficient data after NapierOne.
- No unrelated MalGuard route or model artifact was modified.
- No Git commit was made.

---

## 3. Dataset expansion

### 3.1 Existing inventory (E:)

| Format | Benign | Malicious | Total |
|---|---:|---:|---:|
| ZIP | 10 | 100 | 110 |
| RAR | 0 | 163 | 163 |
| 7-Zip | 3 | 43 | 46 |
| TAR | 0 | 56 | 56 |
| GZIP | 6 | 78 | 84 |
| **Total** | **19** | **440** | **459** |

Malicious samples are MalwareBazaar originals extracted from AES wrappers in the prior mission. The wrappers themselves are not counted. Benign samples came from GitHub, local datasets, and 7-Zip.org.

### 3.2 NapierOne tiny acquisition (D:)

Source: `https://napierone.com.s3.eu-north-1.amazonaws.com/NapierOne/Data/`

| Format | Package | Outer bytes | Published SHA-256 | Extracted | Invalid | Duplicate | Inner bytes |
|---|---|---:|---|---:|---:|---:|---:|
| ZIP | `ZIP/ZIP-DEFLATE-tiny.zip` | 538,308,952 | `7702aa20914462aa39798c5c4659a2fa53e9ea90cf2cd9274cd433d03dbde8a2` | 100 | 0 | 0 | 452,772,251 |
| RAR | `RAR/RAR-tiny.zip` | 520,062,819 | `9e55960b1591334b7b74f2aa746a3b658c774fe478d89c208ec4e2f3575f355b` | 100 | 0 | 0 | 434,325,020 |
| 7-Zip | `7ZIP/7ZIP-LZMA2-tiny.zip` | 519,406,025 | `fb6a702a81e2a28dd9b34513a5ac33a119e1449b5b9306e44f9a459a3aee73a6` | 100 | 0 | 0 | 433,007,816 |
| TAR | `TAR/TAR-tiny.zip` | 538,760,648 | `5479eff18c537990c5e138a0772275dd13aaa19e2ea8921c98f9af21df1b5a3b` | 100 | 0 | 0 | 509,495,296 |
| GZIP | `GZIP/GZIP-tiny.zip` | 624,492,785 | `12ff7081683d02a5e5b02eacd4a665af296b6d8a4e35f93bdb4654536a369911` | 100 | 0 | 0 | 453,226,370 |

- The SHA-256 values above are the **published** values parsed from NapierOne's `*_zip_hashes.txt`, and each downloaded package was verified against its own published file before extraction.
- Inner names are sequential (`0001-zip-deflate.zip`, `0001-rar.rar`, `0001-7z-lzma2.7z`, `0001-tar.tar`, `0001-gz.gz`, through `0100`). Sequence IDs are used as group keys.
- Each package exposed 101–102 members; 1–2 were skipped by the selection rule, leaving exactly 100 selected inner archives per format.
- Only one 7-Zip compression variant (LZMA2) was used. Other variants were not acquired or counted; the tiny package contains one archive per source-folder sequence, so no multi-method variant grouping was needed. This is a deliberate scope decision, not a claim that other variants are unusable.
- Acquisition summary: `D:\MalGuard_Datasets\Archive_Research\napierone\napierone_acquisition.json`
- Per-format manifests: `D:\MalGuard_Datasets\Archive_Research\napierone\{format}\{format}_napierone_manifest.jsonl`
- Total NapierOne directory footprint (packages + inner samples + docs/hashes): 5,455,891,664 bytes (~5.08 GiB).

### 3.3 Reconciled training data

| Format | Benign | Malicious | Total | Benign groups | Malicious groups | SHA duplicates skipped | Unresolved paths |
|---|---:|---:|---:|---:|---:|---:|---:|
| ZIP | 110 | 100 | 210 | 110 | 100 | 0 | 0 |
| RAR | 100 | 163 | 263 | 100 | 163 | 0 | 0 |
| 7-Zip | 103 | 43 | 146 | 103 | 43 | 0 | 0 |
| TAR | 100 | 56 | 156 | 100 | 56 | 0 | 0 |
| GZIP | 106 | 78 | 184 | 106 | 78 | 0 | 0 |

Benign provenance after reconciliation:

- NapierOne: 100 per format, `label_confidence = provenance_verified_benign`.
- ZIP additionally has 1 GitHub high-confidence and 9 local-dataset medium-confidence benign samples.
- 7-Zip additionally has 3 high-confidence 7-Zip.org benign samples.
- GZIP additionally has 6 high-confidence GitHub benign samples.

Malicious samples remain MalwareBazaar-origin with high/medium confidence as recorded in the prior manifests. Medium-confidence rows were retained but are not treated as high-confidence evidence; the confidence distribution is recorded in each training evidence file.

Reconciled manifests (the exact rows used, with paths and group keys):

```
D:\MalGuard_Datasets\Archive_Research\reconciled\zip_train_manifest.jsonl
D:\MalGuard_Datasets\Archive_Research\reconciled\rar_train_manifest.jsonl
D:\MalGuard_Datasets\Archive_Research\reconciled\7z_train_manifest.jsonl
D:\MalGuard_Datasets\Archive_Research\reconciled\tar_train_manifest.jsonl
D:\MalGuard_Datasets\Archive_Research\reconciled\gzip_train_manifest.jsonl
```

---

## 4. Split and training method

Trainer: `experiments/archive_candidates/scripts/train_archive_grouped.py`

1. **Reconcile** existing E: manifests with NapierOne D: manifests.
2. **Deduplicate** by SHA-256; merge provenance source labels on collision.
3. **Group** by `source_folder_group` / `sequence_id` for NapierOne; existing single samples use their SHA-256 as a one-member group. A group spanning both classes is refused.
4. **Split 70/15/15 by group**, per class, with seed `20261120`. No group or SHA-256 crosses train/validation/test.
5. **Extract features** with the existing per-format bounded extractors and schemas. A sample whose structure is not readable is excluded and counted, never imputed.
6. **Compare models** with `GroupKFold` on the training groups: Logistic Regression C=0.1/1.0/10.0 and shallow XGBoost.
7. **Select the threshold on validation only**: maximize MCC subject to FPR <= 1/9.
8. **Evaluate once on the held-out test groups** and record per-source results.
9. **Write an artifact/sidecar only if all activation criteria pass.**

Activation criteria:

```json
{
  "min_benign_primary": 5,
  "min_malicious_primary": 10,
  "min_groups_per_class": 2,
  "max_test_fpr": 0.35,
  "min_test_recall": 0.3,
  "require_no_group_overlap": true,
  "require_no_sha256_overlap": true
}
```

All five candidates passed. No test-set tuning was performed; the threshold comes from validation.

---

## 5. Training results

| Format | Version | Best model | Threshold | Test B/M | Recall | FPR | MCC | ROC-AUC | Avg. precision |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| ZIP | 0.2.0 | Logistic C=10.0 | 0.615109 | 16 / 15 | 0.9333 | 0.0625 | 0.8708 | 0.9833 | 0.9815 |
| RAR | 0.1.0 | XGBoost shallow | 0.760000 | 15 / 24 | 0.9583 | 0.0000 | 0.9479 | 0.9750 | 0.9840 |
| 7-Zip | 0.1.0 | Logistic C=1.0 | 0.937710 | 15 / 6 | 0.3333 | 0.0000 | 0.5130 | 0.9667 | 0.9444 |
| TAR | 0.1.0 | XGBoost shallow | 0.740000 | 15 / 8 | 1.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 |
| GZIP | 0.1.0 | Logistic C=0.1 | 0.713461 | 16 / 12 | 1.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 |

Grouped cross-validation means (training groups only):

| Format | Selected model | CV ROC-AUC | CV MCC | CV recall | CV FPR |
|---|---|---:|---:|---:|---:|
| ZIP | Logistic C=10.0 | 0.9896 | 0.8953 | 0.8996 | 0.0133 |
| RAR | XGBoost shallow | 0.9913 | 0.9567 | 0.9652 | 0.0000 |
| 7-Zip | Logistic C=1.0 | 0.9244 | 0.8683 | 0.8857 | 0.0258 |
| TAR | XGBoost shallow | 0.9982 | 0.9807 | 0.9750 | 0.0000 |
| GZIP | Logistic C=0.1 | 0.9685 | 0.8929 | 0.9800 | 0.0767 |

Per-source test breakdown:

| Format | Benign source | Benign test | Benign false positives | Malicious source | Malicious test | Malicious detected |
|---|---|---|---:|---:|---|---:|---:|
| ZIP | NapierOne | 16 | 1 | MalwareBazaar | 15 | 14 |
| RAR | NapierOne | 15 | 0 | MalwareBazaar | 24 | 23 |
| 7-Zip | NapierOne | 15 | 0 | MalwareBazaar | 6 | 2 |
| TAR | NapierOne | 15 | 0 | MalwareBazaar | 8 | 8 |
| GZIP | NapierOne | 16 | 0 | MalwareBazaar | 12 | 12 |

### 5.1 7-Zip caveat

7-Zip is the weakest result: the test split contains only **6 malicious samples**, and the validation-selected threshold of **0.937710** detected **2 of 6** (recall 0.3333) with zero false positives. ROC-AUC is 0.9667 and average precision is 0.9444, so the ranking signal is materially better than the thresholded recall suggests, but the thresholded result is not deployment evidence. The model passes the pre-declared report-only criteria and remains Report-Only; it must not be promoted to enforcement on this evidence.

TAR and GZIP report perfect test metrics on 8 and 12 malicious samples respectively. Those numbers are small-sample results from one recorded split and are not independent reproductions.

---

## 6. Activation and real serving verification

Activation script: `experiments/archive_candidates/scripts/activate_archive_candidates.py`
Verification report: `experiments/archive_candidates/training/activation_verification.json`

For each format the script:

1. Checks that the sidecar declares `report_only: true` and a valid frozen threshold.
2. Loads the model through the production `ModelRegistry`, which verifies the artifact digest against the sidecar.
3. Runs a pre-activation inference with the exact artifact.
4. Calls `registry.activate_exact(...)` with the artifact SHA-256 as an additional identity assertion.
5. Confirms `get_active_for_analyzer(target)` returns the exact candidate/version.
6. Runs the real `AnalysisExecutor._predict_archive` path on one benign and one malicious sample and confirms `outcome = predicted`, `report_only = true`, `prediction = 0`, and a recorded shadow verdict.

| Format | Active model | Binding verified | Benign sample P | Malicious sample P | Shadow recorded | Prediction pinned |
|---|---|---|---:|---:|---|---|
| ZIP | `zip_candidate` v0.2.0 | yes | 0.0011 | 0.9998 | yes | 0 |
| RAR | `rar_candidate` v0.1.0 | yes | 0.0694 | 0.9694 | yes | 0 |
| 7-Zip | `7z_candidate` v0.1.0 | yes | 0.9190 | 0.9225 | yes (both below threshold) | 0 |
| TAR | `tar_candidate` v0.1.0 | yes | 0.0751 | 0.8033 | yes | 0 |
| GZIP | `gzip_candidate` v0.1.0 | yes | 0.7148 | 0.7391 | yes (both above threshold) | 0 |

The serving probabilities above are smoke-test values from one sample per class, not evaluation metrics. The GZIP benign sample lies just above the frozen threshold, which is a reminder that the threshold is brittle at small benign counts even though the held-out GZIP test had zero false positives.

### 6.1 ZIP v0.1.0 preservation

- `models/zip_candidate_v0.1.0.joblib` — preserved, unchanged.
- `models/zip_candidate_v0.1.0.json` — preserved; `is_active` is now `false`.
- `experiments/archive_candidates/training/zip_train.json` — preserved v0.1.0 evidence.
- Activation of v0.2.0 stood down v0.1.0 through the registry's overlap handling. The verification report records `zip_v010_is_active_after: false` and `zip_v010_artifact_preserved: true`.

### 6.2 7-Zip serving defect found and fixed

Before the fix, `_identify_archive_format` returned `"sevenzip"` for 7-Zip magic, while `TARGET_BY_FORMAT` is keyed by `"7z"`. The direct lookup raised `KeyError: 'sevenzip'`, and every 7-Zip upload degraded to `unavailable`. The fix resolves through the existing inverse map:

```python
target = TARGET_BY_FORMAT[FORMAT_BY_TARGET[fmt]]
```

A regression test (`test_sevenzip_routing_resolves_target_analyzer`) was added to `tests/unit/test_ml/test_archive_ml_routes.py`. The 7-Zip route now activates and serves.

---

## 7. Source investigations

### 7.1 StaticMalFiles — DOI `10.17632/42yh2dg8s2.1`

Inspected the actual Mendeley Data attachment metadata and downloaded the only attachment:

- File: `ficheiro_final.csv`
- Size: 438,709 bytes
- Published SHA-256: `72ab72f6af522fc8115eb99be5748a97a6e05ebd13ef2673ccaddf8340abd85c`
- Downloaded SHA-256: matches exactly.
- Shape: 1,237 rows × 32 columns.
- Label distribution: 703 benign, 534 malicious.
- Columns are pre-extracted features plus metadata (`sha256`, `filename`, `extension`, `classification`, entropy, sections, strings, instructions, etc.).
- Archive-named rows: **10 total** (9 `.zip`, 1 `.rar`), **all labeled malicious**, no benign archive rows.
- No raw binaries are attached. The dataset is a feature table, not a sample corpus.

Conclusion: not usable for MalGuard archive training. It provides no raw archive bytes, no benign archive rows, and its feature schema is not the MalGuard archive contract. It was not counted as archive training data.

### 7.2 MEADE — arXiv `1804.08162`

The paper (Rudd, Harang, Saxe; Sophos) describes:

- ~5,023,243 malicious/benign Office documents scraped from VirusTotal.
- ~1,000,000 likely benign Office documents from Common Crawl, submitted to VirusTotal for labeling.
- ~500k ZIP archives scraped from VirusTotal, split 70/30 by `first_seen` timestamp.
- The ZIP experiments use central-directory and last-1-MB features, with DNN and XGBoost reaching >0.99 AUC.

No dataset download link, DOI, or repository was found in the paper. It describes data collected by scraping VirusTotal under Sophos's access. Therefore the ~500k ZIP archives are **not publicly downloadable** on the evidence reviewed, and MEADE supplied no samples to this mission. Its archive portion is ZIP-only, so it would not cover RAR, 7-Zip, TAR, or GZIP.

### 7.3 MalShare

- The API documentation requires a registered user `api_key` on every call (`/api.php?api_key=[API_KEY]&action=...`).
- `MALSHARE_API_KEY` was absent from both the process environment and `.env`.
- No MalShare API calls or downloads were made; the 2,000 calls/day allowance was not consumed.
- MalShare remains an untapped source pending an operator-supplied key.

### 7.4 MalwareBazaar

- `MALWAREBAZAAR_AUTH_KEY` was absent from the current process environment and `.env`.
- No new MalwareBazaar queries or downloads were made in this session.
- The 440 existing malicious archives in the E: inventory were acquired in the prior mission and are the malicious population used here.

---

## 8. Artifacts

| Artifact | Bytes | SHA-256 |
|---|---:|---|
| `models/zip_candidate_v0.2.0.joblib` | 2,081 | `9daa395235dabd9bc23e7b9654607be4071b5f1fb670242081ade799363d9b55` |
| `models/zip_candidate_v0.2.0.json` | 6,498 | `27173deabb50a8d7835a119932355379b276d94ec52ab1d7a563914d8c99e46d` |
| `models/rar_candidate_v0.1.0.joblib` | 223,919 | `8f1697d6668f57783aa07cb0d3a5493423db7803e4896efaec78484eb504fbb6` |
| `models/rar_candidate_v0.1.0.json` | 6,420 | `4c4dafdfadc496a910517d9074ee70804b02ac54e9496042eeb66c461926425a` |
| `models/7z_candidate_v0.1.0.joblib` | 2,049 | `f77e436ec8e91f1cd8cc737ccb7f6e771a1fb1e0aff80869894072caa2021feb` |
| `models/7z_candidate_v0.1.0.json` | 6,583 | `befd3e153d0e8600dd29723a17e2af16578e7d5776fd66d8d5f3ac4a8566282d` |
| `models/tar_candidate_v0.1.0.joblib` | 222,015 | `5b66f9b2b89e578224bb1212ef4dea58cab2dba9403219f3e1533ef8fe6e0ef9` |
| `models/tar_candidate_v0.1.0.json` | 6,117 | `b1f36816b86d85c3b0e86749475b1ea3d01cb906493b33a227a24faf73fb7e45` |
| `models/gzip_candidate_v0.1.0.joblib` | 1,761 | `4fae477a45ba9506f943d26fe007460e433e3cabbdb24c6ed6660f5b39715f77` |
| `models/gzip_candidate_v0.1.0.json` | 6,088 | `0ac9a2ad5fe983f1b0becbee51b3882314d201c2ee27e5b4ae9c969778790abe` |

Training evidence:

```
experiments/archive_candidates/training/zip_train_v0.2.0.json
experiments/archive_candidates/training/rar_train_v0.1.0.json
experiments/archive_candidates/training/7z_train_v0.1.0.json
experiments/archive_candidates/training/tar_train_v0.1.0.json
experiments/archive_candidates/training/gzip_train_v0.1.0.json
experiments/archive_candidates/training/activation_verification.json
```

Scripts:

```
experiments/archive_candidates/scripts/acquire_napierone.py
experiments/archive_candidates/scripts/train_archive_grouped.py
experiments/archive_candidates/scripts/activate_archive_candidates.py
```

All five sidecars declare `report_only: true`, `is_active: true`, their format-specific `target_analyzer`, and `routing_contract.exclusive: true` with the format's `routing_contract.structural_subtype`. No generic `archive_candidate` exists.

---

## 9. Verification

### 9.1 Targeted archive suite

```
python -m pytest tests/unit/test_ml/test_archive_ml_routes.py -q
43 passed, 1 skipped
```

The skip is the RAR "no active model" withheld-path test, which is intentionally skipped now that a RAR candidate is installed.

### 9.2 Related regression suite

```
python -m pytest \
  tests/unit/test_ml/test_archive_malware_foundation.py \
  tests/unit/test_analyzers/test_archive_analyzer.py \
  tests/unit/test_ml/test_registry_lifecycle_identity.py \
  tests/unit/test_ml/test_models.py \
  tests/unit/test_evidence/test_executor_trace.py -q
57 passed, 5 failed
```

The 5 failures are in `tests/unit/test_evidence/test_executor_trace.py` and are **pre-existing and unrelated**:

- `test_verdict_event_does_not_change_the_verdict`
- `test_evidence_sections_recorded_flags`
- `test_diagnostics_crash_does_not_fail_the_analysis`
- `test_envelope_crash_does_not_fail_the_analysis`
- `test_withheld_is_distinct_from_unavailable`

Cause: the fixture patches `InferenceService.predict`, but `_predict_pdf` calls `engine.predict` directly, so the fixture's `prediction=1, confidence=0.9` result is never applied; the real active PDF model scores the synthetic 2-feature dict and the analysis ends inconclusive. The same 5 tests fail with the archive change stashed at `HEAD` (`8d39877`), confirming they are not caused by this work. They were left untouched because they are outside the archive scope.

### 9.3 Activation verification

`activation_verification.json` records, for every format:

- artifact binding verified,
- exact active candidate/version,
- report-only declaration,
- frozen threshold,
- pre-activation inference,
- real benign/malicious serving outcomes with `prediction = 0` and a shadow verdict,
- ZIP v0.1.0 inactive and preserved.

---

## 10. Limitations and risks

1. **Source-label correlation.** Benign samples come from NapierOne, GitHub, local datasets, and 7-Zip.org; malicious samples come only from MalwareBazaar. A model can learn source-correlated packaging/metadata rather than malware behavior. The held-out split is group-aware but not source-held-out.
2. **Source holdout is not feasible for a two-class metric.** Holding out MalwareBazaar would leave no malicious test set. Per-source test counts are reported instead. A future mission should add a second independent malicious source and a second benign archive source.
3. **7-Zip thresholded recall is weak.** 2/6 malicious test samples detected at threshold 0.937710, despite ROC-AUC 0.9667. The 7-Zip model is Report-Only and should not be promoted without more malicious 7-Zip data.
4. **Small test sets.** TAR (8 malicious) and GZIP (12 malicious) perfect scores are small-sample results from one split, not independent reproductions. ZIP's 1 false positive in 16 benign test samples is likewise a coarse estimate.
5. **NapierOne is provenance-verified, not a malware benchmark.** Its archives are benign by construction from document/image folders. `provenance_verified_benign` means the source and structure were verified, not that the corpus is representative of all benign archive traffic.
6. **Single recorded split.** No repeated nested evaluation or independent reproduction was performed. Metrics are training-time measurements.
7. **Threshold brittleness.** The GZIP serving smoke test placed a benign sample just above the frozen threshold. Report-only mode prevents harm, but the threshold should be re-derived when more benign data is available.
8. **Feature scope.** Existing extractors are bounded and static; encrypted or unsupported archives may be unreadable and are withheld rather than guessed.
9. **No enforcement evidence.** Report-Only activation is not a claim of production readiness. No Full Enforcement was enabled for any archive model.

---

## 11. Rollback

To restore ZIP v0.1.0:

```python
from malguard.ml.registry.model_registry import ModelIdentity, ModelRegistry

registry = ModelRegistry()
registry.activate_exact(
    ModelIdentity(
        name="zip_candidate",
        version="0.1.0",
        target_analyzer="zip",
    )
)
```

This stands down v0.2.0 and re-activates the preserved v0.1.0 artifact. The v0.1.0 artifact and `zip_train.json` evidence were not modified; the sidecar's `is_active` flag was flipped to `false` during the v0.2.0 activation and will be flipped back by this rollback.

To stand down any other archive candidate without deleting it:

```python
registry.deactivate_exact(
    ModelIdentity(name="7z_candidate", version="0.1.0", target_analyzer="sevenzip")
)
```

Deactivation only flips `is_active`; artifacts and evidence remain on disk.

---

## 12. Recommended next steps

1. Obtain a second independent malicious archive source (MalShare key, or another vetted feed) to enable source-holdout evaluation.
2. Acquire more malicious 7-Zip samples before considering a 7-Zip v0.2.0; the current test set has only 6 malicious samples.
3. Add a second independent benign archive source to test whether the models generalize beyond NapierOne packaging.
4. Re-derive thresholds with larger validation sets; keep the validation-only rule and never tune on test.
5. Run an API-level upload test for all five routes when the serving environment is available; the executor-level serving path is verified here.
6. Keep all five candidates Report-Only until independent reproduction and source-diverse evaluation exist.

---

## 13. Bottom line

The archive expansion produced **five independent, format-specific, Report-Only models** with real benign data from NapierOne and the existing malicious inventory. ZIP v0.2.0 has a materially stronger grouped-CV profile than v0.1.0 (MCC 0.8953 vs 0.7086; FPR 0.0133 vs 0.30) and preserves the old artifact for rollback. The 7-Zip serving defect is fixed and regression-tested. StaticMalFiles, MEADE, and MalShare were investigated and are documented as unusable or inaccessible on the evidence available. Enforcement remains off, and the 7-Zip and small-test-set limitations are explicit rather than hidden.
