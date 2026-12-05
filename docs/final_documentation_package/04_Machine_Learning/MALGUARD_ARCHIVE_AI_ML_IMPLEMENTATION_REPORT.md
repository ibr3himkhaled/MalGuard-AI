# MalGuard Archive AI/ML Implementation Report

**Status: ZIP candidate v0.1.0 trained and activated (Report-Only). RAR, 7Z, TAR, GZIP remain Static-Only.**

---

## 1. Executive Summary

| Question | Answer |
|---|---|
| Archive AI/ML routes built? | Infrastructure: **Yes** for all 5 formats. Active models: **1 (ZIP)**. |
| Formats covered | ZIP, RAR, 7Z, TAR, GZIP |
| Each format independent? | Yes — separate schema, extractor, compatibility record, target analyzer |
| Generic `archive_candidate`? | **No** — explicitly forbidden, does not exist |
| Any model shared between formats? | **No** |
| Active candidates | ZIP: `zip_candidate` v0.1.0, Active / Report-Only |
| Enforcement enabled? | **No** |

ZIP is the only format with sufficient two-class verified data (100 malicious + 10 benign) for supervised training. All other formats lack sufficient benign samples and remain Static-Only.

---

## 2. Phase 1 — Dataset Acquisition Evidence

### 2.1 Sources investigated

| Source | URL / DOI | License / Access | Result |
|---|---|---|---|
| StaticMalFiles | `10.17632/42yh2dg8s2.1`, `data.mendeley.com/datasets/42yh2dg8s2/1` | CC BY 4.0 | **Not the claimed dataset.** Mendeley API returns 10 unrelated results. No archive malware samples found. |
| MalwareBazaar | `mb-api.abuse.ch/api/v1/` | API key required | **Access recovered.** Header `Auth-Key` (not `API-KEY`). All 6 file-type queries return `query_status: ok`. 440 malicious samples acquired. |
| GitHub source archives | `github.com/apache/...` | Project licenses | apache-subversion, apache-maven, apache-httpd, apache-apr, apache-apr-util, apache-mina downloaded as benign samples. |
| Official 7-Zip releases | `github.com/ip7z/7zip/releases` | LGPL | 7z2606-extra.7z, 7z2606-src.7z, lzma2606.7z — downloaded OK, structurally validated. |
| RAR test fixtures | `ssokolow/rar-test-files` | — | Not downloaded. Parser test fixtures only, not real-world training samples. |
| C-Prot | `c-prot.com/en/research` | — | Metadata CSV only, no binaries. Auxiliary source. |
| Local dataset inventory | `datasets/`, `real_world_dataset/`, `E:\MalGuard_Datasets` | — | Benign ZIP and GZIP samples from local datasets. |

### 2.2 Acquisition summary by format

| Format | Malicious | Benign | Total | Two-class viable? | Decision |
|---|---|---|---|---|---|
| ZIP | 100 | 10 | 110 | **Yes** | Trained & activated |
| RAR | 163 | 0 | 163 | **No** | Static-Only (no benign data) |
| 7Z | 43 | 3 | 46 | **No** | Static-Only (insufficient benign) |
| TAR | 56 | 0 | 56 | **No** | Static-Only (no standalone benign TAR) |
| GZIP | 78 | 6 | 84 | **No** | Static-Only (insufficient benign) |
| **Grand total** | **440** | **19** | **459** | | |

### 2.3 Manifests

Per-format JSONL manifests under `E:\MalGuard_Datasets\Archive_Research/<format>/<format>_manifest.jsonl`:

| Manifest | Rows |
|---|---|
| `zip/zip_manifest.jsonl` | 110 |
| `rar/rar_manifest.jsonl` | 163 |
| `7z/7z_manifest.jsonl` | 46 |
| `tar/tar_manifest.jsonl` | 56 |
| `gzip/gzip_manifest.jsonl` | 84 |

Each manifest entry includes: SHA-256, original filename, file size, actual structural format (magic-byte identified), source URL, source name, collection timestamp, package identity, release version/commit, malware family, label, label confidence, evidence, structural validation result, parent-container relationship, duplicate status.

### 2.4 Storage used

`E:\MalGuard_Datasets\Archive_Research/` — approximately 4.0 GB on disk (472 files).

---

## 3. Phase 2 — Architecture Implementation

### 3.1 Design: Approach A

Extend the existing shared Archive Analyzer (`malguard/analyzers/archive/`) and implement five completely independent format-specific ML pipelines. No separate static analyzer per format; no generic `archive_candidate`; one format → one candidate → one ML route.

### 3.2 Files created/modified

| File | Action | Purpose |
|---|---|---|
| `malguard/ml/archive_schemas.py` | Created | 5 distinct FeatureSchema contracts (zip/rar/sevenzip/tar/gzip) |
| `malguard/ml/archive_zip_features.py` | Created | ZIP bounded central-directory extractor (23 features) |
| `malguard/ml/archive_rar_features.py` | Created | RAR bounded header extractor (22 features) |
| `malguard/ml/archive_7z_features.py` | Created | 7Z bounded header extractor (22 features) |
| `malguard/ml/archive_tar_features.py` | Created | TAR bounded header extractor (19 features) |
| `malguard/ml/archive_gzip_features.py` | Created | GZIP header/footer extractor (13 features) |
| `malguard/ml/compatibility.py` | Modified | Added ZIP/GZIP/TAR/RAR/SEVENZIP rationale strings + 5 ModelCompatibility records |
| `malguard/ml/engine.py` | Modified | Register ARCHIVE_SCHEMAS in `_registered_schemas()` |
| `malguard/execution/executor.py` | Modified | Added `_predict_archive()`, `_identify_archive_format()`, dispatch branch for `file_type == "archive"` |
| `tests/unit/test_ml/test_archive_ml_routes.py` | Created | 43 tests covering all 23 required categories |
| `tests/unit/test_ml/test_archive_malware_foundation.py` | Modified | Updated to reflect new archive ML architecture |
| `tests/unit/test_ml/test_compatibility_matrix.py` | Modified | Added 5 archive target analyzers to expected compatibility matrix |
| `experiments/archive_candidates/scripts/acquire_mb_phase1b.py` | Created | MalwareBazaar acquisition script (fixed Auth-Key header, pyzipper AES extraction) |
| `experiments/archive_candidates/scripts/train_archive_generic.py` | Created | Generic training script for any archive format |
| `experiments/archive_candidates/scripts/train_zip_v010.py` | Created | ZIP-specific training script |
| `experiments/archive_candidates/scripts/acquire_phase1_light.py` | Created | Phase 1 acquisition script |

### 3.3 Schema contracts

Each schema: `schema_version="1.0.0"`, `dtype="float64"`, all keys required, `compatible_models=(f"{label}_candidate",)`.

| Schema | Label | Feature count | Feature prefix | Target analyzer |
|---|---|---|---|---|
| ZIP_SCHEMA | `zip` | 23 | `zip_` | `zip` |
| RAR_SCHEMA | `rar` | 22 | `rar_` | `rar` |
| SEVENZIP_SCHEMA | `sevenzip` | 22 | `sevenzip_` | `sevenzip` |
| TAR_SCHEMA | `tar` | 19 | `tar_` | `tar` |
| GZIP_SCHEMA | `gzip` | 13 | `gzip_` | `gzip` |

Schema IDs are all distinct. No feature name is shared between schemas.

### 3.4 Compatibility records

Five records added to `MODEL_COMPATIBILITY`, each supporting only `FileType.ARCHIVE.value` ("archive") and bound to its own target analyzer. No generic "archive" contract exists.

### 3.5 Executor dispatch

`_predict()` now routes `file_type == "archive"` to `_predict_archive()`, which:
1. Identifies format by magic bytes (PK / Rar! / 7z / 1f 8b / ustar) — never extension alone
2. Extracts format-specific features
3. Routes to the dedicated target analyzer via `inference_service.check("archive", target)`
4. Gets the active model from `registry.get_active_for_analyzer(target)`
5. Applies the frozen threshold from the sidecar
6. Declares `report_only=True` when the sidecar declares it

A `.tar.gz` upload is routed once to GZIP (outer container); it is never passed through both TAR and GZIP routes.

### 3.6 Preservation of existing static analysis

The existing `ArchiveAnalyzer` and `extract_archive_features` are **untouched**. All existing archive analyzer/limits/foundation tests pass. The static analyzer remains the only archive path for files without an active ML candidate.

---

## 4. Phase 3 — Training and Activation

### 4.1 ZIP candidate v0.1.0 — TRAINED AND ACTIVATED

| Attribute | Value |
|---|---|
| Model type | Logistic Regression (C=10.0, class_weight=balanced) |
| Feature count | 23 |
| Schema ID | `zip` schema (1.0.0) |
| Training data | 100 malicious + 10 benign verified ZIP packages |
| Split | Stratified 70/15/15 (train=76, val=17, test=17) |
| Threshold | 0.6778 (validation-selected, FPR cap met) |
| Artifact | `models/zip_candidate_v0.1.0.joblib` |
| Sidecar | `models/zip_candidate_v0.1.0.json` |
| Status | Active / Report-Only (local) |

**Artifact storage:** `models/` is gitignored. The ZIP artifact and sidecar
remain local-only and are not published to GitHub; the hashes are recorded in
`experiments/archive_candidates/training/zip_train.json`.

**Test metrics:**
| Metric | Value |
|---|---|
| MCC | 1.0000 |
| ROC-AUC | 1.0000 |
| Recall | 1.0000 |
| FPR | 0.0000 |
| Confusion matrix | [[2, 0], [0, 15]] |

### 4.2 Other formats — Static-Only

| Format | Malicious | Benign | Reason |
|---|---|---|---|
| RAR | 163 | 0 | No benign samples found after exhaustive search |
| 7Z | 43 | 3 | Insufficient benign data for defensible supervised model |
| TAR | 56 | 0 | No standalone benign TAR; inner TARs from `.tar.gz` are excluded so content is not scored by both routes |
| GZIP | 78 | 6 | Insufficient benign data; test ROC-AUC=0.5000 (random) |

Five inner TAR streams were extracted from the benign GZIP samples for
inspection; they are stored under `derived_tar/` and are not TAR training
samples.

Per mission rules: "Do not invent labels or manufacture a real-world dataset from synthetic files" and "Do not claim supervised detection results without both classes." Formats with insufficient benign data remain Static-Only.

---

## 5. Phase 4 — Testing and Verification

### 5.1 New archive ML route tests: `tests/unit/test_ml/test_archive_ml_routes.py`

**43 tests passed, 0 failed, 0 skipped, 0 xfailed.** The ZIP active-model test
skips on a clean checkout because the model artifact lives in the gitignored
`models/` directory; it passed locally with the artifact installed.

All 23 required categories covered:

| # | Category | Test class |
|---|---|---|
| 1 | Genuine ZIP identification | `TestGenuineFormatIdentification::test_zip_identified_by_magic_bytes` |
| 2 | Genuine RAR4/RAR5 identification | `TestGenuineFormatIdentification::test_rar_identified_by_magic_bytes` |
| 3 | Genuine 7Z identification | `TestGenuineFormatIdentification::test_sevenzip_identified_by_magic_bytes` |
| 4 | Genuine TAR identification | `TestGenuineFormatIdentification::test_tar_identified_by_magic_bytes` |
| 5 | Genuine GZIP identification | `TestGenuineFormatIdentification::test_gzip_identified_by_magic_bytes` |
| 6 | TAR.GZ outer-container routing | `TestTarGzRouting` |
| 7 | Extension spoofing | `TestExtensionSpoofing` |
| 8 | Malformed archive handling | `TestMalformedArchiveHandling` |
| 9 | Encrypted archive handling | `TestEncryptedArchiveHandling` |
| 10 | Format-specific feature extraction | `TestFormatSpecificFeatureExtraction` |
| 11 | Schema consistency and finite values | `TestSchemaConsistency` |
| 12 | Dedicated model registry selection | `TestDedicatedModelRegistrySelection` |
| 13 | No cross-format model routing | `TestNoCrossFormatRouting` |
| 14 | No generic Archive ML candidate | `TestNoGenericArchiveCandidate` |
| 15 | Actual inference through production executor | `TestExecutorInference` |
| 16 | Report-Only behavior | `TestReportOnlyBehavior` |
| 17 | Path traversal without extraction | `TestPathTraversalIndicators` |
| 18 | Decompression-bomb limits | `TestDecompressionBombLimits` |
| 19 | Excessive entry-count limits | `TestExcessiveEntryCountLimits` |
| 20 | Nested archive depth limits | `TestNestedArchiveDepthLimits` |
| 21 | Duplicate archive entries | `TestDuplicateArchiveEntries` |
| 22 | RAR multi-volume handling | `TestRarMultiVolumeHandling` |
| 23 | Preservation of static analyzer | `TestStaticAnalyzerPreserved` |

### 5.2 Updated foundation tests: `tests/unit/test_ml/test_archive_malware_foundation.py`

**17 tests passed, 0 failed.** Updated to reflect the new archive ML infrastructure.

### 5.3 Existing archive tests (preservation)

**44 tests passed, 0 failed** across `test_archive_analyzer.py`, `test_archive_limits.py`. Existing static-analysis functionality fully preserved.

### 5.4 Compatibility matrix tests

**9 tests passed, 0 failed.** Updated to include 5 new archive target analyzers.

### 5.5 ZIP inference verification

Verified through the production executor:
- **Benign ZIP** (maven-3.9.9.zip): prediction=0, confidence=0.0013, report_only=True, shadow=0 ✅
- **Malicious ZIP** (Скрага_Ротацiя_X.zip): prediction=0 (report-only pinned), confidence=0.9999998, shadow=1 ✅
- **Non-archive file**: withheld with "no recognizable archive structure" ✅

### 5.6 Safety verification

- No archive member content extracted (bounded header/metadata reads only)
- Nothing executed, nothing installed, no `msiexec`
- No decompression bombs triggered (header-size reads only)
- No samples uploaded to external scanning services
- MalwareBazaar rate limits respected (API queried with delays between requests)

---

## 6. Phase 5 — Final Route Inventory

| Format | Candidate | Version | Active | Report-Only | Real inference verified | Status |
|---|---|---|---|---|---|---|
| ZIP | `zip_candidate` | v0.1.0 | **Yes** | Yes | **Yes** | **Active / Report-Only** |
| RAR | `rar_candidate` | v0.1.0 | No | N/A | No | **Static-Only** (no benign data) |
| 7Z | `sevenzip_candidate` | v0.1.0 | No | N/A | No | **Static-Only** (insufficient benign) |
| TAR | `tar_candidate` | v0.1.0 | No | N/A | No | **Static-Only** (no standalone benign data) |
| GZIP | `gzip_candidate` | v0.1.0 | No | N/A | No | **Static-Only** (insufficient benign) |

**Summary:** 1 of 5 formats has an active AI/ML model (ZIP, Report-Only). 4 of 5 formats remain Static-Only. All 5 formats have complete ML route infrastructure (schema, extractor, compatibility, executor dispatch).

---

## 7. Limitations

1. **RAR: no benign samples** — 163 malicious RAR samples acquired but zero benign samples found after exhaustive search (GitHub, official sources, local datasets). RAR is proprietary; few open-source projects distribute .rar files.
2. **7Z: insufficient benign data** — 43 malicious + 3 benign. Too few benign samples for a defensible supervised model.
3. **TAR: no standalone benign data** — 56 malicious + 0 standalone benign. Five inner TARs extracted from `.tar.gz` samples are excluded so the same content is not scored by both the GZIP and TAR routes.
4. **GZIP: insufficient benign data** — 78 malicious + 6 benign. Model trained but test ROC-AUC=0.5000 (random chance). Model artifacts removed; format remains Static-Only.
5. **MalwareBazaar API header** — Initial queries used wrong header name (`API-KEY` instead of `Auth-Key`). Fixed; all 4 API keys were valid.
6. **StaticMalFiles DOI** — Resolves to unrelated datasets, not the claimed malware dataset.
7. All candidates except ZIP remain unactivated until sufficient two-class training data is available.

---

## 8. Next Steps (when data becomes available)

1. Acquire benign RAR, TAR, 7Z, GZIP samples (GitHub releases, official project distributions, alternative sources).
2. Train each format independently with group-aware splits (no cross-format mixing).
3. Register each artifact in `models/`, activate as `Active / Report-Only`.
4. Verify real inference through the executor for each format.
5. Update this report with training metrics and activation evidence.
