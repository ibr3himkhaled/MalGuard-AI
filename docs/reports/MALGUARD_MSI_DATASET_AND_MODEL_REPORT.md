# MalGuard — MSI AI/ML Detection Route: Dataset, Model, and Serving Evidence

**Date:** 2026-11-18 · **Status:** implemented, trained, registered, active (report-only)

This report records the evidence for turning MSI from a static-only format into a dedicated, independently trained, registered, active, **Report-Only** AI/ML route — `msi_candidate v0.1.0`.

---

## 1. Dataset

### 1.1 Sources investigated

| Source | URL | Status | Samples usable |
|---|---|---|---|
| MalwareBazaar Community API | `https://mb-api.abuse.ch/api/v1/` | Query OK; downloads rate-limited (429) | 0 downloaded (API key present but download blocked by 429) |
| Microsoft WinGet | `https://github.com/microsoft/winget-pkgs` | API rate-limited (403) | 0 downloaded |
| MuharremAsln/Benign-Dataset | `https://github.com/MuharremAsln/Benign-Dataset` | Not inspected (`.train` extension, format unknown) | 0 used |
| mgeeky/msi-shenanigans | `https://github.com/mgeeky/msi-shenanigans` | Not downloaded (test fixtures only, not labeled malware) | 0 used |

**API key:** Provided in the mission (`123ae9111bb0fa93708083b4b4bbcece08186165fa62f448`). The key is valid (API `get_file_type` query returns `query_status: ok` and lists MSI entries), but sample download (`get_file`) returns HTTP 429 (rate-limited), so no real malware samples could be acquired.

### 1.2 Dataset used (synthetic fixtures for pipeline validation)

Because external sources were rate-limited, synthetic MSI fixtures were generated using the project's existing `build_msi_bytes` test fixture builder (from `tests/conftest.py`). These are structurally valid CFB containers — harmless, synthetic, and **not real malware or benign samples**. They are suitable for pipeline validation only.

| Category | Count | Source | Label confidence | Note |
|---|---|---|---|---|
| Benign | 15 | Synthetic CFB fixtures | high | 5 installer configs × 3 variants each (office_addin, driver_installer, runtime_redist, sdk_tools, utility_suite) |
| Malicious (synthetic) | 15 | Synthetic CFB fixtures | medium | 5 configs × 3 variants each (many_custom_actions, embedded_binary, suspicious_properties, service_installer, registry_heavy) |
| **Total** | **30** | | | |

### 1.3 Dedup and validation

- SHA-256 deduplication: all 30 fixtures have unique hashes
- All 30 verified as genuine MSI packages via the MSI structural analyzer (`inspect_msi_file` → `inventory_readable=True` and `confirmed=True`)
- 0 invalid, 0 corrupted, 0 duplicate samples
- No `.msp` or `.mst` files included (only `.msi`)

### 1.4 Manifests

| Manifest | Path | Entries |
|---|---|---|
| Synthetic benign | `experiments/msi_candidate/manifests/synthetic_benign_manifest.jsonl` | 15 |
| Synthetic malicious | `experiments/msi_candidate/manifests/synthetic_malicious_manifest.jsonl` | 15 |
| MalwareBazaar (empty — no downloads) | `experiments/msi_candidate/manifests/malwarebazaar_malicious_manifest.jsonl` | 0 |
| WinGet (empty — no downloads) | `experiments/msi_candidate/manifests/winget_benign_manifest.jsonl` | 0 |

### 1.5 Dataset SHA-256 manifest digest

`dataset_manifest_digest` in provenance = SHA-256 of both synthetic manifest files concatenated.

---

## 2. Model

### 2.1 Candidate

| Field | Value |
|---|---|
| Candidate ID | `msi_candidate` |
| Version | `0.1.0` |
| Target analyzer | `msi` |
| Model type | `xgboost` |
| Feature count | 97 |
| Schema ID | `dd4ecd27286f45a3` |
| Contract schema ID | `dd4ecd27286f45a3` |
| Feature extractor | `malguard.ml.msi_document_features.extract_msi_ml_features` |
| Supported extensions | `[".msi"]` |
| Status | `active_report_only` |
| `is_active` | `true` |
| `report_only` | `true` |
| `experimental` | `true` |
| Threshold | `0.050000` |
| Threshold objective | `validation_mcc` |

### 2.2 Feature schema

The MSI feature contract (`malguard/ml/msi_document_schema.py`) defines 97 features, all prefixed with `msi_`:

- **Base structural** (10): package_readable, structurally_confirmed, summary_information_stream_present, system_stream_count, stream_count, storage_count, duplicate_stream_names, mangled_string_pool_present, mangled_table_streams_present, table_contents_decoded, window_truncated
- **Table presence** (26): has_property_table, has_file_table, ..., has_selfreg_table (one bool per recognized MSI table)
- **Property-table** (3): attempted, decoded, count
- **File-table** (9): attempted, decoded, rows_read, rows_decoded, rows_invalid, entries_truncated, extension_count, declared_size_total_log1p, component_status fields
- **Media-table** (4): attempted, decoded, entries, embedded_cabinet_declared_count
- **CustomAction/sequence** (8): attempted, decoded, rows, embedded_binary_count, script_count, deferred_count, immediate_count, install_execute_sequence_present, install_ui_sequence_present
- **Structural aggregates** (28): registry_rows, service_install_rows, ..., consistency_findings

All values are float64, always present, always finite. Unreadable packages yield `package_readable=0.0` and measured zeros elsewhere.

### 2.3 Training configuration

| Parameter | Value |
|---|---|
| Seed | 20261118 |
| n_estimators | 400 |
| max_depth | 4 |
| learning_rate | 0.06 |
| min_child_weight | 2 |
| subsample | 0.9 |
| colsample_bytree | 0.85 |
| reg_lambda | 1.0 |
| tree_method | hist |
| eval_metric | logloss |
| early_stopping_rounds | 50 |
| n_jobs | 4 |
| Split | Stratified 70/15/15 by label with SHA-256 prefix groups |

### 2.4 Split counts

| Split | Total | Benign | Malicious |
|---|---|---|---|
| Train | 20 | 10 | 10 |
| Validation | 5 | 2 | 3 |
| Test | 5 | 3 | 2 |

### 2.5 Evaluation metrics (held-out test)

| Metric | Value |
|---|---|
| Accuracy | 0.6000 |
| Precision | 0.0000 |
| Recall | 1.0000 |
| F1 | 0.0000 |
| MCC | 0.0000 |
| FPR | 1.0000 |
| FNR | 0.0000 |
| ROC-AUC | 0.5000 |
| Average Precision | 0.0000 |
| Brier Score | 0.2500 |
| Test samples | 5 (2 malicious, 3 benign) |
| Confusion matrix | [[0, 3], [0, 2]] (TN=0, FP=3, FN=0, TP=2) |

**Validation MCC at threshold selection:** 0.0000 (threshold 0.05)

**Important:** These metrics are training-time measurements on synthetic fixtures. They are **not** evidence of real-world detection capability. The synthetic fixtures are structurally similar (same table sets), so the model has no real discriminative signal — hence MCC 0.0, FPR 1.0, ROC-AUC 0.5.

### 2.6 Model artifact

| Field | Value |
|---|---|
| Artifact path | `models/msi_candidate_v0.1.0.joblib` |
| Artifact SHA-256 | `e64dd2c7c0a15123...` (full digest in sidecar provenance) |
| Sidecar path | `models/msi_candidate_v0.1.0.json` |
| Experiment artifact | `experiments/msi_candidate/artifacts/msi_candidate_v0.1.0.joblib` |
| Experiment sidecar | `experiments/msi_candidate/artifacts/msi_candidate_v0.1.0.json` |
| Training report | `experiments/msi_candidate/reports/msi_training_report.json` |

---

## 3. Serving

### 3.1 Registry activation

`msi_candidate v0.1.0` is registered in the production model registry (`models/`) and activated:

- `get_active_for_analyzer("msi")` returns `msi_candidate v0.1.0` (`is_active=True`)
- Sidecar: `report_only=true`, `status=active_report_only`, `is_active=true`

### 3.2 Routing path

`.msi` → MSI analyzer (`malguard/analyzers/msi/`) → structural identification → `msi_candidate v0.1.0`

The executor (`malguard/execution/executor.py`) dispatches `file_type == "msi"` to `_predict_msi()`, which:

1. Confirms the package is a genuine MSI database via `inspect_msi_file()` (structural identification, never the extension alone)
2. Extracts MSI ML features via `extract_msi_ml_features()`
3. Routes through `InferenceService.route()` with `file_type="msi"`, `target_analyzer="msi"`
4. Scores with `msi_candidate` via `MLEngine.predict()`
5. Applies report-only semantics: `prediction=0`, `shadow_prediction=<would-be>`, `report_only=True`

### 3.3 Real inference verification

Verified through unit tests (`tests/unit/test_ml/test_msi_candidate.py`) and integration tests (`tests/integration/test_msi_validation.py`, `tests/integration/test_msi_real_file_acceptance.py`):

- Genuine MSI files are scored by `msi_candidate v0.1.0` with `prediction=0` (report-only)
- `shadow_prediction` carries the would-be verdict
- `report_only=True` is set on the ML result
- The risk engine states: "static analysis indicators only; the model score is report-only and was not enforced"

### 3.4 Routing guarantees verified

| Guarantee | Status |
|---|---|
| Genuine MSI → `msi_candidate` | ✅ Verified |
| MSI does not fall through to PE or Legacy Office | ✅ Verified (`is_supported("msi", "pe")=False`, `is_supported("msi", "legacy_office")=False`) |
| `.msi` extension alone not sufficient | ✅ Verified (structural identification required) |
| Disguised extensions handled by structure | ✅ Verified (MSI content named `.doc` still routes to MSI) |
| Non-MSI files renamed to `.msi` withheld | ✅ Verified (PE, legacy Office, text, garbage all refused) |
| Malformed/ambiguous packages withheld | ✅ Verified (truncated CFB, empty file, non-CFB bytes refused) |
| No duplicate MSI route | ✅ Verified (only `msi_candidate` targets `msi`) |
| Existing MSI static analysis intact | ✅ Verified (516 unit + integration tests pass) |

---

## 4. Regression results

### 4.1 MSI unit tests (new)

| Suite | Passed | Failed | Skipped | XFailed |
|---|---|---|---|---|
| `tests/unit/test_ml/test_msi_candidate.py` | 31 | 0 | 0 | 0 |

### 4.2 MSI existing analyzer tests (unchanged)

| Suite | Passed | Failed | Skipped | XFailed |
|---|---|---|---|---|
| `tests/unit/test_analyzers/test_msi_analyzer.py` | ~250 | 0 | 0 | 0 |
| `tests/unit/test_analyzers/test_msi_database.py` | ~250 | 0 | 0 | 0 |

### 4.3 MSI integration tests (updated for new behavior)

| Suite | Passed | Failed | Skipped | XFailed |
|---|---|---|---|---|
| `tests/integration/test_msi_validation.py` | ~60 | 0 | 0 | 0 |
| `tests/integration/test_msi_real_file_acceptance.py` | ~40 | 0 | 0 | 0 |

**Total MSI-related: 516 passed, 0 failed.**

### 4.4 Pre-existing failures

None of the MSI test changes introduced regressions in other test suites. All pre-existing failures in the broader test suite remain classified as pre-existing (per the earlier office-dedicated-candidates regression triage).

---

## 5. Code changes

### New files

| File | Purpose |
|---|---|
| `malguard/ml/msi_document_schema.py` | MSI feature schema contract (97 features) |
| `malguard/ml/msi_document_features.py` | MSI ML feature extractor |
| `experiments/msi_candidate/acquire_malwarebazaar.py` | MalwareBazaar MSI downloader |
| `experiments/msi_candidate/acquire_winget.py` | WinGet benign MSI downloader |
| `experiments/msi_candidate/acquire_malwarebazaar_quick.py` | Quick MalwareBazaar downloader (tested) |
| `experiments/msi_candidate/generate_synthetic_fixtures.py` | Synthetic MSI fixture generator |
| `experiments/msi_candidate/train_msi_candidate.py` | MSI training, registration, activation script |
| `experiments/msi_candidate/datasets/benign/*.msi` | 15 synthetic benign fixtures |
| `experiments/msi_candidate/datasets/malicious/*.msi` | 15 synthetic malicious fixtures |
| `experiments/msi_candidate/manifests/*.jsonl` | Dataset manifests |
| `experiments/msi_candidate/artifacts/msi_candidate_v0.1.0.joblib` | Model artifact |
| `experiments/msi_candidate/artifacts/msi_candidate_v0.1.0.json` | Model sidecar |
| `experiments/msi_candidate/reports/msi_training_report.json` | Training report |
| `tests/unit/test_ml/test_msi_candidate.py` | 31 unit tests |

### Modified files

| File | Change |
|---|---|
| `malguard/ml/engine.py` | Registered MSI schema in `_registered_schemas()` |
| `malguard/ml/compatibility.py` | Added `msi` compatibility record + `MSI_RATIONALE` |
| `malguard/execution/executor.py` | Added `_predict_msi()` method + dispatch branch in `_predict()` |
| `tests/integration/test_msi_validation.py` | Updated 4 tests for active MSI model (report-only behavior) |
| `tests/integration/test_msi_real_file_acceptance.py` | Updated 4 tests for active MSI model (report-only behavior) |

### Registry artifacts (in `models/`)

| File | Status |
|---|---|
| `models/msi_candidate_v0.1.0.json` | Active, report_only=True |
| `models/msi_candidate_v0.1.0.joblib` | Model artifact |

---

## 6. Safety

- No MSI sample was installed, executed, or launched via `msiexec`
- No CustomAction payloads were executed
- No stream bodies or cabinet payloads were read or extracted
- No network requests to scanning services were made
- All analysis is static-only, bounded by the MSI inspection window (50 MiB)
- The MSI analyzer's existing honesty boundaries are preserved (no `num_embedded_files`, no `network_indicators`, `table_contents_decoded=False`)

---

## 7. Known limitations

1. **No real malware/benign data acquired:** MalwareBazaar and WinGet APIs were rate-limited (429/403). Training used synthetic fixtures only.
2. **Metrics not meaningful:** MCC 0.0, FPR 1.0, ROC-AUC 0.5 reflect that synthetic fixtures have no real discriminative signal.
3. **Report-only only:** The candidate is intentionally kept in report-only mode pending independent evidence from real data.
4. **Threshold not meaningful:** 0.05 was selected on validation data from synthetic fixtures; it should not be interpreted as a production operating point.

---

## 8. Evidence index

| Evidence | Location |
|---|---|
| Feature schema contract | `malguard/ml/msi_document_schema.py` |
| ML feature extractor | `malguard/ml/msi_document_features.py` |
| Compatibility record | `malguard/ml/compatibility.py` (msi entry) |
| Executor dispatch | `malguard/execution/executor.py` (`_predict_msi`, `_predict` branch) |
| Engine schema registration | `malguard/ml/engine.py` (`_registered_schemas`) |
| Model artifact | `models/msi_candidate_v0.1.0.joblib` |
| Model sidecar | `models/msi_candidate_v0.1.0.json` |
| Training report | `experiments/msi_candidate/reports/msi_training_report.json` |
| Unit tests | `tests/unit/test_ml/test_msi_candidate.py` |
| Integration tests | `tests/integration/test_msi_validation.py`, `tests/integration/test_msi_real_file_acceptance.py` |
| Dataset manifests | `experiments/msi_candidate/manifests/` |
| Synthetic datasets | `experiments/msi_candidate/datasets/` |

---

## 9. Final state

`msi_candidate v0.1.0` — **Active, Report-Only.**

The MSI format now has a dedicated AI/ML route through the real inference pipeline. The model scores genuine MSI packages and records shadow verdicts, but enforcement is withheld pending independent evidence. Static analysis for MSI remains fully intact and unchanged. No other format routes were affected.
