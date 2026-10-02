# M3 completion report — Feature-Schema Contract & PE Inference Recovery

**Milestone:** M3
**Gate:** G3
**Date:** 2026-09-26
**Verdict:** **G3 = PASS**

Supporting documents:

* `docs/ml/FEATURE_SCHEMA_SPECIFICATION.md`
* `docs/ml/MODEL_COMPATIBILITY_MATRIX.md`
* `docs/ml/PE_INFERENCE_VALIDATION.md`

Checkpoint before any code was changed:
`C:\Users\Ibrahim\AppData\Local\Temp\opencode\mgaudit\m3_checkpoint_20260926_000815.zip`
(522 000 bytes; M3 baseline 150 passed; `data/analyses.json` sha256
`74DBD433EB08F341F8E1D951D978715F400143FCFCF633DED1DB34D38D4401EA`, 285 782 bytes).

---

## 1. Two headline answers (reported separately, as required)

| Question | Answer |
| --- | --- |
| **Is PE inference operational?** | **Yes.** Bytes → thrember → `flatten_features` → schema check → 231-float vector → XGBoost v1.0 → prediction + confidence, reachable end to end through `POST /api/v1/analyze/upload`, deterministic across processes. |
| **Has predictive performance been independently validated?** | **Partially.** Reproduced on the official held-out EMBER2024 test splits that exist in the repo: **PDF** acc 0.942 / AUC 0.980 / MCC 0.887 (24 000 rows) and **APK** acc 0.879 / AUC 0.953 / MCC 0.758 (96 000 rows), derived in this project from raw labelled rows through the shipped code path. **Not** validated for **PE** or **ELF** — no such data on this machine — and the aggregate `metrics` in `models/*.json` remain unreproduced. |

## 2. What was implemented

### 2.1 Shared training-identical extractor (new)

* `malguard/ml/universal_features.py` — `safe_float`, `flatten_features`,
  `required_feature_keys`, `extract_raw_features`, `extract_universal_features`,
  `extract_universal_features_from_path`, `stable_string_key`.
  Mirrors `train_universal.py` statement for statement; the only deliberate
  difference is the deterministic string branch documented in
  `FEATURE_SCHEMA_SPECIFICATION.md` §6.
* `malguard/ml/universal_schema.py` — the versioned contract: ordered
  `FEATURE_NAMES` (231), `REQUIRED_KEYS` (55), `OPTIONAL_KEYS` (176),
  `UNIVERSAL_SCHEMA` (`schema_id 9e8169dd826762ec`,
  `names_id d0382dd831d6348a`, version `1.0.0`).

### 2.2 Strict versioned schema contract

* `malguard/ml/schema.py` — added order-sensitive `contract_schema_id()`,
  frozen `FeatureSchema`, required/optional-aware `check_feature_schema()`;
  retained `feature_schema_id()` and `REQUIRED_COVERAGE` for M2 record
  continuity.
* `malguard/ml/engine.py` — `_schema_for()` binds a `universal` model to the
  contract and **raises `FeatureSchemaMismatch` on a reordered, renamed or
  truncated feature list before any vector is built**; `_vectorize()`
  zero-fills only `optional_keys`; `MLResult.schema_id` carries the
  order-sensitive id.
* `malguard/common/types.py` — `MLResult.schema_id` field added.

### 2.3 Single authoritative inference path

* `malguard/ml/inference.py` (new) — `InferenceService` + `UnsupportedFileType`;
  the **only** caller of `MLEngine.predict` in the codebase.
* `malguard/analyzers/base.py` — concrete `analyze()` = extract + static risk;
  `ml_result` / `ml_error` always `None` at analyzer level.
* All five analyzers rewritten; the analyzer-level `ml_engine` calls (dead
  code: they always raised `ModelNotFound` and the result was discarded) are
  removed. `grep` confirms no `ml_engine` reference remains in `malguard/`.
* `malguard/api/routes/analyze.py` — `_run_analysis` now calls
  `inference_service.predict(...)`; `UnsupportedFileType` and
  `FeatureSchemaMismatch` are stored as `ml_error` at INFO and the analysis
  continues; unexpected errors at WARNING.

### 2.4 Explicit model-to-file-type compatibility

* `malguard/ml/compatibility.py` (new) — `ModelCompatibility`,
  `MODEL_COMPATIBILITY`, `KNOWN_FILE_TYPES`, `compatibility_matrix()`.
  Universal scores `pe`, `apk`, `pdf`; refuses `script`, `archive`, `unknown`.
* `malguard/api/routes/models.py` — `GET /api/v1/models/compatibility`.
* `malguard/api/schemas/__init__.py` — `AnalysisResponse.schema_id`.
* `malguard/api/routes/analyze.py::_to_response` — emits `schema_id`.
* `malguard/dashboard/routes.py` + `templates/models.html` — "Scores: … /
  Not scored: …" rendered from the compatibility record, not hard-coded.

### 2.5 Regression tests for the original C1 defect

* `tests/conftest.py` — `_build_minimal_pe()` + `realistic_pe_bytes`
  (structurally valid PE32, parses with `pefile` and `thrember`), plus a
  `training_pipeline` fixture that AST-loads `safe_float` / `flatten_features`
  from `train_universal.py` without executing it.

## 3. Modified / created files

**New (19)**

```
malguard/ml/universal_features.py
malguard/ml/universal_schema.py
malguard/ml/compatibility.py
malguard/ml/inference.py
tests/unit/test_ml/test_universal_features.py
tests/unit/test_ml/test_universal_schema.py
tests/unit/test_ml/test_compatibility_matrix.py
tests/unit/test_ml/test_schema_contract.py
tests/unit/test_ml/test_inference_service.py
tests/integration/test_pe_inference.py
tests/integration/test_ember2024_parity.py
docs/ml/FEATURE_SCHEMA_SPECIFICATION.md
docs/ml/MODEL_COMPATIBILITY_MATRIX.md
docs/ml/PE_INFERENCE_VALIDATION.md
docs/audit/M3_COMPLETION_REPORT.md          (this file)
scripts/evaluation/collect_pe_evidence.py   (evidence collector; was in %TEMP%, relocated by M8)
scripts/evaluation/eval_heldout_split.py    (labelled-set evaluation; was in %TEMP%, relocated by M8)
docs/audit/evidence/m3/pe_inference_samples.json   (sample dump)
docs/audit/evidence/m3/heldout_split_metrics.json  (metric dump)
docs/audit/evidence/m3/MANIFEST.md                 (hashes + reproduction commands)
```

**Modified (12)**

```
malguard/ml/schema.py
malguard/ml/engine.py
malguard/common/types.py
malguard/analyzers/base.py
malguard/analyzers/pe/analyzer.py
malguard/analyzers/apk/analyzer.py
malguard/analyzers/pdf/analyzer.py
malguard/analyzers/script/analyzer.py
malguard/analyzers/archive/analyzer.py
malguard/api/routes/analyze.py
malguard/api/routes/models.py
malguard/api/schemas/__init__.py
malguard/dashboard/routes.py
malguard/dashboard/templates/models.html
tests/conftest.py
```

**Deliberately not modified:** `train_universal.py` (historical record of the
training run; cannot be executed without the corpus), `models/*` (frozen
artefacts), `malguard/risk/engine.py` (already correct).

## 4. Tests executed and actual results

```
pytest -q                                    ->  235 passed in 13.26 s
pytest --cov=malguard                        ->  235 passed, TOTAL 3803 stmts,
                                                1558 covered = 59 %
ruff check <26 modified/new .py files>       ->  All checks passed!
ruff check .                                 ->  132 errors  (M2 baseline: 134)
sha256 data/analyses.json                    ->  74DBD433EB08F341F8E1D951D978715F400
                                                143FCFCF633DED1DB34D38D4401EA
size data/analyses.json                      ->  285782 bytes (unchanged)
```

| Milestone | Tests | Coverage | ruff (repo-wide) |
| --- | --- | --- | --- |
| M1 | 120 | 54 % | 163 |
| M2 | 150 | 56 % | 134 |
| **M3** | **235** | **59 %** | **132** |

85 new tests, zero regressions, zero new lint violations in modified files,
production analysis history untouched.

### 4.1 New coverage by gate criterion

| Criterion | Tests |
| --- | --- |
| Versioned schema contract | `tests/unit/test_ml/test_universal_schema.py` (contract matches all three model metadata files, order-sensitively; id changes on reorder/rename/policy change; required ∪ optional == names, disjoint) |
| Incompatible vectors rejected | `tests/unit/test_ml/test_schema_contract.py` (missing required, non-numeric required, reordered/renamed/truncated model list — model `predict` never called) |
| Single inference path | `grep` evidence above + `tests/unit/test_ml/test_inference_service.py` |
| File-type routing | `tests/unit/test_ml/test_compatibility_matrix.py`, `tests/unit/test_ml/test_inference_service.py` |
| No fabricated probabilities | `tests/integration/test_pe_inference.py::TestRoutingRefusesUntrainedFormats` |
| C1 regression | `tests/integration/test_pe_inference.py::TestC1Regression` |
| Reproducible PE extraction | `tests/unit/test_ml/test_universal_features.py::TestTrainingParity`, `::TestDeterminism` + integration reference comparison |
| Flattener parity on **labelled** EMBER2024 rows | `tests/integration/test_ember2024_parity.py::TestFlattenerMatchesTrainingOnLabelledRows` |
| Shipped path beats chance on held-out labelled rows | `...::TestModelScoresLabelledRows` |
| Existing tests pass | 235/235 |
| No new lint violations | `ruff check` on all modified/new files |

### 4.2 Measured evidence

**Feature-extraction parity**

* **2 880** feature values compared across 12 Windows system binaries against
  an independently generated reference (AST-loaded training code); **24**
  differ, all `machine` / `subsystem`.
* **120 000** labelled EMBER2024 test rows (24 000 PDF + 96 000 APK) compared
  against the same reference; **0** differ. Caveat: those rows carry no
  `header.coff.machine` / `header.optional.subsystem`, so the two deviating
  features are `0.0` on both sides there — the deviation is exercised by the PE
  binaries, not by these rows. Documented in
  `PE_INFERENCE_VALIDATION.md` §3.3.
* Vector `sha256` for `kernel32.dll` identical under `PYTHONHASHSEED` 1,
  987654321 and 31337; legacy `hash()` gives 18725 vs 52582.

**Held-out evaluation derived in this project**

| | PDF test split | APK test split |
| --- | --- | --- |
| Rows / positives | 24 000 / 12 000 | 96 000 / 48 000 |
| Accuracy | 0.94233 | 0.87881 |
| AUC-ROC | 0.98012 | 0.95330 |
| F1 / precision / recall | 0.94023 / 0.97580 / 0.90717 | 0.87695 / 0.89061 / 0.86371 |
| MCC | 0.88686 | 0.75797 |
| TP / FP / TN / FN | 10886 / 270 / 11730 / 1114 | 41458 / 5092 / 42908 / 6542 |
| Single-row path == bulk path | yes | yes |

Reproduction of the model's own held-out split for 2 of the 6 trained file
types — not a fresh holdout, and **no PE figure**.

**Model evidence**

* `machine` + `subsystem` account for **2.4126 %** of total XGBoost split gain
  (split thresholds are large integers in `[0, 65536)`, proving training used
  the salted `hash()` branch).
* Nine contract features have zero total gain: `dd_0_size`, `dd_0_virtual`,
  `dd_9_size`, `file_align`, `size_of_headers`, `size_of_image`, `timestamp`,
  `vc_0_size`, `vc_1_size`.

## 5. Remaining issues

| # | Issue | Severity | Disposition |
| --- | --- | --- | --- |
| R1 | `machine` / `subsystem` differ from the training matrix (2.41 % of split gain) because training used a salted `hash()` whose key is unrecoverable | Medium, quantified | Documented; fixed only by approved **M3b** retraining |
| R2 | `E:\EMBER2024` absent → **no PE/ELF labelled rows**, so PE quality and the six-type aggregate cannot be measured. Only `datasets/ember2024/{apk,pdf}/raw/*_test.jsonl` exist locally (120 000 rows, used for §4.2) | High | Partially worked around for `apk`/`pdf`; PE still unmeasured. Blocks any PE accuracy claim; M3b needs the full corpus |
| R3 | Aggregate `metrics` in `models/*.json` are still unreproduced; the per-subtype figures measured here are materially lower for APK (0.879 vs 0.962 recorded) | Medium | Not displayed anywhere; must not be quoted as validated |
| R4 | `feature_names` was derived from the *first* training row, so only `sec_0`/`sec_1`/`vc_0`/`vc_1` exist; `sec_2..sec_4`, `vc_2..vc_4` are dropped for every row | Low | Consistent between training and inference; recorded; fix requires M3b |
| R5 | Repo-wide ruff still reports **132** pre-existing errors (tracked debt) | Low | Unchanged policy: no repo-wide rewrite |
| R6 | `mypy` is not installed; type checking has never been run | Low | Not part of G3 |
| R7 | C6 (event-loop blocking) still live — `GET /{id}` stalls ~4.8 s during analysis | **High** | M6, per roadmap; untouched by M3 |
| R8 | C5 (no auth, `allow_origins=["*"]` with credentials) | **High** | Release-blocking, per roadmap; untouched by M3 |
| R9 | No process/file-system isolation for uploaded samples (C7) | **High** | Release-blocking; untouched by M3 |
| R10 | M2 honesty rules re-verified: `235 passed`, no unverified claims re-introduced | — | Closed |

## 6. Gate G3

| # | Criterion | Evidence | Result |
| --- | --- | --- | --- |
| 1 | Strict, versioned feature-schema contract | `universal_schema.py` + `FEATURE_SCHEMA_SPECIFICATION.md`; `schema_id` covers names-in-order, dtype, extractor, extractor version, preprocessing, missing-value policy | ✅ PASS |
| 2 | Deliberately incompatible vectors rejected | `test_schema_contract.py` — reordered / renamed / truncated model lists, missing required, non-numeric required; model `predict` asserted **not** called | ✅ PASS |
| 3 | Single authoritative ML inference path | Only `malguard/ml/inference.py` calls `MLEngine.predict`; analyzers cannot set `ml_result`; grep confirms zero `ml_engine` references in `malguard/` | ✅ PASS |
| 4 | Explicit model-to-file-type compatibility | `malguard/ml/compatibility.py`, `GET /api/v1/models/compatibility`, dashboard block, `MODEL_COMPATIBILITY_MATRIX.md` | ✅ PASS |
| 5 | No fabricated probabilities for unsupported formats | `UnsupportedFileType` raised before vector construction; `test_inference_service.py` asserts the model is never reached; integration test asserts `ml_confidence is None` | ✅ PASS |
| 6 | Regression tests covering original C1 | `tests/integration/test_pe_inference.py::TestC1Regression` + `test_schema_contract.py` | ✅ PASS |
| 7 | Reproducible PE feature extraction **or** documented M3b plan | Reproducible: 2 880/2 880 PE values reproduced modulo 2 documented features, cross-process identical, plus 120 000 labelled EMBER2024 rows at 0 drift. M3b retraining plan documented in `PE_INFERENCE_VALIDATION.md` §4 (needs approval) | ✅ PASS |
| 8 | All existing tests passing | `235 passed` (M2 baseline 150 all still present and green) | ✅ PASS |
| 9 | No new lint violations in modified files | `ruff check` on all 26 modified/new `.py` files → `All checks passed!`; repo-wide 132 ≤ 134 | ✅ PASS |

**Gate G3: PASS (9/9).**

### Explicit statements required by M3

* **PE inference is operational.**
* **Predictive performance was independently reproduced for `pdf` and `apk`**
  (PDF acc 0.942 / AUC 0.980, APK acc 0.879 / AUC 0.953, derived in this
  project from 120 000 labelled held-out rows through the shipped code path).
* **Predictive performance was NOT validated for `pe` or `ELF`,** and the
  aggregate `metrics` recorded in `models/*.json` were NOT reproduced. No PE
  accuracy figure is claimed anywhere.
* **No retraining was performed.** M3b is a proposal requiring explicit
  approval before any training run.

## 7. Next milestone

Per `docs/audit/RECOVERY_ROADMAP.md`, **M4 — Execution Isolation**:

1. move `_run_analysis` off the event loop into a bounded worker
   (`ProcessPoolExecutor` or a semaphore-guarded thread pool; Celery/Redis
   explicitly not required);
2. enforce `settings.analysis_timeout_seconds` (currently dead);
3. enforce `security/limits.py` constants.

**Gate G4:** with 12 concurrent 37 MB uploads in flight,
`GET /api/v1/health` responds in < 200 ms throughout; peak RSS bounded; a
deliberately hanging analysis is terminated at the configured timeout; PE
extraction for a 37.5 MB file well under the current 12.61 s.

This is where the live-confirmed C6 stall (`GET /{id}` returning at 5 407 ms
for a request issued at 597 ms → 4.8 s block) gets fixed. C5, C7, SEC-*
remain open and are covered by M5+.
