# Win64 AI Implementation Report — `win64_candidate v0.3.0`

**Date:** 2026-10-31  
**Mission:** M50 — Win64 PE malware detection through the complete lifecycle  
**Scope:** Official EMBER2024 Win64 rows only; no raw malware, no pretrained EMBER models, no other file types

---

## 1. What was built

| Artifact | Path | Purpose |
|----------|------|---------|
| Feature contract (2,568 names) | `malguard/ml/ember_pe_features.py` | `EMBER_PE_FEATURE_NAMES`, `FEATURE_GROUP_DIMS`, `raw_record_to_vector`, `extract_ember_pe_features`, `detect_pe` |
| Schema contract (v3.0.0) | `malguard/ml/ember_pe_schema.py` | `EMBER_PE_SCHEMA`, `EMBER_PE_SCHEMA_ID = 362aac2dd40866ec`, `EMBER_PE_SCHEMA_VERSION = "3.0.0"` |
| Scorer wrapper | `malguard/ml/ember_pe_model.py` | `EmberPEModel` — picklable xgboost booster with pinned `best_iteration` scoring |
| Compatibility policy | `malguard/ml/compatibility.py` | `MODEL_COMPATIBILITY["win64"]` — target `win64`, `pe` only, schema 3.0.0 |
| Schema registration | `malguard/ml/engine.py` | `_registered_schemas()` now includes `EMBER_PE_SCHEMA` alongside `UNIVERSAL_SCHEMA` and `PE_SCHEMA` |
| Training script | `scripts/training/train_win64_v030.py` | Streaming zip read → global SHA-256 dedup → chronological matrices → QuantileDMatrix → early-stopped xgboost → sidecar + artifact + record |
| Focused tests | `tests/unit/test_ml/test_win64_candidate.py` | Contract, extractor, sidecar, integrity, registry, routing-preparation |

All code is in the repository; no datasets, malware samples, or training caches are committed.

---

## 2. Dataset

| Split | Weeks | Unique rows | Source |
|-------|-------|-------------|--------|
| Train | 0–43 | 440,000 | `Win64_train.zip` (52 weekly JSONL, streamed) |
| Validation | 44–51 | 80,000 | Same archive, chronological |
| Test | 52–63 | 119,993 | 12 official `*_test.jsonl` files (frozen) |

**Duplicate policy:** The train archive contains 1,040,000 lines but only 520,000 unique SHA-256 values (every week is 20,000 lines / 10,000 unique). Global deduplication by SHA-256 is mandatory and performed before any row enters a matrix. The test split also has 7 cross-week duplicates, giving 119,993 unique (59,993 benign / 60,000 malicious).

**Corpus digest:** `bb59f3638e6e4b4d442b3bcc0e82467f3b2842d5a621064988d32ccbf3143bab` (SHA-256 over sorted `[name, sha256]` of the train archive and all 12 test files). Recorded in `experiments/win64_v030/dataset_identity.json`.

**No randomisation:** The split is strictly chronological by `week_id`. The official test weeks 52–63 are touched **once**, after the decision threshold is fixed on validation. The test set is never used for hyper-parameter choice, early stopping, threshold selection, or any comparison between runs.

---

## 3. Feature contract (2,568 dims, 12 groups)

| Group | Dims | Group | Dims |
|-------|------|-------|------|
| general | 7 | imports | 1,282 |
| histogram | 256 | exports | 129 |
| byteentropy | 256 | datadirectories | 34 |
| strings | 177 | richheader | 33 |
| header | 74 | authenticode | 8 |
| section | 224 | pefilewarnings | 88 |
| **total** | | | **2,568** |

**Extractor:** `thrember.features.PEFeatureExtractor` v0.1.0 (EMBER2024 PE Feature Version 3).

- Training uses `extractor.process_raw_features(record)` on the pre-extracted JSON groups.
- Inference uses `extractor.feature_vector(raw_bytes)` on a buffer that passes the `MZ` gate.

Both paths produce the **exact same ordered vector**. The static names `ember_pe_{group}_{index}` are baked into the contract so importing the schema does not require `thrember`.

**Why this is not the Win32 or ELF contract:**

- Win32 (`pe_schema.py`) = 373 features (MalGuard PE v1.2.0), trained on a different corpus and schema.
- ELF (`ember_elf_schema.py`) = 619 features (EMBER2024 ELF), different format entirely.
- The engine resolves schemas by exact feature-name match (`_schema_for`), so a 2,568-column model claiming `target_analyzer: "pe"` would be bound to the 373-column `PE_SCHEMA` and fail. The fix is a distinct `target_analyzer: "win64"` that maps to `EMBER_PE_SCHEMA` while the compatibility policy still permits `pe` format uploads.

---

## 4. Model wrapper — why `EmberPEModel` exists

A raw `xgboost.Booster` trained with early stopping keeps **every tree it built**. The attribute `best_iteration` is metadata only; `booster.predict(dmatrix)` scores all trees unless `iteration_range=(0, best_iteration+1)` is passed. Empirically:

```python
booster.best_iteration = 2          # changes nothing
booster.predict(dm, iteration_range=(0, 3))  # different output
```

The first v0.3.0 run scored validation/test with the bare predictor, which would have served trees past the best round while reporting the best-round metrics. That run was **discarded** (log at `run_attempt1_aborted.log`).

`EmberPEModel` stores `best_iteration` and always scores with the pinned range. The artifact, the validation metrics, the test metrics, and the served model are the same trees.

---

## 5. Training protocol

```
zip stream → JSONL lines → filter file_type=="Win64"
   → global SHA-256 dedup (first occurrence in week order)
   → weeks 0-43 → train matrix (440,000 x 2568 float32)
   → weeks 44-51 → validation matrix (80,000 x 2568)
   → QuantileDMatrix(train, max_bin=64) / QuantileDMatrix(val, ref=train)
   → release dense arrays (critical on 2 GB free)
   → xgboost.train(hist, depth 8, eta 0.08, subsample 0.8, colsample 0.5, early_stop 40)
   → best_iteration from booster metadata
   → iteration_range = (0, best_iteration+1)
   → validation scores (pinned) → argmax MCC threshold on 1,001 grid points
   → test matrix built (excluding any train SHA overlap)
   → test scores (pinned) → metrics at the frozen threshold
   → EmberPEModel(booster, names, threshold, best_iteration) → joblib.dump
   → artifact SHA-256 recorded in provenance.artifact_sha256
```

**Hyper-parameters (fixed, not tuned on test):**

| Param | Value |
|-------|-------|
| objective | binary:logistic |
| tree_method | hist |
| max_bin | 64 |
| max_depth | 8 |
| eta | 0.08 |
| subsample | 0.8 |
| colsample_bytree | 0.5 |
| min_child_weight | 2 |
| lambda | 1.0 |
| seed | 20261031 |
| early_stopping_rounds | 40 |
| num_boost_round | 600 |

---

## 6. Routing and compatibility

### 6.1 Compatibility policy (`malguard/ml/compatibility.py`)

```python
"win64": ModelCompatibility(
    target_analyzer="win64",
    supported_file_types=(FileType.PE.value,),   # only PE uploads
    schema_version="3.0.0",
    rationale="...trained on EMBER2024 Win64 through 2,568-col v3 extractor..."
)
```

### 6.2 Schema registration (`malguard/ml/engine.py::_registered_schemas`)

Three contracts now coexist, all with distinct `schema_id` and `label`:

| label | schema_id | n_features |
|-------|-----------|------------|
| universal | 9e8169dd826762ec | 231 |
| pe (Win32) | 4e90a866324b0758 | 373 |
| Win64/PE EMBER2024 PE Feature Version 3 (win64_candidate v0.3.0) | 362aac2dd40866ec | 2568 |

`MLEngine._schema_for(model_record)` matches by exact feature names, so the Win64 model resolves to `EMBER_PE_SCHEMA` and never to the Win32 `PE_SCHEMA`.

### 6.3 PE subtype routing (`malguard/ml/routing.py` → `route_pe`)

The candidate's sidecar declares:
- `supported_pe_subtypes: ["win64"]`
- `evaluation_subtypes: ["win64"]`
- `trained_subtypes: ["win64"]`

This makes `ModelCapability.can_score(PESubtype.WIN64) == True` with `VALIDATED` evidence. For a Win64 upload (`machine=34404.0, dd_15_size=0.0`) the router selects this candidate (`RoutingOutcome.PREDICT`). For Win32 or DotNet uploads it returns `UNSUPPORTED_SUBTYPE` with a clear reason.

### 6.4 Deployment gate (`malguard/ml/inference.py`)

`InferenceService.predict()` calls `route_pe`, and if the decision is `PREDICT` but the model's sidecar has `is_active: false`, it raises `ExperimentalCandidateInactive`. The candidate is **routable but never invoked** — activation is an explicit owner action.

---

## 7. Sidecar contract (what the artifact publishes)

Key fields in `experiments/win64_candidate_v0.3.0.json`:

| Field | Value |
|-------|-------|
| `name` | `win64_candidate` |
| `version` | `0.3.0` |
| `model_type` | `xgboost` |
| `target_analyzer` | `win64` |
| `is_active` | `false` |
| `experimental_candidate` | `true` |
| `activation.is_active` | `false` |
| `activation.auto_activate` | `false` |
| `safety.production_dir_written` | `false` |
| `schema_id` | `b3c53a162dfdaeb7` (digest of ordered feature names) |
| `contract_schema_id` | `362aac2dd40866ec` (order-sensitive schema contract) |
| `schema_version` | `3.0.0` |
| `supported_pe_subtypes` | `["win64"]` |
| `trained_subtypes` | `["win64"]` |
| `evaluation_subtypes` | `["win64"]` |
| `training_formats` | `["pe"]` |
| `trained_formats` | `["pe"]` |
| `evaluation_formats` | `["pe"]` |
| `provenance.artifact_sha256` | SHA-256 of the `.joblib` file |
| `provenance.worst_evidence_class` | `A` |
| `provenance.metrics` | Evidence-wrapped validation + test metrics |

No production artifact (`models/win64_candidate_v0.3.0.*`) was written. Historical `experiments/win64_candidate_v0.1.0.*` and `v0.2.0.*` are untouched.

---

## 8. Open gaps (documented, not claimed resolved)

| Gap | Status |
|-----|--------|
| **Runtime extractor:** The PE analyzer (`malguard/analyzers/pe/analyzer.py`) emits the 231 universal + 373 Win32 features. It does not call `extract_ember_pe_features` from raw bytes. Without that, an active Win64 candidate would fail the schema check on every upload. | DEF-015 (OPEN) |
| **Compatibility test:** `test_compatibility_matrix.py` asserts every row supports `pe/apk/pdf`. The `elf` and `win64` rows already violate this. | DEF-016 (OPEN) |
| **ELF end-to-end:** The activated `ember_elf_candidate v0.2.0` has not had its full upload→worker→persistence→dashboard path re-executed since activation. | DEF-017 (OPEN, in ELF report) |

---

## 9. What this report does not claim

- No Win64 model is active in production.
- No raw Win64 binaries were downloaded or executed.
- No pretrained EMBER model or baseline was used.
- No Win32, DotNet, APK, PDF, or ELF row entered the Win64 matrices.
- No model in `models/` was modified and no activation was performed.