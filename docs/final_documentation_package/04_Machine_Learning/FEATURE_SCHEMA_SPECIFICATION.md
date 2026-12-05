# Feature Schema Specification — universal (EMBER2024)

**Status:** active contract
**Schema version:** `1.0.0`
**Schema id (order-sensitive):** `9e8169dd826762ec`
**Names id (order-insensitive):** `d0382dd831d6348a`
**Machine-readable source:** `malguard/ml/universal_schema.py`
**Introduced:** milestone M3 (supersedes the M2 order-insensitive guard)

This document is the human-readable form of `malguard/ml/universal_schema.py`.
Where the two disagree, the Python module wins and this file is stale.

---

## 1. Purpose

Defect **C1** in the master audit: the feature vector built at inference time
did not match the vector the model was trained on. A model that is handed a
permuted, renamed or padded vector still returns a number; that number is an
artefact of padding, not a measurement.

The contract below makes the mapping *file bytes → model input* explicit,
versioned and checkable. Inference refuses to run when any part of it does not
hold.

---

## 2. Pipeline

```
bytes
  -> thrember.PEFeatureExtractor.raw_features(bytes)     (raw EMBER2024 dict)
  -> malguard.ml.universal_features.flatten_features()   (flat dict[str,float])
  -> safe_float() coercion to float64
  -> vector assembled in FEATURE_NAMES order             (231 values, float64)
  -> schema check -> XGBoost / LightGBM / RandomForest
```

The `flatten_features` / `safe_float` implementation in
`malguard/ml/universal_features.py` is a statement-for-statement mirror of
`train_universal.py`.
`tests/unit/test_ml/test_universal_features.py` loads the original functions
out of `train_universal.py` by AST and fails if the two ever drift apart.

## 3. Shape

| Property | Value |
| --- | --- |
| Vector length | 231 |
| dtype | `float64` |
| Feature order | alphabetical (`sorted()` of the training keys), **significant** |
| Required keys | 55 |
| Optional (zero-filled) keys | 176 |
| Extractor | `thrember.PEFeatureExtractor` |
| Extractor version | `thrember-0.1.0` |
| Compatible model versions | `xgboost:1.0`, `lightgbm:1.0`, `random_forest:1.0` |

`REQUIRED_KEYS | OPTIONAL_KEYS == FEATURE_NAMES` and the two sets are disjoint;
`tests/unit/test_ml/test_universal_schema.py` asserts both.

### 3.1 Required keys (55)

The keys `flatten_features({})` always produces, so every extractor output
must contain them. Missing one means the vector did not come from this
extractor and inference is rejected.

```
ac_num_certs, ac_parse_error, ac_self_signed, avg_string_length,
bent_max, bent_mean, bent_min, bent_std, checksum, dll_chars, entropy,
file_align, file_size, hist_max, hist_mean, hist_min, hist_std, image_base,
is_pe, machine, num_datadirs, num_exports, num_import_functions, num_imports,
num_pe_warnings, num_rich_entries, num_sections, num_sections_real,
num_strings, overlay_size, pe_magic, printable_count, section_align,
size_of_headers, size_of_image, start_byte, str_clipboard, str_debug,
str_delete, str_download, str_encode, str_exit, str_file, str_http://,
str_https://, str_install, str_internet, str_password, str_process,
str_service, str_system, string_entropy, subsystem, timestamp,
unique_str_count
```

### 3.2 Optional keys (176)

Keys the extractor only produces when the corresponding raw structure exists:

| Group | Count | Notes |
| --- | --- | --- |
| `hist_0 .. hist_63` | 64 | present only when a byte histogram is returned |
| `bent_0 .. bent_63` | 64 | present only when a byte-entropy histogram is returned |
| `pdist_0 .. pdist_9` | 10 | printable-character distribution |
| `dd_0 .. dd_15_size` | 16 | data directories, first 16 |
| `dd_0 .. dd_15_virtual` | 16 | data directories, first 16 |
| `sec_0_size`, `sec_1_size` | 2 | first two sections |
| `sec_0_entropy`, `sec_1_entropy` | 2 | first two sections |
| `vc_0_size`, `vc_1_size` | 2 | virtual size of the first two sections |
| **total** | **176** | |

**Why only two sections?** `train_universal.py` sets
`feature_names = sorted(first_flat.keys())` from the *first* training row. That
row had two sections, so `flatten_features` output for `sec_2..sec_4` and
`vc_2..vc_4` is outside the model's feature list. `flatten_features` still
produces them (9 extra keys for a typical PE); inference drops them exactly as
training dropped them, so the two sides stay aligned. This is recorded here
because it looks like a bug at first glance — it is a property of the frozen
model artifacts and may only be corrected by retraining (M3b).

## 4. Missing-value policy

`train_universal.py` builds every row as:

```python
X[row] = [flat.get(k, 0.0) for k in feature_names]
```

Zero filling is therefore **part of the training convention**, but only for
keys the extractor does not always produce.

| Situation | Behaviour |
| --- | --- |
| Required key absent | `FeatureSchemaMismatch` — inference refused |
| Required key non-numeric | `FeatureSchemaMismatch` — inference refused |
| Optional key absent | filled with `0.0`, recorded in `zero_filled` |
| Key present in the input but not in `FEATURE_NAMES` | ignored (static-analysis extras are allowed) |
| Model's `feature_names` reordered / renamed / truncated | `FeatureSchemaMismatch` before any vector is built |

Nothing is ever zero-filled unless training defined it as such.

## 5. The schema id

`contract_schema_id()` hashes **the ordered feature list plus every property
that changes what a value means**:

```
schema_version, feature_names (ordered), dtype, extractor,
extractor_version, missing_value_policy, preprocessing
```

Consequences:

* Reordering the 231 names changes `schema_id` but not `names_id`.
* Renaming a feature changes both.
* Changing the dtype, the extractor version or the missing-value policy changes
  `schema_id` only.

`MLResult.schema_id` carries the order-sensitive id;
`MLResult.feature_schema_id` carries the order-insensitive id written by the M2
records, so existing records stay readable.

`malguard.ml.engine.MLEngine._schema_for()` compares the registered model's
`feature_names` against `UNIVERSAL_SCHEMA.feature_names` **in order** and
raises `FeatureSchemaMismatch` before `_vectorize()` is reached.

## 6. Known deviation from training: `machine` and `subsystem`

### 6.1 What differs

`safe_float` maps a non-numeric string through CPython's `hash()`:

```python
return float(hash(v) % 65536)          # train_universal.py
```

`hash()` on `str` is salted per interpreter process (SipHash-2-4 with a
random key), so the values used during training are **not recoverable** and
would change on every service restart.

Exactly two contract features reach that branch with a string value, because
they are the only two `thrember` header fields emitted as strings:

| Feature | Raw source | Example raw value |
| --- | --- | --- |
| `machine` | `header.coff.machine` | `IMAGE_FILE_MACHINE_I386` |
| `subsystem` | `header.optional.subsystem` | `IMAGE_SUBSYSTEM_WINDOWS_CUI` |

The shipped extractor replaces the branch with a deterministic digest in the
same range:

```python
stable_string_key(s) = float(int.from_bytes(sha256(s)[:2], "big"))   # [0, 65536)
```

### 6.2 Evidence that training used the salted `hash()`

XGBoost split thresholds for these two features are large integers in
`[0, 65536)` rather than real PE constants:

| Feature | Split nodes | Gain | Share of total gain | Distinct split thresholds |
| --- | --- | --- | --- | --- |
| `subsystem` | 383 | 426 449.4 | 1.7419 % | 10811, 16709, 24065, 38294, 40485, 41170, 41779, 57272, 64315, 65451 |
| `machine` | 228 | 164 212.4 | 0.6707 % | 22417, 26716, 28409, 29052, 34777, 36228, 40881, 47524, 57933, 58650, 61993 |
| **combined** | | | **2.4126 %** | |

Real PE values would be `0x14C` (332) and `0x14C`/`0x8664`, and subsystems
`2/3/10` — none of which appear as thresholds.

### 6.3 Measured impact

* 229 of 231 feature values reproduce the training implementation exactly on
  every sample tested (see `docs/ml/PE_INFERENCE_VALIDATION.md`).
* The 2 differing values account for **2.41 %** of total XGBoost split gain.
* Nine contract features have zero total gain across the whole model and are
  unaffected by anything: `dd_0_size`, `dd_0_virtual`, `dd_9_size`,
  `file_align`, `size_of_headers`, `size_of_image`, `timestamp`, `vc_0_size`,
  `vc_1_size`.
* Across processes the 231-value vector for `kernel32.dll` hashes to
  `b1584bbcdc4b98153f79e3b7396d565128390933d690149a78f19adfef380cda` under
  `PYTHONHASHSEED` 1, 987654321 and 31337 — i.e. the shipped pipeline is
  reproducible, while the training one was not.

### 6.4 Why the training salt was not recovered

Recovering it would require brute-forcing SipHash-2-4's 128-bit key from a
handful of observed `hash(x) % 65536` outputs. That is computationally
infeasible and, even if it were feasible, would silently couple the service to
a specific CPython build. Rejected.

### 6.5 Consequence

Exact 231/231 reproduction of the training matrix is **impossible** without
retraining. This is a documented, quantified deviation, not an approximation
of unknown size. Restoring bit-identical parity requires the approved
**M3b** retraining described in `docs/ml/PE_INFERENCE_VALIDATION.md`.

## 7. Regression coverage

| Requirement | Test |
| --- | --- |
| Shipped extractor == training extractor | `tests/unit/test_ml/test_universal_features.py::TestTrainingParity` |
| Determinism across processes | `...::TestDeterminism` |
| Contract matches every registered model, in order | `tests/unit/test_ml/test_universal_schema.py` |
| `schema_id` detects reorder / rename / policy change | `...::TestSchemaIdDetectsChange` |
| Reordered model list refused before scoring | `tests/unit/test_ml/test_schema_contract.py` |
| Missing required key rejected | `...` |
| Missing optional key zero-filled | `...` |
| Static-only features rejected (original C1) | `tests/integration/test_pe_inference.py::TestC1Regression` |
| Real PE vector vs independent reference | `...::TestPeInferenceIsOperational` |
