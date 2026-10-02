# PE inference validation (milestone M3)

**Status:** PE inference operational; quality measured for `pdf`/`apk` only — **PE quality not measured**
**Evidence scripts (in-repo, re-runnable):** `scripts/evaluation/collect_pe_evidence.py`, `scripts/evaluation/eval_heldout_split.py`
**Evidence manifest:** `docs/audit/evidence/m3/MANIFEST.md`
**Date:** 2026-09-26; evidence relocated in-repo and re-reproduced 2026-09-27 (M8)

This document answers two questions **separately**, as milestone M3 requires:

1. *Is PE inference operational?* → **Yes.**
2. *Has predictive performance been independently validated?* →
   **Partially: yes for `pdf` and `apk` (reproduced on the official held-out
   test splits present in the repo); no for `pe` and `ELF` (no data on this
   machine); the aggregate `metrics` in `models/*.json` remain unreproduced.**

---

## 1. Is PE inference operational?

**Yes.** The pipeline

```
bytes -> thrember.raw_features -> flatten_features -> schema check
      -> 231-float vector -> XGBoost v1.0 -> prediction + confidence
```

runs end to end, is deterministic across processes, and is reachable through
the API (`POST /api/v1/analyze/upload` with a `.exe`/`.dll` returns a
`malicious` or `benign` verdict with a non-null `ml_confidence`, a
`model_name`, `feature_schema_id` and the order-sensitive `schema_id`).

Verified by `tests/integration/test_pe_inference.py::TestPeInferenceIsOperational`.

## 2. Vector reproducibility

### 2.1 Method

For each sample the raw `thrember` dict was extracted once and flattened by two
independent implementations:

* **reference** — `flatten_features` read out of `train_universal.py` by AST
  (the code that actually produced the training matrix);
* **shipped** — `malguard.ml.universal_features.flatten_features`.

Both were run over the *same* raw dict, so any difference is a difference in
the transformation, not in the file.

### 2.2 Results — 12 Windows system binaries

| File | Bytes | Raw keys | Flat keys | Missing required | Diff vs reference | `pred` | `confidence` |
| --- | --- | --- | --- | --- | --- | --- | --- |
| kernel32.dll | — | — | 240 | 0 | `machine`, `subsystem` | 0 | 0.001651 |
| ntdll.dll | — | — | 240 | 0 | `machine`, `subsystem` | 0 | 0.001309 |
| cmd.exe | — | — | 240 | 0 | `machine`, `subsystem` | 0 | 0.003559 |
| shell32.dll | — | — | 240 | 0 | `machine`, `subsystem` | 0 | 0.001318 |
| advapi32.dll | — | — | 240 | 0 | `machine`, `subsystem` | 0 | 0.000603 |
| user32.dll | — | — | 240 | 0 | `machine`, `subsystem` | 0 | 0.003761 |
| ws2_32.dll | — | — | 240 | 0 | `machine`, `subsystem` | 0 | 0.000839 |
| crypt32.dll | — | — | 240 | 0 | `machine`, `subsystem` | 0 | 0.000475 |
| ole32.dll | — | — | 240 | 0 | `machine`, `subsystem` | 0 | 0.002708 |
| gdi32.dll | — | — | 240 | 0 | `machine`, `subsystem` | 0 | 0.001050 |
| where.exe | — | — | 240 | 0 | `machine`, `subsystem` | 0 | 0.002362 |
| notepad.exe | — | — | 240 | 0 | `machine`, `subsystem` | 0 | 0.018242 |

**Totals: 2 880 feature values compared, 24 differing (2 per file = 1.67 % of
values), all of them the two documented string-derived features
(`machine`, `subsystem`). Zero missing required keys on every sample.**

A synthesised minimal PE32 built by `tests/conftest.py::_build_minimal_pe()`
behaves the same: `machine` resolves to `IMAGE_FILE_MACHINE_I386`, `subsystem`
to `IMAGE_SUBSYSTEM_WINDOWS_CUI`, `is_pe == 1`, all 55 required keys present,
and the model scores it (`confidence ≈ 0.28`).

### 2.3 Cross-process determinism

The 231-value vector for `kernel32.dll`, hashed after assembly, in three
separate interpreter processes:

| `PYTHONHASHSEED` | `sha256(vector)` |
| --- | --- |
| `1` | `b1584bbcdc4b98153f79e3b7396d565128390933d690149a78f19adfef380cda` |
| `987654321` | `b1584bbcdc4b98153f79e3b7396d565128390933d690149a78f19adfef380cda` |
| `31337` | `b1584bbcdc4b98153f79e3b7396d565128390933d690149a78f19adfef380cda` |

The legacy training branch is not:

```
hash('IMAGE_FILE_MACHINE_I386') % 65536  ->  18725   (PYTHONHASHSEED=1)
                                          ->  52582   (PYTHONHASHSEED=987654321)
```

**Conclusion: the shipped extraction is reproducible; the training extraction
was not.**

### 2.4 The one remaining deviation

`machine` and `subsystem` still differ from the training reference because the
training values came from a salted `hash()` that cannot be recovered. See
`docs/ml/FEATURE_SCHEMA_SPECIFICATION.md` §6 for the full analysis, the XGBoost
split-threshold evidence and the quantified impact (**2.4126 %** of total
split gain).

Exact 231/231 reproduction of the training matrix is therefore impossible
without retraining.

## 3. Has predictive performance been independently validated?

**Partially — and never for PE.**

| Population | Validated here? | Basis |
| --- | --- | --- |
| `pdf` | **Yes, reproduced** | Official EMBER2024 test split present in the repo |
| `apk` | **Yes, reproduced** | Official EMBER2024 test split present in the repo |
| `pe` (Win32/Win64/.NET) | **No** | No PE data on this machine |
| `ELF` | **No** | No ELF data on this machine |
| Aggregate across all 6 trained file types | **No** | Corpus `E:\EMBER2024` absent |

### 3.1 What data is actually available

`train_universal.py` reads:

```python
DATA_DIR = Path("E:/EMBER2024")        # glob "*_{Win32|Win64|Dot_Net|APK|PDF|ELF}_{train|test}.jsonl"
```

`E:\EMBER2024` **does not exist** on this machine, so the PE/ELF rows the model
was fitted on cannot be re-scored.

However the repository does carry a copy of part of the same corpus:

```
datasets/ember2024/apk/raw/*_{APK}_test.jsonl     12 files, 96 000 labelled rows
datasets/ember2024/pdf/raw/*_{PDF}_test.jsonl     12 files, 24 000 labelled rows
datasets/ember2024/{apk,pdf}/flat/X_*.dat y_*.dat 2568-dim vectors (different feature space)
```

Each JSONL row is a raw `thrember` feature dict (`general`, `histogram`,
`byteentropy`, `strings`, `datadirectories`, `header`, `section`, `imports`,
`exports`, `authenticode`, `richheader`, `pefilewarnings`) plus a `label` —
exactly the structure `flatten_features` consumes. These are the official
EMBER2024 `*_test.jsonl` splits, matching the `train_universal.py` glob.

The `flat/*.dat` files are **not** usable: they are `float32` matrices of
dimension **2568** (thrember's vectorized space), not the 231-feature flattened
space this contract defines.

### 3.2 Method

For every row in each available test split:

1. `flatten_features(row)` — the shipped extractor;
2. assemble the 231-vector in `FEATURE_NAMES` order;
3. score through `InferenceService.predict(..., file_type=...)`, i.e. the
   production path (schema check → `MLEngine.predict`);
4. cross-check the first rows against a bulk `booster.predict(DMatrix(X))`
   call — **they agreed exactly** (`inference_service_matches_bulk: True`);
5. compare `flatten_features(row)` against the training `flatten_features`
   loaded from `train_universal.py` by AST.

Evidence: `scripts/evaluation/eval_heldout_split.py`, output
`docs/audit/evidence/m3/heldout_split_metrics.json` (re-reproduced 2026-09-27,
bit-identical). Regression guard:
`tests/integration/test_ember2024_parity.py`.

### 3.3 Results — measured in this project, not copied

Active model: `xgboost` `v1.0` (`target_analyzer: universal`).

| Metric | **PDF** test split (24 000 rows, 12 000 positive) | **APK** test split (96 000 rows, 48 000 positive) |
| --- | --- | --- |
| Accuracy | **0.94233** | **0.87881** |
| AUC-ROC | **0.98012** | **0.95330** |
| F1 | 0.94023 | 0.87695 |
| Precision | 0.97580 | 0.89061 |
| Recall | 0.90717 | 0.86371 |
| MCC | 0.88686 | 0.75797 |
| TP / FP / TN / FN | 10886 / 270 / 11730 / 1114 | 41458 / 5092 / 42908 / 6542 |
| Flattener diffs vs training implementation | **0 of 24 000** | **0 of 96 000** |
| Wall time | 7.9 s | 31.3 s |

**Parity note (read carefully).** The zero drift on 120 000 labelled rows is
real, but those rows carry **no** `header.coff.machine` and no
`header.optional.subsystem` (verified: both are absent in every sampled row).
The two features with the documented deviation therefore evaluate to `0.0` on
both sides and cannot diverge. The deviation is exercised by real PE bytes
instead — see §2.2, where 24 of 2 880 values differ, all of them `machine` and
`subsystem`.

### 3.4 What these numbers do and do not establish

**They do establish:**

* the shipped extraction → vectorization → scoring path produces non-random,
  genuinely predictive output on held-out labelled data it was not shown in
  this run;
* the shared flattener has zero drift from the training implementation on real
  EMBER2024 rows (within the limits of §3.3);
* the single-row production path and bulk evaluation agree exactly.

**They do not establish:**

* **any PE quality figure.** No PE rows exist on this machine. PE inference is
  operational (§1) but its discrimination quality is **unmeasured**;
* an aggregate figure over all six trained file types;
* that the numbers are a *fresh* holdout — they are a **reproduction of the
  model's own test split** for two of the six types. Independent in the sense
  that this project re-derived them from raw rows through its own code path;
  not independent in the sense of unseen data.

### 3.5 Status of the metrics recorded in `models/*.json`

| Model | Accuracy | AUC-ROC | F1 | Precision | Recall | MCC |
| --- | --- | --- | --- | --- | --- | --- |
| xgboost 1.0 (active) | 0.962185 | 0.994469 | 0.961926 | 0.968553 | 0.955389 | 0.924455 |
| random_forest 1.0 | 0.962114 | 0.993789 | 0.961819 | 0.969359 | 0.954396 | 0.924338 |
| lightgbm 1.0 | 0.949059 | 0.990916 | 0.948528 | 0.958523 | 0.938739 | 0.898310 |

These are aggregate figures over the concatenated six-type test set and are
**still not reproduced** — the PE and ELF rows required to do so are absent.
The per-subtype numbers above are lower than the aggregate (APK: 0.879 vs
0.962), which is consistent with the aggregate including the easier PE/ELF
rows, but it means the recorded `metrics` must not be quoted as verified.

**MalGuard does not display these numbers anywhere in the UI, and M3 does not
add them.**

### 3.6 What the 12-sample run does and does not show

*It does show:* the pipeline is wired correctly, produces stable values, never
crashes, and assigns low confidence to ordinary signed Windows binaries.

*It does not show:* accuracy, recall, or any discrimination quality. Twelve
unlabelled-by-this-project system binaries with `pred == 0` on all twelve is
**not** an evaluation. No accuracy figure is derived from it anywhere.

### 3.7 Explicit non-claims

For the record, milestone M3 does **not** claim:

* any quality figure for **PE** inference;
* that the aggregate `metrics` in `models/*.json` have been reproduced;
* that the `universal` model is production-ready;
* that the PDF/APK figures above are a fresh, never-before-used holdout;
* that the 2.41 % deviation on `machine`/`subsystem` is harmless — only that
  it is bounded and measured.

Heuristic/static risk findings are **never** labelled "ML detection" in the UI
or the API.

## 4. M3b — proposed controlled retraining

Restoring bit-identical training/inference parity and producing an evaluation
this project can actually stand behind requires retraining. This is
**proposal only; approval is required before any training run.**

| Item | Proposal |
| --- | --- |
| Trigger | Approval of M3b, and availability of PE/ELF rows (`E:\EMBER2024` is still absent; only APK/PDF test splits exist locally) |
| Change 1 | Replace `float(hash(v) % 65536)` in `train_universal.safe_float` with `stable_string_key()` so string features are deterministic |
| Change 2 | Replace `feature_names = sorted(first_flat.keys())` with an explicit, declared feature list (currently only 2 of 5 possible sections survive — see FEATURE_SCHEMA_SPECIFICATION §3.2) |
| Change 3 | Emit the schema contract id into the model metadata at training time so a model cannot be registered against a different contract |
| Change 4 | Record a full six-type held-out evaluation. §3.3 already covers `pdf`/`apk`; PE and ELF remain unmeasured |
| Non-goal | No change to the risk engine, verdict rules, routing matrix or M2 honesty safeguards |
| Risk | Existing `*_v1.0` artifacts become legacy; the compatibility matrix must be versioned alongside them |

**Reason for retraining (documented, as required):** the current artifacts
were fitted with a non-reproducible salted `hash()` on two features, and with a
feature list derived from a single training row. Both are properties of the
artefacts, not of the shipped code, and neither can be corrected at inference
time.

## 5. Evidence index

| Claim | Where it is verified |
| --- | --- |
| Shipped extractor == training extractor (modulo 2 features) | `tests/unit/test_ml/test_universal_features.py::TestTrainingParity` |
| Determinism across `PYTHONHASHSEED` | `...::TestDeterminism` |
| Model feature lists match the contract, in order | `tests/unit/test_ml/test_universal_schema.py` |
| Contract id detects reorder / rename / policy change | `...::TestSchemaIdDetectsChange` |
| Reordered model never scores | `tests/unit/test_ml/test_schema_contract.py` |
| Reordered model never scores, on real bytes | `tests/integration/test_pe_inference.py` |
| Static-only features rejected (original C1) | `...::TestC1Regression` |
| PE upload → model → verdict | `...::TestPeInferenceIsOperational` |
| Same bytes → same score | `...` |
| Reference vector comparison | `...` |
| Script/archive refused, static findings preserved | `...::TestRoutingRefusesUntrainedFormats` |
| Model never reached for a refused type | `tests/unit/test_ml/test_inference_service.py` |
| Flattener == training implementation on labelled EMBER2024 rows | `tests/integration/test_ember2024_parity.py` |
| Shipped path beats chance on held-out labelled rows | `...::TestModelScoresLabelledRows` |
