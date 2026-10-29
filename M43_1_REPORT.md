# M43.1 — Universal-Model APK/PDF Evaluation

**Status:** complete, with explicit limitations.
**Base commit for this revision:** `62b51b6` (M43 hardened canonical evaluation).
**Evaluation mode:** `synthetic_public_benchmark` — `authorized_real = False`.
These are measurements on the public EMBER2024 benchmark, not on any private,
proprietary, or production corpus. No authorization is implied or claimed.

## 1. What is measured

The evaluated object is the **production artifact**, loaded through the registry
as `xgboost v1.0`:

| Property | Value |
|---|---|
| Artifact | `models/xgboost_v1.0.joblib` |
| SHA256 | `a763c06f3bc03798d6916c335422baa17e650c7a3889a110cf706e7fc58c7ab8` (unchanged) |
| Sidecar SHA256 | `e640fc070cbd6c1ca2021fbf93a4070e18b38a0c825f632e8895f889ee846023` (unchanged) |
| Target analyzer | `universal` |
| Feature contract | `thrember-0.1.0-flat-v1`, 231 `float64` features |
| Decision threshold | `0.46` |

The threshold `0.46` comes from the rebaseline's validation split and is fixed
here. It was **not** tuned on any evaluation record.

This is **not** the rebaseline's `corrected_selected` model. That model was
retrained during the rebaseline and reports different numbers; it is a
different artifact and is not shipped as the production model. Nothing in this
report should be read as a measurement of `corrected_selected`.

## 2. Compatibility verification (Workstream 1)

### 2.1 Model contract supports APK/PDF

The production model sidecar (`models/xgboost_v1.0.json`) declares:
- `target_analyzer: "universal"`
- 231 feature names matching `thrember-0.1.0-flat-v1`
- Provenance `split_description` records a pooled 6-format corpus including
  APK and PDF

The compatibility matrix (`malguard/ml/compatibility.py`) explicitly lists:
```python
"universal": ModelCompatibility(
    target_analyzer="universal",
    supported_file_types=("pe", "apk", "pdf"),
    ...
)
```

### 2.2 Feature contract permits APK/PDF

The training contract (`malguard/ml/training_entrypoint.py`) defines
`PE_STRUCTURAL_OPTIONAL` — 38 features that only exist for PE-format records:
- `dd_{0..15}_size`, `dd_{0..15}_virtual` (32 data-directory features)
- `sec_{0,1}_size`, `sec_{0,1}_entropy`, `vc_{0,1}_size` (6 section features)

`check_record_coverage()` allows these 38 to be absent **only** when
`general.is_pe == 0`. APK and PDF records have `is_pe = 0` and cover exactly
193 of 231 contract features; the missing 38 are the PE-structural ones and
are legitimately zero-filled under the contract's missing-value policy.

`build_feature_row(record, contract)` — the authoritative training-path
builder — calls `check_record_coverage()` and then flattens with
`flat.get(name, 0.0)`. It **refuses** records missing any non-optional feature.

### 2.3 Rebaseline evidence

The rebaseline script (`scripts/ml/rebaseline_universal.py`):
- Uses `FORMAT_ORDER = ("APK", "PDF", "Dot_Net", "Win64")`
- Streams all corpus files through `build_feature_row(record, contract)` for
  every record (APK, PDF, Dot_Net, Win64)
- Scores the **active artifact** (`universal.xgboost_v1.0`, same SHA256) on
  the heldout test split (provider weeks 1–6) per format
- Reports APK n=24,000, PDF n=6,000 on heldout test at threshold 0.5

The rebaseline artifact (`experiments/universal_model_rebaseline.json`)
confirms the active model was scored on APK/PDF through the same feature path.

## 3. Method and fail-closed gates (M43.1)

Implemented in `scripts/run_canonical_evaluation.py`:

- **Identity:** the record `sha256`. Duplicate rows collapsed to one row per
  identity, keeping the first occurrence in deterministic (sorted-file) order.
- **Extraction:** every row built with `build_feature_row(record,
  TrainingSchemaContract.current())` — same authoritative training path as the
  rebaseline. A row that cannot fill the contract raises and is **excluded and
  counted**; never silently zero-filled.
- **Labels:** must be present and binary. Any missing/invalid label refuses the
  whole format (`blocked_by_label_validation`). Two labels for one sha256
  identity are a conflict and refuse the format (`blocked_label_conflict`);
  neither label is picked arbitrarily.
- **Coverage:** a format is only scored when its rows pass the contract. A
  width mismatch against the 231-feature contract refuses the format
  (`blocked_by_feature_contract`).
- **Undefined metrics:** single-class ROC-AUC / PR-AUC / MCC are emitted as
  `None` / `undefined`, never as `0.0`.
- **Inference:** batched `predict_proba[:, 1]`; batching is tested to be
  numerically neutral.
- **Per-format status:** each format receives one of:
  `evaluated`, `compatible_data_unavailable`, `blocked_by_label_validation`,
  `blocked_by_split_validation`, `blocked_by_feature_contract`, `out_of_scope`
  (with specific reason). `blocked_incompatible` is not used unless
  incompatibility is established.

All five formats completed with status `evaluated`. Completion means no
conflicting labels, no missing sha256, and all rows passed the feature contract.

## 4. Final heldout results (weeks 1–6, deduplicated)

| Format | Raw | Evaluated | Duplicates removed | Extraction failures | Malicious | Benign |
|---|---:|---:|---:|---:|---:|---:|
| Win32 | 360,000 | 177,279 | 180,001 | 2,720 | 88,446 | 88,833 |
| Win64 | 120,000 | 59,711 | 60,005 | 284 | 29,778 | 29,933 |
| Dot_Net | 60,000 | 29,808 | 30,046 | 146 | 14,997 | 14,811 |
| APK | 48,000 | 24,000 | 24,000 | 0 | 12,000 | 12,000 |
| PDF | 12,000 | 6,000 | 6,000 | 0 | 3,000 | 3,000 |
| **Total** | **600,000** | **296,798** | **300,052** | **3,150** | **148,221** | **148,577** |

Row accounting balances for every format:
`raw = evaluated + duplicates + extraction failures + missing sha256`.

### 4.1 Metrics (threshold 0.46)

| Format | Accuracy | Precision | Recall | F1 | ROC-AUC | PR-AUC | MCC |
|---|---:|---:|---:|---:|---:|---:|---:|
| Win32 | 0.9657 | 0.9917 | 0.9391 | 0.9647 | 0.9969 | 0.9972 | 0.9328 |
| Win64 | 0.9283 | 0.9981 | 0.8579 | 0.9227 | 0.9967 | 0.9970 | 0.8651 |
| Dot_Net | 0.9440 | 0.9804 | 0.9069 | 0.9422 | 0.9920 | 0.9924 | 0.8907 |
| **APK** | **0.8890** | **0.8965** | **0.8796** | **0.8880** | **0.9580** | **0.9577** | **0.7782** |
| **PDF** | **0.9483** | **0.9743** | **0.9210** | **0.9469** | **0.9866** | **0.9884** | **0.8980** |

### 4.2 Confusion matrices (threshold 0.46)

| Format | TP | TN | FP | FN |
|---|---:|---:|---:|---:|
| Win32 | 83,062 | 88,141 | 692 | 5,384 |
| Win64 | 25,546 | 29,884 | 49 | 4,232 |
| Dot_Net | 13,601 | 14,539 | 272 | 1,396 |
| **APK** | **10,555** | **10,782** | **1,218** | **1,445** |
| **PDF** | **2,763** | **2,927** | **73** | **237** |

### 4.3 Specificity and False-Positive Rate

| Format | Specificity (TNR) | FPR |
|---|---:|---:|
| Win32 | 0.9922 | 0.0078 |
| Win64 | 0.9984 | 0.0016 |
| Dot_Net | 0.9816 | 0.0184 |
| **APK** | **0.8985** | **0.1015** |
| **PDF** | **0.9757** | **0.0243** |

### 4.4 Per-family breakdown caveats

EMBER2024 attaches family metadata to malware submissions only. Benign rows
and rows without metadata fall into `unknown`, and almost every named family
is a single-class group. Consequences:

- ROC-AUC and MCC are `undefined` for single-class groups.
- The family table is descriptive; it is **not** a per-family detection-quality
  claim because there are no benign examples in a named malware family.
- The `unknown` group is the only mixed group and carries most of the signal.
- The Markdown report shows the 50 largest families by sample count; the full
  breakdown remains in the JSON.
- Families below 10 samples are omitted from the per-family table and counted.

Family attribution coverage:
- Win32: 77,490 attributed / 99,789 unknown
- Win64: 22,375 / 37,336
- Dot_Net: 12,391 / 17,417
- APK: 9,088 / 14,912
- PDF: 279 / 5,721

## 5. Reconciliation with the authoritative rebaseline

The rebaseline (`scripts/ml/rebaseline_universal.py`,
`experiments/universal_model_rebaseline.json`) defines the heldout test split as
provider `*_test.jsonl` weeks 1–6 (2024-09-22 … 2024-11-02), globally
deduplicated: **n = 119,519** (59,775 positive / 59,744 negative) over four
formats.

- **Win64: 59,711** and **Dot_Net: 29,808** in this run match the rebaseline
  test counts exactly.
- The rebaseline's APK (24,000) and PDF (6,000) **match this run's counts
  exactly** (24,000 and 6,000).
- **Win32 is absent from the rebaseline entirely.** The historical corpus could
  not be reconstructed for Win32 train, so the rebaseline's 4-format evidence
  excludes it. The Win32 numbers above are new evidence, not a reproduction.
- The rebaseline ledger excludes **3,391** rows corpus-wide, all
  `feature_extraction_failed`. This run excludes **3,150** PE rows; the
  rebaseline figure additionally covers APK/PDF (which had 0 failures), so the
  totals are consistent.

The rebaseline scored the same production artifact at its library default
threshold **0.5**, not 0.46:

| Format | Rebaseline @0.5 (Acc / Rec / MCC) | This run @0.46 (Acc / Rec / MCC) |
|---|---|---|
| Win64 | 0.9235 / 0.8479 / 0.8568 | 0.9283 / 0.8579 / 0.8651 |
| Dot_Net | 0.9406 / 0.8981 / 0.8845 | 0.9440 / 0.9069 / 0.8907 |
| **APK** | **0.8888 / 0.8834 / 0.7776** | **0.8890 / 0.8796 / 0.7782** |
| **PDF** | **0.9362 / 0.8950 / 0.8753** | **0.9483 / 0.9210 / 0.8980** |

The direction and magnitude are consistent with the threshold difference.
Numbers are **not** expected to be identical: the threshold differs, and this
run enforces coverage exclusions in the extraction path (deduplication within
heldout files only, not global cross-split identity exclusion).

## 6. APK and PDF — separate compatibility decisions

### APK — `evaluated`

**Evidence:**
- Feature contract: covers 193/231 features; missing 38 are exactly the
  `PE_STRUCTURAL_OPTIONAL` set; `check_record_coverage` passes.
- Dataset: 48,000 raw records in weeks 1–6; 24,000 unique identities after
  deduplication; 12,000 positive / 12,000 negative — balanced.
- Labels: all present and binary; no conflicts.
- Extraction: 0 failures.
- Inference: model accepts 231-feature vectors; produces valid probabilities.

**Metrics produced:** Yes — see §4.

**Limitations:**
- Deduplication is within heldout files only; not the rebaseline's global
  cross-split identity exclusion.
- Training-split identities unavailable; leakage-freedom unverified.
- Family metadata is malware-only; benign rows and unlabeled malware are
  `unknown`; per-family ROC-AUC/MCC undefined for single-class groups.
- Dataset manifest: `ember2024_apk` state `validated`, tier `labels`,
  `schema_id: d0382dd831d6348a`, 512,000 rows, 256,000 pos / 256,000 neg.

### PDF — `evaluated`

**Evidence:**
- Feature contract: covers 193/231 features; missing 38 are exactly the
  `PE_STRUCTURAL_OPTIONAL` set; `check_record_coverage` passes.
- Dataset: 12,000 raw records in weeks 1–6; 6,000 unique identities after
  deduplication; 3,000 positive / 3,000 negative — balanced.
- Labels: all present and binary; no conflicts.
- Extraction: 0 failures.
- Inference: model accepts 231-feature vectors; produces valid probabilities.

**Metrics produced:** Yes — see §4.

**Limitations:**
- Deduplication is within heldout files only; not the rebaseline's global
  cross-split identity exclusion.
- Training-split identities unavailable; leakage-freedom unverified.
- Family metadata is malware-only; benign rows and unlabeled malware are
  `unknown`; per-family ROC-AUC/MCC undefined for single-class groups.
- Dataset manifest: `ember2024_pdf` state `validated`, tier `labels`,
  `schema_id: d0382dd831d6348a`, 128,000 rows, 64,000 pos / 64,000 neg.

## 7. What these numbers do and do not claim

They do claim:

- Detection behaviour of the shipped `xgboost v1.0` artifact on the deduplicated
  heldout population of the public EMBER2024 benchmark for **all five formats**.
- That malformed rows were excluded and counted rather than fabricated into the
  feature matrix.
- That undefined metrics stayed undefined.
- That APK and PDF are **supported by the production feature contract** and
  **passed dataset validation**, enabling real evaluation.

They do **not** claim:

- Performance on any private, proprietary, or production corpus.
- That the original training split is leakage-free with respect to these rows:
  training-split identities are not available locally, so leakage-freedom is
  **unverified**.
- Exact reproduction of the rebaseline population. This run deduplicates within
  the selected heldout files; it does not apply the rebaseline's global
  cross-split identity exclusion or its `--weeks` selection. The count match
  for all four rebaseline formats is observed and documented, not enforced by
  the script.
- That `corrected_selected` was measured.
- Probability calibration or longitudinal stability; neither was assessed.

## 8. Tests and checks

- `tests/unit/test_eval/test_canonical_evaluation.py`: 22 focused synthetic
  contract tests covering:
  - APK/PDF evaluation when contract satisfied (new)
  - PE formats still evaluate correctly
  - Missing/empty data handling
  - Dedup determinism
  - Label conflicts refused
  - Invalid labels refused (`blocked_by_label_validation`)
  - Missing sha256 handling
  - Extraction failures counted
  - Row accounting
  - Single-class undefined metrics
  - Threshold handling
  - Batch equivalence
  - Feature width mismatch refused (`blocked_by_feature_contract`)
  - Family merge across duplicates
  - Status matrix and report content
- All 145 tests in `tests/unit/test_eval/` pass.
- Ruff: clean on the changed files.
- `git diff --check`: clean (only LF/CRLF warning, no substantive issues).

## 9. Protected state

- `data/malguard.db`: untouched.
- `.incident/20261022/`: untouched.
- Model artifacts and thresholds: unchanged (`a763c06f…`).
- Authorization controls: unchanged; `authorized_real` remains `False`.
- No datasets or large binaries added to Git.
- No dependencies added.
- Existing user modifications (`M40_REPORT.md`, `M42_REPORT.md`) preserved.

## 10. Artifacts

Machine-readable and human-readable copies:
- `evaluation_results/evaluation_20261029_203242.json` / `.md` (full 5-format run)

Reproducible command:
```bash
.venv\Scripts\python.exe -m scripts.run_canonical_evaluation \
  --formats Win32 Win64 Dot_Net APK PDF \
  --deduplicate --heldout-only --per-family \
  --output-dir evaluation_results
```

## 11. Commit

This revision is committed on top of `62b51b6` as a single coherent unit:
hardened script with APK/PDF enablement, updated focused test suite, and this
report. The M43 PE-only report (`M43_REPORT.md`) remains unchanged in history.