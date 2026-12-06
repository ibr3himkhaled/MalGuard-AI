# M43 — Canonical Detection Evaluation (correction)

**Status:** complete, with explicit limitations.
**Base commit for this revision:** `da7f57a` (initial M43 evaluation script).
**Evaluation mode:** `synthetic_public_benchmark` — `authorized_real = False`.
These are measurements on the public EMBER2024 benchmark, not on any private,
proprietary, or production corpus. No authorization is implied or claimed.

## 1. What is measured

The evaluated object is the **production artifact**, loaded through the registry
as `xgboost v1.0`:

| Property | Value |
|---|---|
| Artifact | `models/xgboost_v1.0.joblib` |
| SHA256 | `a763c06f…c58c7ab8` (unchanged) |
| Sidecar SHA256 | `77ada6cb…4780769` (unchanged) |
| Target analyzer | `universal` |
| Feature contract | `thrember-0.1.0-flat-v1`, 231 `float64` features |
| Decision threshold | `0.46` |

The threshold `0.46` comes from the rebaseline's validation split and is fixed
here. It was **not** tuned on any evaluation record.

This is **not** the rebaseline's `corrected_selected` model. That model was
retrained during the rebaseline and reports much stronger numbers; it is a
different artifact and is not shipped as the production model. Nothing in this
report should be read as a measurement of `corrected_selected`.

## 2. Method and fail-closed gates

Implemented in `scripts/run_canonical_evaluation.py`.

- **Identity:** the record `sha256`. Duplicate rows are collapsed to one row per
  identity, keeping the first occurrence in deterministic (sorted-file) order.
- **Extraction:** every row is built with `build_feature_row(record,
  TrainingSchemaContract.current())` — the same authoritative training path as
  the rebaseline. A row that cannot fill the contract raises and is **excluded
  and counted**; it is never silently zero-filled.
- **Labels:** must be present and binary. Any missing/invalid label refuses the
  whole format. Two labels for one sha256 identity are a conflict and refuse the
  format; neither label is picked arbitrarily.
- **Coverage:** a format is only scored when its rows pass the contract. A width
  mismatch against the 231-feature contract refuses the format.
- **Undefined metrics:** single-class ROC-AUC / PR-AUC / MCC are emitted as
  `None` / `undefined`, never as `0.0`.
- **Inference:** batched `predict_proba[:, 1]`; batching is tested to be
  numerically neutral.
- **Scope:** PE formats only (Win32, Win64, Dot_Net). APK/PDF are `out_of_scope`
  for this PE run and produce no metrics (see §6).

The run completed for all three PE formats. Completion therefore also means no
conflicting labels and no missing sha256 were encountered; either would have
refused the format.

## 3. Final heldout results (weeks 1–6, deduplicated)

| Format | Raw | Evaluated | Duplicates removed | Extraction failures | Malicious | Benign |
|---|---:|---:|---:|---:|---:|---:|
| Win32 | 360,000 | 177,279 | 180,001 | 2,720 | 88,446 | 88,833 |
| Win64 | 120,000 | 59,711 | 60,005 | 284 | 29,778 | 29,933 |
| Dot_Net | 60,000 | 29,808 | 30,046 | 146 | 14,997 | 14,811 |
| **PE total** | **540,000** | **266,798** | **270,052** | **3,150** | **133,221** | **133,577** |

Row accounting balances for every format:
`raw = evaluated + duplicates + extraction failures + missing sha256`.

| Format | Accuracy | Precision | Recall | F1 | ROC-AUC | PR-AUC | MCC |
|---|---:|---:|---:|---:|---:|---:|---:|
| Win32 | 0.9657 | 0.9917 | 0.9391 | 0.9647 | 0.9969 | 0.9972 | 0.9328 |
| Win64 | 0.9283 | 0.9981 | 0.8579 | 0.9227 | 0.9967 | 0.9970 | 0.8651 |
| Dot_Net | 0.9440 | 0.9804 | 0.9069 | 0.9422 | 0.9920 | 0.9924 | 0.8907 |

Confusion matrices (threshold 0.46):

| Format | TP | TN | FP | FN |
|---|---:|---:|---:|---:|
| Win32 | 83,062 | 88,141 | 692 | 5,384 |
| Win64 | 25,546 | 29,884 | 49 | 4,232 |
| Dot_Net | 13,601 | 14,539 | 272 | 1,396 |

Machine-readable and human-readable copies:
`evaluation_results/evaluation_20261029_132150.json` / `.md`.

## 4. Reconciliation with the authoritative rebaseline

The rebaseline (`scripts/ml/rebaseline_universal.py`,
`experiments/universal_model_rebaseline.json`) defines the heldout test split as
provider `*_test.jsonl` weeks 1–6 (2024-09-22 … 2024-11-02), globally
deduplicated: **n = 119,519** (59,775 positive / 59,744 negative) over four
formats.

- **Win64: 59,711** and **Dot_Net: 29,808** in this run match the rebaseline test
  counts exactly.
- The rebaseline's APK (24,000) and PDF (6,000) are **not re-scored here**
  (see §6). `119,519 − 30,000 = 89,519`, which equals `59,711 + 29,808`.
- **Win32 is absent from the rebaseline entirely.** The historical corpus could
  not be reconstructed for Win32 train, so the rebaseline's 4-format evidence
  excludes it. The Win32 numbers above are new evidence, not a reproduction of a
  rebaseline figure.
- The rebaseline ledger excludes **3,391** rows corpus-wide, all
  `feature_extraction_failed`. This run excludes **3,150** PE rows; the
  rebaseline figure additionally covers APK/PDF, so the two totals are not the
  same population and are not claimed to match.

The rebaseline scored the same production artifact at its library default
threshold **0.5**, not 0.46:

| Format | Rebaseline @0.5 (Acc / Rec / MCC) | This run @0.46 (Acc / Rec / MCC) |
|---|---|---|
| Win64 | 0.9235 / 0.8479 / 0.8568 | 0.9283 / 0.8579 / 0.8651 |
| Dot_Net | 0.9406 / 0.8981 / 0.8845 | 0.9440 / 0.9069 / 0.8907 |

The direction and magnitude are consistent with the threshold difference. The
numbers are **not** expected to be identical: the threshold differs, and this run
enforces coverage exclusions in the extraction path.

## 5. Per-family breakdown

EMBER2024 attaches family metadata to malware submissions only. Benign rows and
rows without metadata therefore fall into `unknown`, and almost every named
family is a single-class group. In this run 490/493 Win32, 163/164 Win64 and
127/128 Dot_Net families are single-class.

Consequences, stated rather than hidden:

- ROC-AUC and MCC are `undefined` for those single-class groups.
- The family table is descriptive; it is **not** a per-family detection-quality
  claim, because there are no benign examples in a named malware family.
- The `unknown` group is the only mixed group and carries most of the signal
  (Win32: 99,789 samples, accuracy 0.9769, ROC-AUC 0.9919, MCC 0.8786).
- The Markdown report shows the 50 largest families by sample count; the full
  breakdown remains in the JSON.
- Families below 10 samples are omitted from the per-family table and counted
  (Win32 1,685; Win64 689; Dot_Net 566).

Family attribution coverage: Win32 77,490 attributed / 99,789 unknown; Win64
22,375 / 37,336; Dot_Net 12,391 / 17,417.

## 6. APK and PDF

APK and PDF are reported as `out_of_scope` with reason
`pe_only_canonical_scope`, and **no metrics are produced for them**.

The reason is scope, not a capability claim. The universal contract can represent
APK/PDF by zero-filling the 38 PE-only structural features, and the rebaseline
scores them with this same artifact. This canonical run is deliberately PE-scoped
and does not duplicate that protocol. The earlier draft of this report included
APK/PDF numbers produced through a manual `[flat.get(k, 0.0) …]` path; that path
silently zero-filled malformed rows and has been removed. Those numbers are
withdrawn.

## 7. What these numbers do and do not claim

They do claim:

- Detection behaviour of the shipped `xgboost v1.0` artifact on the deduplicated
  PE heldout population of the public EMBER2024 benchmark.
- That malformed rows were excluded and counted rather than fabricated into the
  feature matrix.
- That undefined metrics stayed undefined.

They do **not** claim:

- Performance on any private, proprietary, or production corpus.
- That the original training split is leakage-free with respect to these rows:
  training-split identities are not available locally, so leakage-freedom is
  **unverified**.
- Exact reproduction of the rebaseline population. This run deduplicates within
  the selected heldout files; it does not apply the rebaseline's global
  cross-split identity exclusion or its `--weeks` selection. The count match for
  Win64/Dot_Net is observed and documented, not enforced by the script.
- APK/PDF or ELF detection quality.
- That `corrected_selected` was measured.
- Probability calibration or longitudinal stability; neither was assessed.

## 8. Tests and checks

- `tests/unit/test_eval/test_canonical_evaluation.py`: 22 focused synthetic
  contract tests covering out-of-scope refusal, missing/empty data, dedup
  determinism, label conflicts, invalid labels, missing sha256, extraction
  failures, row accounting, single-class undefined metrics, threshold handling,
  batch equivalence, width mismatch, family merge, status matrix and report
  content.
- Ruff: clean on the changed files.
- `git diff --check`: clean.
- The real dataset run above was then re-executed against the final code; the
  JSON/Markdown pair cited in §3 is the artifact of that run.

## 9. Protected state

- `data/malguard.db`: untouched.
- `.incident/20261022/`: untouched.
- Model artifacts and thresholds: unchanged (`a763c06f…`).
- Authorization defaults: unchanged; `authorized_real` remains `False`.
- No datasets or large binaries added to Git.
- No dependencies added.

## 10. Commit

This revision is committed on top of `da7f57a` as a single coherent unit:
hardened script, focused test suite, and this corrected report. The initial M43
commit contained only the script; it did not contain tests or a report, and its
published numbers included the withdrawn APK/PDF path.
