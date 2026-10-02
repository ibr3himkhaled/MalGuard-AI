# DEDUPLICATION_REPORT.md

**Milestone:** M8 / gate G8
**Date:** 2026-09-27
**Status:** complete — 194 files, 3,612,226,926 bytes removed; 0 duplicate groups remain
**Machine-readable plan:** [`dedup_plan.json`](dedup_plan.json) (194 candidates + 142 survivors, per-file SHA-256)
**Action journal:** [`dedup_journal.jsonl`](dedup_journal.jsonl) (388 records, flushed per file)
**Before/after totals:** [`dedup_manifest_delta.json`](dedup_manifest_delta.json)

---

## 1. What was removed and why

`ember2024`'s preparation step copied every canonical `raw/` JSONL split into
`flat/` with `shutil.copy2` before vectorizing. The copies were byte-identical,
so the collection carried roughly twice the data it actually needed.

| Directory | Files removed | Bytes removed | What they were |
| --- | ---: | ---: | --- |
| `ember2024/apk/flat/*.jsonl` | 64 | 2,604,879,530 | copies of `apk/raw/*.jsonl` |
| `ember2024/pdf/flat/*.jsonl` | 64 | 503,673,698 | copies of `pdf/raw/*.jsonl` |
| `ember2024/pdf/flat/train/*.jsonl` | 52 | 408,606,586 | copies of `pdf/raw/*_train.jsonl` |
| `ember2024/pdf/flat/test/*.jsonl` | 12 | 95,067,112 | copies of `pdf/raw/*_test.jsonl` |
| `ember2024/_hfcache/.locks/…/*.lock` | 1 | 0 | stale HF lock, 0 bytes |
| `ember2024/_hfcache/…/blobs/*` | 1 | 0 | stale `.incomplete` blob, 0 bytes |
| **Total** | **194** | **3,612,226,926** | 3.365 GiB |

The two cache files sat outside the original `flat/` authorisation and were
deleted only after the operator explicitly extended the scope, so that the G8
criterion "no byte-identical file pair remains" could be evaluated strictly
rather than qualified with an exception.

### Canonical rule

`raw/` is canonical, on two independent grounds:

- `malguard/datasets/adapters/ember2024_adapter.py:164` built `flat/` *from*
  `raw/` with `shutil.copy2`, so the copy can always be regenerated and the
  original is the source.
- The durable M3 evidence record
  `docs/audit/evidence/m3/heldout_split_metrics.json` cites `raw/*_test.jsonl`
  paths, so the recorded metrics are reproducible from `raw/` alone.

No file was deleted on the strength of its name or size. Equality was proven by
**SHA-256 over full file content**, then re-verified by an independent re-hash
read back from disk rather than from `MANIFEST.json`.

### Duplicate groups

The scan found **129** content groups across **322** files. Of those, **193**
files were strictly redundant — but one of them was a cache file rather than a
`flat/` copy, and the operator authorised removing both members of that group
(0 bytes each), giving the 194 deletions above. The 129 canonical keepers and
the 142 survivors are listed in full in `dedup_plan.json`.

---

## 2. What was kept, and why it is not a duplicate

| Directory | Files | Bytes | Contents |
| --- | ---: | ---: | --- |
| `ember2024/apk/raw` | 66 | 3,566,010,029 | 64 canonical JSONL + `APK_train.zip` + `APK_test.zip` |
| `ember2024/apk/flat` | 4 | 5,261,312,000 | `X_train/y_train/X_test/y_test.dat` only |
| `ember2024/pdf/raw` | 66 | 655,109,902 | 64 canonical JSONL + `PDF_train.zip` + `PDF_test.zip` |
| `ember2024/pdf/flat` | 4 | 1,315,328,000 | `X_train/y_train/X_test/y_test.dat` only |
| `ember2024/_hfcache` | 2 | 235 | `CACHEDIR.TAG`, `refs/main` |
| **Total** | **142** | **10,797,760,166** | |

The `.dat` files are **not** duplicates. They are vectorised feature matrices
whose row counts match `raw/` exactly — APK 416,000 train + 96,000 test, PDF
104,000 train + 24,000 test — and `train_full_apk.py` reads only these. Deleting
them would have destroyed the trained-model inputs.

`CACHEDIR.TAG` and `refs/main` are unique content, so they survive: they were
never byte-identical to anything.

---

## 3. Recovery

A full copy of every deleted file was written **outside** the collection before
any deletion, then independently re-read and verified.

| | |
| --- | --- |
| Archive | `E:\MalGuard_checkpoints\dedup_recovery_20260927_080437.zip` |
| Size | 1,459,496,623 bytes |
| SHA-256 | `042295198235b7cdd67127fff3c36f93998118673f3566af1a8c163df55f8292` |
| Members | 194 (one per deleted file) |
| Receipt | `…dedup_recovery_20260927_080437.receipt.json` (per-member digests) |
| Verified | at creation, after deletion, and again during the final gate |

The archive digest still matches after the operation.

### Restore procedure

```powershell
Expand-Archive -LiteralPath `
  'E:\MalGuard_checkpoints\dedup_recovery_20260927_080437.zip' `
  -DestinationPath 'D:\MalGuard\datasets'
.\.venv\Scripts\python.exe -m scripts.datasets.build_manifest --with-labels
```

Restoring reintroduces the duplicate groups, so the manifest will then report
`129` groups again. That is the expected result of a deliberate rollback.

### Disk space

| | Bytes |
| --- | ---: |
| Free on `D:` before deletion | 62,905,249,792 |
| Free on `D:` after deletion | 66,517,794,816 |
| Net observed increase | 3,612,545,024 |
| Bytes actually unlinked (journal sum) | 3,612,226,926 |
| Plan's projected reclaim | 3,612,226,926 |

The observed free-space increase slightly exceeds the unlinked byte count
because unrelated writes and the regenerated manifest landed in the same window.
The authoritative figure is the unlinked total, which the journal and the plan
agree on exactly.

---

## 4. A latent regression that the deletion exposed

Removing the copies was not sufficient on its own. `_ensure_vectorized()` called
`_flatten_jsonl_files()` **before** it checked whether `X_train.dat` already
existed, so any call reaching vectorization re-copied all 64 raw splits and
silently restored 2.6 GB of duplicates. The deduplication would have undone
itself the next time anyone prepared for training.

The adapter now:

1. checks for `flat/X_train.dat` **first** and returns immediately if present,
   staging nothing; and
2. on a genuine cold start, stages the canonical JSONL into a
   `tempfile.TemporaryDirectory`, runs the vectorizer there, moves only the
   resulting `.dat` files into `flat/`, and discards the staging directory.

`thrember.create_vectorized_features` takes one directory and writes its output
back into it, so vectorizing straight from `raw/` would have polluted the
canonical tree — hence the disposable workspace rather than a symlink or a
persistent copy.

Verified: after calling `_ensure_vectorized()` and the full `load()` path, the
tree is byte-for-byte unchanged, 0 files added, 0 removed, 0 changed, 0 JSONL
under `flat/`, and `load()` still returns 512,000 APK rows.

`tests/unit/test_ember2024_dedup_regression.py` pins all of this, including a
negative control proving the report tripwire actually fires if a duplicate is
reintroduced.

---

## 5. The census was wrong, and removing the duplicates is what proved it

This is the most important finding in the report.

The M8 source census walks the whole dataset root. While the byte-identical
`flat/` copies existed, it counted every row **twice** under `apk/` (`flat` +
`raw`) and **three times** under `pdf/` (`flat`, `flat/train|test`, `raw`). The
figures recorded across M8 were therefore inflated:

| Source | Recorded in M8 | Actual | Inflation |
| --- | ---: | ---: | ---: |
| `ember2024_apk` | 1,024,000 | **512,000** | 2.0x |
| `ember2024_pdf` | 384,000 | **128,000** | 3.0x |

> **M9.1 — a second, independent duplication that this report did not find.**
> The inflation above was *between* copies: `flat/` versus `raw/`, and
> `flat/train|test/` versus `flat/`. Deleting the redundant copies fixed it, and
> the 512,000 / 128,000 figures above are correct **as row counts**.
>
> M9.1 then found duplication *within* the surviving `raw/` files: each JSONL
> file is two identical halves, so all 512,000 APK rows are 256,000 distinct
> samples and all 128,000 PDF rows are 64,000 distinct samples — multiplicity
> exactly 2.0, verified in
> `docs/audit/evidence/m9_1/cardinality_verification.json`. This is a different
> defect from the one G8 fixed and it was not visible to a file-level
> deduplication pass, which is why the two must not be conflated. The corrected
> row counts here remain correct; they are simply not sample counts.

The corrected counts are confirmed three independent ways:

1. the regenerated manifest's label census — 512,000 (256k/256k) and 128,000
   (64k/64k);
2. a plain line count of `raw/*.jsonl` with no validator involved; and
3. the `y_train.dat` / `y_test.dat` row counts, which give exactly 416,000 + 96,000
   for APK and 104,000 + 24,000 for PDF.

**The M3 held-out evidence was never affected.** Its 96,000 APK and 24,000 PDF
test-row counts match the surviving `raw/*_test.jsonl` files precisely, and the
reproduction is bit-identical (§6). Only the corpus-level census was wrong.

Corrected in `tests/unit/test_dataset_manifest.py`, `DATASET_INVENTORY.md`,
`DATASET_COMPATIBILITY.md`, `M8_COMPLETION_REPORT.md`, and
`RECOVERY_ROADMAP.md`, with the reason recorded so the numbers cannot be
re-inflated.

---

## 6. Evidence that nothing was lost

### Held-out evaluation reproduces exactly

`scripts/evaluation/eval_heldout_split.py` re-run against the surviving `raw/`
splits. All 26 metrics across both subtypes are identical to the pre-dedup
record; only the `generated_utc` timestamp differs.

| | APK | PDF |
| --- | ---: | ---: |
| n | 96,000 | 24,000 |
| accuracy | 0.8788125 | 0.9423333333333334 |
| auc_roc | 0.9532965442708333 | 0.9801176388888889 |
| f1 | 0.8769539925965097 | 0.9402314734841941 |
| precision | 0.8906122448979592 | 0.9757977769809968 |
| recall | 0.8637083333333333 | 0.9071666666666667 |
| mcc | 0.7579709196157741 | 0.8868629431063326 |
| tp / fp / tn / fn | 41458 / 5092 / 42908 / 6542 | 10886 / 270 / 11730 / 1114 |
| model artifact | `a763c06f…` | `a763c06f…` |
| feature schema | `d0382dd8…` | `d0382dd8…` |
| `inference_service_matches_bulk` | true | true |
| `rows_parity_checked` | 96,000 | 24,000 |
| `flattener_diff_vs_training` | `[]` | `[]` |

Reproduced output: `docs/audit/evidence/m3/heldout_split_metrics_postdedup.json`.

### Validation

| Source | Tier | State | Truncated | Rows | Positive | Negative |
| --- | --- | --- | --- | ---: | ---: | ---: |
| `ember2024_apk` | `labels` | `validated` | false | 512,000 | 256,000 | 256,000 |
| `ember2024_pdf` | `labels` | `validated` | false | 128,000 | 64,000 | 64,000 |

Both unbounded (`max_rows=None`), so the counts are complete rather than
sampled. All eight absent sources remain `missing` with `null` counts; nothing
was downloaded.

### Protected artifacts are byte-identical

| Artifact | SHA-256 | Status |
| --- | --- | --- |
| `data/analyses.json` | `74dbd433eb08f341…` | unchanged |
| `models/xgboost_v1.0.joblib` | `a763c06f3bc03798…` | unchanged |
| `models/lightgbm_v1.0.joblib` | `71cea658cb6f8758…` | unchanged |
| `models/random_forest_v1.0.joblib` | `9925e613ed71f1e0…` | unchanged |

No model was retrained and no analysis record was touched.

---

## 7. Deliberate changes to the recorded state

These are intentional consequences of the deletion and are recorded here so the
diff is never mistaken for corruption.

| Metric | Before | After | Change |
| --- | --- | --- | --- |
| File count | 336 | 142 | −194 |
| Total bytes | 14,409,987,092 | 10,797,760,166 | −3,612,226,926 |
| Canonical digest | `0efe86cbe90bf8ad8f05fba3c7f09c48c442b5453b6c8ad4c4103063b6bed7bb` | `2b92489b50b9f15494bf1a7abc899f101e6bc406cf74056afcb55008d3a4a62d` | expected |
| Duplicate groups | 129 | **0** | −129 |
| Redundant bytes | 3,612,226,926 | **0** | −3,612,226,926 |
| `ember2024_apk` rows | 1,024,000 (wrong) | 512,000 | corrected, §5 |
| `ember2024_pdf` rows | 384,000 (wrong) | 128,000 | corrected, §5 |
| `ember2024_apk` bytes | 11,432,201,559 | 8,827,322,029 | −2,604,879,530 |
| `ember2024_pdf` bytes | 2,977,785,298 | 1,970,437,902 | −1,007,347,396 |
| `ember2024_apk` per-source digest | `082edf47…` | `b74d8cff2a01bd9f…` | content set changed |
| `ember2024_pdf` per-source digest | see manifest | `2d4090436cf2e5c8…` | content set changed |

Only the dataset changed. Code, models, and analysis records are untouched apart
from the adapter fix in §4, which is a behavioural repair covered by six new
tests.

Note that the file counts and byte totals above exclude
`datasets/MANIFEST.json` itself, matching the manifest's own convention. The
post-G8 checkpoint digests 143 files / 10,797,797,422 bytes because it covers
the whole `datasets/` tree, manifest included (142 data files + 37,256 bytes).

---

## 8. Full verification results

| # | Check | Result |
| --- | --- | --- |
| 3.1 | All 10 adapters checked: 2 `available`, 8 `missing` | pass |
| 3.2 | `--check` detected drift (exit 1) before regeneration | pass |
| 3.2 | Manifest regenerated: 142 files, 0 duplicate groups | pass |
| 3.2 | `--with-labels --check` reports no drift | pass |
| 3.3 | APK + PDF label validation, unbounded, `truncated=false` | pass |
| 3.4 | Held-out evaluation reproduced bit-identically | pass |
| 3.5 | Full test suite: **790 passed**, 0 failed | pass |
| 3.6 | Ruff, M8 scope | clean |
| 3.6 | mypy, M8 scope (26 files) | clean |
| 3.6 | `alembic current` | `8c1d4f2a9b30 (head)` |
| 3.6 | `alembic check` | no new upgrade operations |
| 3.7 | Models + analyses byte-identical | pass |
| 3.9 | All 194 delete targets absent | pass |
| 3.9 | All 142 survivors present | pass |
| 3.9 | Plan total == journal total | pass |
| 3.9 | Recovery archive digest still matches | pass |
| — | Re-running the deletion is a no-op (194 `already_absent`) | pass |
| — | Independent re-hash: 142 files, 142 distinct digests | pass |

Repo-wide `ruff check .` still reports 141 pre-existing findings, all in files
unrelated to M8 (M7 DB migrations, notebooks, analyzer feature extractors, the
`train_*.py` scripts). M8 scope is clean and no new finding was introduced.

## 9. Scope not touched

- EMBER2024 PE is still not recovered; the eight absent corpora remain absent
  and were not downloaded.
- No model was retrained and no metric was recomputed from new training.
- `balancer` remains unwired and `imblearn` is still unavailable; both are out
  of G8 scope and unchanged.
