# M8 — Dataset Recovery & Honesty: Completion Report

**Milestone:** M8 (Dataset Recovery & Honesty)
**Gate:** G8
**Date:** 2026-09-27

---

## 1. Verdict

**G8: 2 of 3 criteria met. The third is deliberately not met.**

| Criterion | Result |
| --- | --- |
| All 10 adapters report their true status | **PASS** — 2 `available`, 8 `missing`, no adapter disabled or deleted |
| `datasets/MANIFEST.json` records SHA-256 + row count + label histogram per source | **PASS** — 336/336 files hashed, plus a `sources` block for all 10 registered adapters |
| No byte-identical file pair remains | **NOT MET** — 322 redundant files, 3,612,226,926 bytes, quantified and reported |

The unmet criterion is a scope decision, not an oversight. `datasets/` is a
protected collection; removing 3.6 GB from it requires explicit approval and is
not something this milestone does unilaterally. What M8 delivers instead is the
measurement that makes the decision possible: the exact paths, the exact byte
cost, and the mechanism that produced them. See §5.

Evidence: **784 tests pass**, 73% coverage, M8-scope lint and types clean,
`alembic check` reports no drift, and every protected artifact is byte-identical
after the full suite.

---

## 2. What was actually wrong

`DATASET_STRATEGY.md` D1/H2 and the audit's DS-1..DS-9 findings were not
pessimisms about a messy collection. The reporting layer was making specific,
checkable false statements:

- **"Validated" meant "a directory was not empty."** `available` was reachable
  from a stat-only listing, and the API surfaced it where a validation verdict
  was expected.
- **Unknown rendered as `0`.** Absent sample and malware counts were emitted as
  integers, so a dataset nobody had counted looked like an empty one — the most
  dangerous possible confusion, because it invites training on it.
- **A partial scan reported as a complete one.** Byte-budgeted tiers stopped
  early but still reported a clean state, so `truncated` scans read as passing.
- **A feature count was treated as a contract.** 231 elements was accepted as
  proof of compatibility, with the names never compared.
- **Sidecar metrics had no provenance.** Eleven pooled six-format metrics were
  displayed as headline accuracies, with no way to tell a reproduced number from
  a number nobody had checked since training.
- **Throughput was labelled latency.** `inference_speed_ms_per_sample` is
  two full passes over the whole test set divided by the row count, and the UI
  presented it as per-sample inference time.
- **The collection had no integrity record.** No manifest, no per-file digest,
  and a duplicate estimate that was off by roughly 2.5x.

---

## 3. What was built

### 3.1 Truthful dataset status

`malguard/datasets/validation.py` implements six ordered tiers
(`probe → structure → schema → labels → integrity → full`) and a closed state
vocabulary (`missing`, `available`, `validation_pending`, `validated`,
`validation_failed`, `unsupported`). A report states **both** how far the check
got and what it found, because either alone is misleading.

`available` is explicitly not success. A budget-exhausted scan reports
`validation_pending` with `truncated: true`, never `validated`. Unknown counts
stay `null` end to end — schema, API, dashboard.

All 10 adapters were refactored onto the shared contract.

### 3.2 The manifest

`scripts/datasets/build_manifest.py` walks the collection and records a size and
SHA-256 per file, a per-directory roll-up, exact duplicate detection, and one
canonical collection digest.

| | |
| --- | --- |
| Files | 336 / 336 hashed (`complete: true`) |
| Bytes | 14,409,987,092 |
| Canonical digest | `0efe86cbe90bf8ad8f05fba3c7f09c48c442b5453b6c8ad4c4103063b6bed7bb` |
| Duplicate content | 322 redundant files, 3,612,226,926 bytes, 129 groups |

With `--with-labels` it also records a per-source digest, row count, and label
histogram for all 10 registered adapters, which is the G8 requirement:

| Source | State | Rows | Positive | Negative |
| --- | --- | --- | --- | --- |
| `ember2024_apk` | validated | 512,000 | 256,000 | 256,000 |
| `ember2024_pdf` | validated | 128,000 | 64,000 | 64,000 |
| the other 8 | missing | `null` | `null` | `null` |

These are the corrected counts. When the flat/ copies were still present this table
read 1,024,000 for APK and 384,000 for PDF, because the census walks the whole
dataset root and so counted every row twice under `apk/` and three times under
`pdf/`. The deduped figures are corroborated independently by line-counting
`raw/*.jsonl` and by the `y_train.dat` / `y_test.dat` row counts. See
`docs/datasets/DEDUPLICATION_REPORT.md`.

Four defects were found and fixed while building it:

1. **Archives were excluded from the digest.** `--check` compared only the
   canonical digest, and the four archives were skipped from it — so *a changed
   archive reported no drift*. Archives are now hashed by default;
   `--skip-archives` forces `complete: false`.
2. **`complete` ignored skipped files.** It was `not truncated`, so a run with
   four unhashed files claimed completeness. It is now true only when every
   stat'd file carries a digest, and a `coverage` block itemises the gaps.
3. **`--check` could pass on unequal coverage.** It now also compares file
   count, the unhashed path set, completeness, and the per-source census.
4. **The directory roll-up excluded unhashed files,** understating a directory
   exactly when coverage was worst.

The manifest also records its own digest `recipe`, because it uses a different
one from the checkpoint manifests. Without that note, a future reader would
compare two differing digests for identical content and conclude corruption —
the same trap the M8 checkpoint manifest explicitly warns about.

### 3.3 Metric provenance

`malguard/ml/provenance.py` defines four evidence classes (A reproduced, B
reproduced-without-durable-evidence, C recorded-not-reproduced, D
unsupported/mislabelled) and binds each claim to the artifact digest it
describes. All three sidecars were stamped additively — `provenance` is a new
top-level key and every pre-existing key, including all historical metrics, is
byte-identical to the M8 starting checkpoint.

Current assignment, across the three shipped sidecars: 6 class-A metrics
(reproduced XGBoost PDF/APK per-format, bit-identical and asserted by the test
suite) and 1 class-D throughput figure; 10 class-C pooled metrics each. Only the
XGBoost sidecar carries class-A metrics - LightGBM and Random Forest have none,
because their per-format numbers were never reproduced.

Two defects are recorded on the artifacts rather than papered over: the winning
model was selected by `max(auc_roc)` **on the test set**, and the throughput
field is batch-amortised, not latency. The UI labels pooled figures as pooled,
renders throughput as samples/s, and shows evidence classes per metric.

### 3.4 Persistence

`DatasetVersion` (migration `8c1d4f2a9b30`) records validation state, tier,
integrity counters, schema and manifest binding, and readiness — with five
CHECK constraints enforcing the closed vocabularies, non-negativity, coverage
as a fraction, and `is_ready ⇒ validated`.

The `is_ready` check is written with `COALESCE` deliberately: without it,
`is_ready = 1 AND state IS NULL` evaluates to SQL `NULL`, the constraint is not
violated, and an unknown state slips through as "ready". The migration cycles
upgrade → downgrade → upgrade on SQLite, and a test asserts the migrated schema
carries the same guards as the model.

### 3.5 Compatibility and the training gate

`prepare_for_training()` now requires the `schema` tier to be **`validated`**.
It previously rejected only `FAILED`, which meant a `validation_pending` check
— bounded, truncated, or never run — was accepted as sufficient. It also
requires a declared `expected_features` contract and a non-empty load, and the
test/val ratio is now computed relative to the intermediate split so the sizes
mean what they say.

### 3.6 API and access control

Dataset inventory/detail/validate and model provenance/verify were added with
first-match route ordering. Dataset validation and model binding verification
are **admin-only**; the latter because it re-hashes 1.4 GB of binary. The cheap
provenance report is authenticated but loads no model, so the Random Forest is
never deserialized to render a card. All responses are path-free, and tests
assert that.

### 3.7 Dashboard

Model and About pages now show evidence classes, per-format reproduced metrics
alongside pooled figures, throughput in samples/s, recorded defects, and the
feature schema id. Missing values render as unknown instead of `0`.

---

## 4. Defects found and fixed beyond the brief

Each of these was found by running the new code against real data.

| Defect | Impact |
| --- | --- |
| `.json` datasets were parsed with `csv.DictReader` | A JSON file "passed" the parseable check on almost any bytes — a manufactured pass |
| `validate_integrity(max_bytes=None)` raised `TypeError` | The documented unbounded mode was unreachable; integrity could never be run exhaustively |
| `validate_labels(max_rows=None)` raised `TypeError` | Same, so no full label census was possible |
| Severe class imbalance reported `validation_failed` | Conflated "data is skewed" with "data is broken", and via the new training gate refused a usable dataset. Now `validated` with a loud warning; single-class remains a failure |
| `DatasetManager.metadata()` set `counts_known` and never used it | Signalled an intent the code did not implement; the redundant-completion guard is now attached to the branch that enforces it |
| Dead `inherited_bad` / `mark` assignments in two tiers | Implied a computation that could not happen |
| `EMBER_URLS["v2"]["train_features"]` typed `str \| None` | A `str` annotation hid a `None` that would crash `urlretrieve` at download time; now annotated honestly and guarded |
| `validate_tier` splatted a merged kwargs dict | A key the chosen tier does not accept was silently ignored or raised an opaque `TypeError` |
| `eval_heldout_split.py` passed `dict[str, float]` to a `float\|int\|str\|bool` parameter | `dict` is invariant; the reproduction harness would not type-check |
| `_is_coercible` called `float(object)` | Untypeable without a cast; a runtime `TypeError` was the only outcome for non-numeric input |

### 4.1 Two found by the final gate itself

The last pass ran mypy and a new bounds test over the files M8 had already
"finished". Both checks earned their keep:

| Defect | Impact |
| --- | --- |
| `validate_full` never propagated `labelled.truncated` | It adopts the integrity report and grafts on the label checks, but not their truncation flag. A `max_rows` bound therefore produced `truncated=False` and a `VALIDATED` verdict built on a prefix of the corpus — the exact dishonesty this milestone exists to remove. The flag is now a union of both tiers, pinned by `tests/unit/test_validation_bounds.py` |
| `PREFIX_RULES` passed `Rule` fields positionally | `Rule(method, path, access, bucket, csrf_required, note)` was called with `"static assets"` in the `csrf_required` slot — a truthy string, not a `bool` — and `None` in `note`. The rate-limit bucket was correct by luck. Now keyword-only, with a comment naming the trap |

Neither would have been caught by the behavioural tests alone: the first needed
`truncated` asserted on the composed report rather than the constituent tier,
the second needed a type checker, since the runtime values were all plausible.

---

## 5. Why the duplication criterion is not met

`ember2024`'s preparation copies each raw split into `flat/` with
`shutil.copy2` before vectorizing. The copies are byte-identical, so the
collection carries roughly twice the data it needs:

| Directory | Files | Bytes |
| --- | --- | --- |
| `ember2024/apk/flat` | 68 | 7,866,191,530 |
| `ember2024/apk/raw` | 64 | 2,604,879,530 |
| `ember2024/pdf/flat` | 68 | 1,819,001,698 |
| `ember2024/pdf/raw` | 64 | 503,673,698 |

Measured redundancy, by exact content hash:

| | APK | PDF | Total |
| --- | --- | --- | --- |
| Duplicate files | 64 | 128 | 192 |
| Redundant bytes | 2,604,879,530 | 1,007,347,396 | **3,612,226,926** |
| Duplicate share | 48.48% | 65.31% | — |

This also **corrects the record**: `DATASET_STRATEGY.md` estimated roughly 9 GB
of duplication. The measured figure is 3.6 GB, and the collection is 14.4 GB,
not 13.4 GB as several M8 working notes stated.

`datasets/` is protected. Deleting 3.6 GB is a data-loss decision requiring
explicit approval, so M8 measures and reports it and leaves the tree byte-identical.
The manifest and `ember2024_adapter.duplication()` both quantify it on demand.

**To close G8:** approve removal of the `flat/` trees (or confirm they are
required for reproducibility), then re-run
`python -m scripts.datasets.build_manifest --with-labels` and update this
section.

---

## 6. Known limitations, stated rather than hidden

- **8 of 10 datasets are absent.** Nothing is claimed about their contents,
  licenses, or fitness. EMBER2024 PE is not recovered.
- **`balancer` is not wired** and `imblearn` is not installed, so
  `malguard/datasets/pipeline/balancer.py` is unimportable. Both populated
  sources are exactly balanced, so no rebalancing is currently needed; the
  dependency decision is still open.
- **Integrity is bounded at 2 GiB by default.** The committed numbers in
  `DATASET_INVENTORY.md` §4 come from explicit unbounded runs
  (`max_bytes=None`), and both report `truncated: false`.
- **`machine`/`subsystem` deviate from legacy values.** They were derived from
  salted `hash()`, so exact legacy reproduction is impossible. Documented, not
  patched over.
- **Pooled six-format metrics remain class C.** They are attributed, not
  asserted, and cannot be promoted without rerunning the original pipeline.
- **The test-set selection leak is unrepairable** without retraining. Recorded
  on the artifacts.
- **No PE malware evaluation exists.** The 12 System32 samples are clean
  binaries characterizing the extractor; they support no accuracy claim.

---

## 7. Verification

| Check | Result |
| --- | --- |
| `pytest` | **784 passed**, 1031 warnings |
| Coverage | 73% (`malguard` + `scripts`) |
| Ruff, M8 scope | clean |
| mypy, M8 scope | clean |
| `alembic current` | `8c1d4f2a9b30 (head)`, no drift |
| `alembic check` | `No new upgrade operations detected` |
| `datasets/` after full suite | 336 files, 14,409,987,092 bytes, digest `af19bc48…` — **byte-identical to the M8 starting checkpoint** |
| `data/analyses.json` | `74dbd433…` — unchanged |
| `models/*.joblib` × 3 | all three digests unchanged |
| Manifest `--with-labels --check` | OK, no drift |

Repo-wide lint and type checks are **not** clean and are not claimed to be: 46
mypy errors in 16 unrelated files (mostly `lightgbm` and older scripts) predate
M8 and are out of scope here. The M8-scope claim above is scoped to the files
this milestone touched.

Protected-artifact digests are re-verified at the end of every test session by
`tests/conftest.py`, which fails the run if production state moved.

---

## 8. Documentation

| Document | Contents |
| --- | --- |
| `docs/datasets/DATASET_INVENTORY.md` | what is on disk, measured |
| `docs/datasets/DATASET_VALIDATION.md` | tiers, states, bounds, unknown-as-value |
| `docs/datasets/DATASET_COMPATIBILITY.md` | the six claims, and what may train |
| `docs/ml/METRIC_PROVENANCE.md` | evidence classes and the sidecar binding |
| `docs/ml/PE_EVALUATION_READINESS.md` | what the PE evidence does and does not show |

## 9. Checkpoints

| Path | Contents |
| --- | --- |
| `E:\MalGuard_checkpoints\m8_start_20260927_012907.zip` | 281 files, 585,253 bytes; starting state |
| `E:\MalGuard_checkpoints\m8_start_20260927_012907.manifest.txt` | per-file digests and the dataset digest recipe |
| `E:\MalGuard_checkpoints\m8_complete_20260927_035720.zip` | 306 files, 689,600 bytes; final state |
| `E:\MalGuard_checkpoints\m8_complete_20260927_035720.manifest.txt` | per-file digests and the same recipe |

The two manifests are directly comparable, and they agree on everything that
was not supposed to change:

| Compared | `m8_start` | `m8_complete` |
| --- | --- | --- |
| `datasets/` file count | 336 | 336 |
| `datasets/` total bytes | 14,409,987,092 | 14,409,987,092 |
| `datasets/` content digest | `af19bc48…` | `af19bc48…` |
| `models/*.joblib` × 3 | digests recorded | **identical digests** |
| Files archived | 281 | 306 |

`datasets/MANIFEST.json` is excluded from the dataset digest: it is regenerated
on every run, so including it would change the digest with no data moving and
would leave the second checkpoint incomparable to the first. See
`../datasets/DATASET_INVENTORY.md` §1 for the exact recipe.
