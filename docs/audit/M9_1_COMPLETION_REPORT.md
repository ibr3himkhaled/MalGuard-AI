# M9.1 Completion Report

**Milestone:** M9.1 — sample-count remediation and training-entrypoint containment
**Date:** 2026-09-28
**Verdict:** complete for the measured scope. Two defects are documented and
deliberately left open, because fixing them requires a retrain that is not
authorised.
**Predecessor:** M9 (accepted), G9 (passed)

## What this milestone was for

M9 verified the system. M9.1 exists because verification found two things that
were wrong and one thing that was dangerous:

1. **Sample counts were inflated 2x.** Every corpus file is repeated
   end-to-end, so counting lines counted each sample twice. The numbers were
   correct as row counts and wrong as sample counts, and they were being read
   as sample counts.
2. **The training script would have destroyed the production models.** It wrote
   into `models/` in place, with no backup and no confirmation.
3. **Feature drift would have been silent.** Missing features defaulted to
   `0.0`, so a broken extractor produced a model that learned from fabricated
   zeros rather than an error.

No model was retrained. No production artifact was modified. No metric that
passed M9 was retracted.

## Finding 1 — duplicated corpus, corrected counts

Each of the 128 corpus files contains two identical halves. Verified two ways
independently, raw-line equality and canonical-JSON equality, which agree
everywhere (`files_where_raw_and_canonical_disagree = 0`).

| Split | Format | Rows | Distinct samples | Multiplicity |
|---|---|---:|---:|---:|
| train | APK | 416,000 | 208,000 | 2.0 |
| train | PDF | 104,000 | 52,000 | 2.0 |
| test | APK | 96,000 | 48,000 | 2.0 |
| test | PDF | 24,000 | 12,000 | 2.0 |
| **total** | | **640,000** | **320,000** | **2.0** |

Multiplicity is exactly 2.0 for all 128 files, every file matches the
`two identical halves` pattern, cross-split overlap is 0, cross-format overlap
is 0, and labels stay balanced at both the row and distinct level.

`num_samples` now means distinct samples. `num_rows`,
`duplicate_multiplicity` and a prose `duplicate_note` are published alongside,
so no consumer is handed an ambiguous count. Corrected across
`malguard/datasets/validation.py`, `malguard/datasets/base.py`,
`malguard/common/types.py`, the health report, the dataset API,
`scripts/ml/stamp_provenance.py` and three dataset documents.

**Point estimates are unaffected.** Duplicated rows carry identical features
and labels, so the fitted models are the same models. What changes is the
claimed precision: effective `n` is 320,000, not 640,000. Confidence
intervals, power calculations and learning curves are all affected; no
published accuracy number is wrong.

Full detail: `docs/ml/DATASET_CARDINALITY_CORRECTION.md`.

## Finding 2 — pooled six-format metrics stay unverified

The historical metrics cover `1,212,000` rows pooled across six formats. Only
two of those six are present locally, so the pooled figures cannot be
regenerated. The distinct-sample count is unknown and must not be guessed —
naming a figure such as 606,000 would be an invention.

All 11 metrics for each of the three models are preserved verbatim in
`docs/audit/evidence/m9_1/historical_metrics.json`, each marked unverified and
withheld, carrying its original scope, the sidecar path and digest, the
`unverified_metrics` and `withheld_from_reports` fields, and an explicit note
that the distinct count is unknown. The generator has a `--check` mode, which
passes. Production sidecars are byte-identical.

## Finding 3 — training entry point contained

`train_universal.py` no longer contains any hardcoded absolute path. It had
`E:/EMBER2024` for input and `D:/MalGuard/models` for output; the second was the
dangerous one, because a routine training run would have overwritten the
production models in place.

Now: input root and output root are arguments; output defaults to
`experiments/`; a pre-existing output directory is refused; production
activation requires an explicit `--allow-production-write`; `--dry-run`
validates and writes nothing; missing features are rejected by
`check_record_coverage` rather than zero-filled, with the 38 legitimately
optional PE-structural features handled explicitly; corpus discovery is
recursive, after the original flat glob was found to match 0 of 52 files
against the on-disk layout; and train/test overlap is refused.

Verified dry run on the real corpus, exit code 0, nothing written, no
`experiments/` directory created: 231 contract features, 520,000 → 260,000
training rows, 120,000 → 60,000 test rows, overlap 0.

Full detail: `docs/ml/TRAINING_ENTRYPOINT_SAFETY.md`.

## Deliberately not fixed

Two defects remain, both documented in the safety document with line
references.

**Test-set model selection.** `train_universal.py:491` selects the winning
model by test AUC, and the same test set is reported at line 520. The reported
test metrics are optimistically biased. This is a real defect in the current
metrics and is not hidden: the M9 report already records it, and the bias is
the reason G9 required explicit approval for the pooled figures. Fixing it
requires a nested retrain, which is outside the no-retraining gate.

**`scripts/ml/train_universal_safe.py` is a scaffold.** It validates and
dry-runs. Its `--train` path reports the request rather than fitting a model.
It is not yet a supported replacement for anything.

Neither is a reason to reject M9.1. Both are reasons M10 cannot simply run the
existing script.

## Verification

| Check | Result |
|---|---|
| Full test suite | **1014 passed**, 0 failed, 0 errors |
| New M9.1 unit tests | 74 passed |
| New M9.1 integration tests | 18 passed |
| Ruff (all M9.1 files) | clean — 0 findings |
| Ruff (repo-wide) | 110 findings, all pre-existing and untouched |
| Mypy (M9.1 modules) | clean |
| Manifest check | 142/142 files, 10,797,760,166 bytes, digest match |
| Protected model digests | all 6 unchanged |
| Historical metrics overlay | `--check` passes, sidecars unchanged |
| Clean-environment install | 178/178 pins reproduce exactly; see limitation below |
| Actual training run | none, by design |

The 110 repo-wide Ruff findings are in files M9.1 did not touch, chiefly the
M7 database migration, `malguard/analyzers/script/features.py`, the DB models
and `train_full_apk.py`. M9.1 did not fix them and does not claim to; the same
applies to the 5 pre-existing mypy errors in `middleware.py` and `auth.py`
noted in the M9 report.

### Regression found and fixed during verification

The full-suite run caught a regression introduced earlier in M9.1: removing
`safe_float` and `flatten_features` from `train_universal.py` broke the parity
fixture in `tests/conftest.py`, which AST-extracts those two names from the
training script and uses them as the reference the shipped extractor is
compared against. Six tests errored at fixture setup.

Fixed by keeping the definitions solely in
`malguard/ml/universal_features.py` and restoring thin delegating wrappers in
the training script. This preserves the single-source-of-truth property and
the parity contract simultaneously. Both layers are now covered by tests.

Worth recording as a process note: the removal looked like a clean
simplification and was only caught because the full suite was run. A targeted
run of the new M9.1 tests passed throughout.

## Environment limitation — `thrember` is unreproducible

`requirements.lock.txt` pins the full resolved closure, 178 packages, and a
clean venv installs them to exactly the pinned versions. That was verified,
not assumed.

`thrember==0.1.0`, the EMBER2024 feature extractor, is not on PyPI. The audit
environment's copy was installed from
`file:///C:/Users/Ibrahim/AppData/Local/Temp/ember2024/EMBER2024-main`, and
that directory no longer exists. It survives only inside the existing `.venv`
and is currently **unreinstallable**.

Clean-environment suite result: **1001 passed, 7 failed, 6 errors.** All 13 are
the PE and EMBER feature-extraction tests that require the `thrember`
vectorizer. None indicate a defect in the lock or in MalGuard code.

Consequences, stated plainly:

- a clean environment reproduces every MalGuard-owned result;
- a clean environment **cannot** reproduce PE feature extraction;
- do not claim the environment is fully reproducible;
- do not regenerate EMBER2024 features or models in a clean environment.

Restoring it means re-cloning the EMBER2024 repository. Until then the
surviving `.venv` is the only environment able to do that work.

The lock is also Windows x64 specific, since native wheels for `lief`,
`androguard`, `xgboost`, `lightgbm`, `numpy` and `scipy` are platform
specific, and it carries no hashes, so version reproducibility is guaranteed
but artefact integrity is not.

## Files changed

Added:

- `requirements.lock.txt`
- `docs/ml/DATASET_CARDINALITY_CORRECTION.md`
- `docs/ml/TRAINING_ENTRYPOINT_SAFETY.md`
- `docs/audit/M9_1_COMPLETION_REPORT.md`
- `docs/audit/evidence/m9_1/historical_metrics.json`
- `scripts/audit/build_historical_metrics_overlay.py`
- `tests/unit/test_m9_1_cardinality.py`
- `tests/unit/test_ml/test_m9_1_training_safety.py`
- `tests/integration/test_m9_1_cardinality_evidence.py`

Modified:

- `train_universal.py` — paths, schema enforcement, discovery, dedup, output
  isolation, parity wrappers
- `malguard/ml/training_entrypoint.py` — coverage checks, feature-row
  construction, `tuple` fix for mypy
- `malguard/datasets/validation.py`, `malguard/datasets/base.py`,
  `malguard/datasets/pipeline/health_report.py`, `malguard/common/types.py` —
  distinct-count semantics
- `malguard/api/schemas/__init__.py`, `malguard/api/routes/datasets.py` —
  distinct/row fields
- `scripts/ml/stamp_provenance.py` — `rows` / `distinct_samples` /
  `multiplicity`
- `docs/datasets/DATASET_INVENTORY.md`,
  `docs/datasets/DEDUPLICATION_REPORT.md`,
  `docs/datasets/DATASET_COMPATIBILITY.md` — corrected counts
- `docs/audit/RECOVERY_ROADMAP.md` — M9.1 recorded

Unmodified, verified unchanged: all 6 production model and sidecar files,
`datasets/MANIFEST.json`, and the corpus itself.

## What M9.1 authorises next

M9.1 closes the remediation it was scoped for. It does not authorise M10.

Before any retrain, the following are required and none of them are done:

1. A nested split that selects on validation and reports once on test, so the
   test-set-selection bias in the current metrics is removed.
2. A real implementation of `scripts/ml/train_universal_safe.py`, registered
   through `ModelRegistry`, with provenance carrying explicit row and distinct
   counts.
3. A populated PE evaluation set. It does not exist locally; four of the six
   formats are absent entirely.
4. Per-format evaluation as the default reporting unit, so pooled figures
   cannot be published again without per-format backing.
5. `thrember` restored from a durable source, so the environment is
   reproducible before it is used to produce new models.
