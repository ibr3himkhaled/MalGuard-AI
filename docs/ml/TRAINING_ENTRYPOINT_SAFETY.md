# Training Entry Point Safety (M9.1)

**Status:** legacy script contained; safe path scaffolded
**Applies to:** `train_universal.py`, `scripts/ml/train_universal_safe.py`,
`malguard/ml/training_entrypoint.py`
**Tests:** `tests/unit/test_ml/test_m9_1_training_safety.py`

## Read this first

`train_universal.py` is still **not safe to run for real training.** M9.1
hardened the ways that damage data or produce silently wrong models, and it
removed every hardcoded path, but the script still selects its winning model on
the test split. That is a design defect, not a missing guard, and no amount of
guarding fixes it. Until the nested retrain described below happens, use
`--dry-run` and treat the script as a migration target.

The defects that remain are listed in full, with line references, under
[Known remaining defects](#known-remaining-defects). Read that section before
trusting any output from this script.

## What was dangerous

### Hardcoded absolute paths

The script read from `E:/EMBER2024` and wrote to `D:/MalGuard/models`. Two
problems, and the second is the one that matters:

- it did not run anywhere but the original author's machine;
- **it wrote into the production model directory.** A training run would
  overwrite `models/xgboost_v1.0.joblib` and friends, in place, with no backup
  and no confirmation. The audit checkpoint at
  `E:\MalGuard_checkpoints\m9_start_20260927_055243.zip` is the only thing that
  stands between that script and the loss of the production models.

M9.1 replaced both with `DATA_DIR` (overridable via `--data-dir` or
`MALGUARD_DATA_DIR`, defaulting to the in-repo corpus) and an output root that
defaults to `experiments/`. Production activation now requires an explicit
`--allow-production-write`.

### Silent schema drift

The script flattened whatever the extractor returned and let missing keys
default to `0.0`. A feature that stopped being extracted — renamed upstream,
dropped by a `thrember` update, missing from a new format — would be
silently encoded as a genuine zero, and the model would learn from the absence
of a signal rather than from a signal of absence. Nothing would report it.

`build_feature_row()` and `check_record_coverage()` in
`malguard/ml/training_entrypoint.py` now reject records that do not cover the
contract. The one exception is deliberate: 38 PE-structural features
(`dd_*`, `sec_*`, `vc_*`) are legitimately absent for APK and PDF, and are
recorded as available-but-optional rather than rejected.

### Recursive corpus discovery

The original glob was flat: `DATA_DIR/*_{ft}_{split}.jsonl`. The on-disk layout
is `<format>/raw/<date>_<FMT>_<split>.jsonl`, so the flat glob matches nothing
— it returned 0 files while 52 existed. The script looked like it had no data.
Discovery is now recursive and validated, and refuses to continue if it finds
no files rather than training on an empty set.

### No overwriting, no partial state

Output directories now refuse to exist already. There is no path where a run
overwrites a previous run's artifacts, and no path where a crash mid-write
leaves a half-written model that a later load treats as valid.

## Usage

```powershell
# Safe: validates schema, counts, coverage and the output path. Fits nothing.
.\.venv\Scripts\python.exe train_universal.py --dry-run

# Against a specific corpus
.\.venv\Scripts\python.exe train_universal.py --dry-run --data-dir D:\MalGuard\datasets\ember2024
```

Observed on the local corpus, exit code `0`, nothing written:

```
contract        : 1.0.0  schema_id=9e8169dd826762ec
features        : 231
train rows      : 520,000 -> 260,000 distinct
test rows       : 120,000 -> 60,000 distinct
fit / val / test: 234,000 / 26,000 / 60,000
output dir      : D:\MalGuard\experiments\legacy-universal (not written in a dry run)
```

### Flags

| Flag | Default | Effect |
|---|---|---|
| `--dry-run` | off | Validate and report. Never fits, never writes. |
| `--data-dir` | `$MALGUARD_DATA_DIR` or in-repo corpus | Input corpus root. |
| `--output-root` | `experiments/` | Where artifacts go. |
| `--run-name` | `legacy-universal` | Subdirectory of the output root. |
| `--allow-production-write` | off | Required before any write to `models/`. |
| `--legacy-infer-schema` | off | Opt in to the old inference-time feature set. |
| `--contract-version` | `1.0.0` | Feature contract to enforce. |
| `--keep-duplicate-rows` | off | Skip deduplication. **Unsafe**, documented escape hatch. |

`--legacy-infer-schema` and `--keep-duplicate-rows` exist so the old behaviour
stays reachable for comparison. Both are unsafe and neither should be used to
produce anything you intend to keep.

## Feature schema

The enforced contract has **231** features and matches all three production
sidecars exactly.

- order-sensitive schema ID: `9e8169dd826762ec`
- names-only schema ID: `d0382dd831d6348a`

`flatten_features` emits 240 keys. The 9 extra keys are unused and ignored, not
stripped in a way that could change indices. A useful sanity check: APK and PDF
cover 193 of 231 required features, and the remaining 38 are exactly the
PE-structural set.

Ordering matters, so the order-sensitive ID is the one used for enforcement.
The names-only ID is retained for compatibility with existing sidecars.

## Single source of truth

`safe_float` and `flatten_features` used to be defined in `train_universal.py`
and then copied into `malguard/ml/universal_features.py`. Two copies of a
feature contract is a drift risk with no detection: they can disagree, and
nothing notices until a model scores badly on real input.

M9.1 keeps the definitions in `malguard/ml/universal_features.py` and leaves
thin delegating wrappers in `train_universal.py`. The wrappers exist because
`tests/conftest.py` AST-extracts these two names from the training script and
treats them as the reference the shipped extractor is compared against; the
parity tests would otherwise have no reference to compare. There is now one
implementation to be wrong about, and still a test that would catch it being
wrong.

## Known remaining defects

These are unresolved. They are the reason the script stays dry-run only.

1. **Test-set model selection.** `best = max(results, key=lambda r: r["auc_roc"])`
   at `train_universal.py:491` picks the winning model by test-set AUC, and
   that same test set is then reported at line 520. Every reported test metric
   is therefore optimistically biased, because the test set influenced the
   choice. The correct fix is a nested split — select on validation, report
   once on test — which requires a retrain. It cannot be patched around without
   new training runs, which are out of scope for M9.1.
2. **Hand-built sidecars.** The script writes JSON sidecars directly
   (`train_universal.py:593`) instead of going through `ModelRegistry`.
   Recorded version is hardcoded `"1.0"` at lines 581 and 601, provenance is not
   generated, and registry metadata can disagree with the files on disk.
3. **No production-grade path.** `--allow-production-write` is a flag, not a
   safety mechanism. It exists to make the dangerous path explicit and
   auditable, not to make it acceptable.
4. **`scripts/ml/train_universal_safe.py` is a scaffold.** It performs
   validation and dry-run only. Its `--train` path reports the request rather
   than fitting a model. It is not yet a supported replacement.

## What a real retrain needs

Not M9.1, and not authorised yet. When it happens it needs: a nested
train/validation/test split with selection on validation only; models
registered through `ModelRegistry` so sidecars are generated, not hand-written;
provenance generated by `scripts/ml/stamp_provenance.py` with explicit `rows` and
`distinct_samples`; deduplication on by default; a per-format evaluation, since
the pooled six-format figures are unverifiable; and a populated PE evaluation
set, which does not exist locally.

## Verifying this yourself

```powershell
.\.venv\Scripts\python.exe -m pytest tests\unit\test_ml\test_m9_1_training_safety.py -q
.\.venv\Scripts\python.exe train_universal.py --dry-run
```

The tests cover schema enforcement, record-coverage rejection, the optional
PE-structural set, output isolation, overwrite refusal, production-write
gating, deduplication, cross-split overlap refusal, and the absence of
hardcoded legacy paths.
