# Training Protocol

**Milestone:** M12.1 · **Date:** 2026-10-03
**Code:** `malguard/ml/training/{preparation,selection,binary_metrics,comparison,experiment}.py`, `scripts/ml/train_pe_experiment.py`

---

## 1. One command

```bash
python -m scripts.ml.train_pe_experiment \
  --run-name exp-001-dotnet-pe \
  --raw-dir D:\MalGuard\datasets\ember2024\pe\raw \
  --output-root D:\MalGuard\experiments \
  --schema-id b8ea3cc711f85c2b \
  --seed 20261003 \
  --control-v1
```

That runs, in order and with nothing skipped:

```
discovery → validity audit → de-duplication → feature extraction
  → split generation → candidate fitting → validation-based selection
  → threshold selection on validation → single final test read
  → artifact + provenance + selection ledger
```

**Elapsed: 302.5 s** on 12 logical CPUs, of which 169.3 s is fitting (5
candidates) and ~100 s is the v1.0.0 control. Preparation is cached; the second
run of the same command against the same corpus took 133 s to rebuild the cache
read and 169 s to refit.

### 1.1 Why every input is a required flag

`--raw-dir`, `--output-root`, `--schema-id` and `--seed` are all **required**.
There is no default for the dataset, the schema, the output location or the seed.
A training run whose inputs were inferred is a run whose provenance cannot be
reconstructed, and a run that reuses "whatever contract happens to be loaded"
cannot tell you which contract it used.

`--schema-id` is a `choices={...}` enum with one member, so a typo is a usage
error rather than a schema mismatch discovered 11 minutes later after five models
have been fitted.

### 1.2 What this command will not do

- **There is no flag that writes to the production model directory.** Not a hidden
  one, not an env var. `--output-root` is checked against
  `PRODUCTION_MODEL_DIR` and refused if it contains it.
- **There is no flag that activates a model.** Activation is a separate registry
  call made by a person, after reading the metrics.
- Output lands in `experiments/<run-name>/`, and the run records
  `production_model_dir_written` and `model_activated` in its own metrics.

This is asserted rather than asserted-about:

```python
def wrote_production_model_dir(path: Path) -> bool:
    """Whether ``path`` resolves inside the production model directory.

    Derived from the resolved path, not hardcoded ``False``. A check that
    returns a literal can only ever document an intention; this one would
    report ``True`` if a future refactor ever did hit the directory.
    """
```

Tested both ways: `wrote_production_model_dir(Path("experiments/r/x.joblib"))`
is `False`, and the run's own metrics agree.

### 1.3 What is recorded

Every run writes `metrics.json` and `provenance.json` containing: run name,
dataset name and **source URL**, **dataset digest**, source file count,
schema id and version, **seed**, validation fraction, objective, label mapping,
all five candidates with their parameters and fit times, the winner, the
threshold and how it was chosen, per-split confusion matrices and metrics, the
**artifact SHA-256**, the full `SelectionLedger`, and the environment
(Python, platform, machine, processor, and pinned versions of numpy,
scikit-learn, xgboost, lightgbm, joblib).

## 2. The methodology defect this protocol exists to fix

### 2.1 What was wrong

The requirement is: **TRAIN → fit, VALIDATION → select, TEST → look once.**

The failure mode is not a bug that raises. It is a number that is quietly
optimistic, published as a headline. There is no exception to catch, because
every individual step — reading the test split, scoring a candidate, picking the
best one — is correct on its own. The defect is in the *ordering*, and it only
shows up in the gap between the reported validation figure and the reported test
figure.

The specific way it happens: you evaluate five candidates, pick the best by test
AUC, then report that model's test AUC as its held-out score. The reported value
is the **maximum of five noisy measurements**, so it is biased upward by roughly
the maximum of the noise rather than by the noise itself. With 59,953 rows the
per-model AUC standard error is ~0.0006, and the max of 5 draws from that spread
sits ~0.0008 above the mean — a quiet, unreproducible, upward-only gap.

### 2.2 Structural enforcement, not convention

`SelectionLedger` + `SplitBundle` in `malguard/ml/training/selection.py`. The
guarantee is enforced by the data structure, not by a review checklist.

```python
bundle.rows("train")          # -> indices
bundle.rows("validation")     # -> indices
bundle.rows("challenge")      # -> indices
bundle.rows("test")           # -> raises
bundle.test_rows(purpose=TestPurpose.FINAL_EVALUATION)   # -> indices, logged
```

- `test` is a field on `SplitBundle` but is **not reachable via `rows()`**. The
  single path to test rows demands a `TestPurpose` and writes to the ledger.
- `SELECTION_PURPOSES` lists the **illegal** purposes
  (`model_selection`, `hyperparameter_tuning`, `feature_selection`,
  `threshold_selection`, `early_stopping`, `calibration`, `ensemble_weighting`),
  not the legal ones. A purpose added later is refused by default rather than
  accidentally permitted.
- A selection purpose against the test split raises `TestSetContaminationError`
  **before** the entry is written, so a refused access leaves no trace.
- Generalised accessor is `guarded_rows(split, purpose=, decision=)`;
  `test_rows()` is a thin alias. The generalisation exists because recording
  `split="test"` for a challenge-set read made the ledger claim a test access
  that never happened.
- End of run: `assert_test_untouched(ledger)` also rejects entries whose
  *decision* is a selection purpose. The `purpose` is caller-declared, so a
  caller that reached around the guard would simply declare a lawful purpose for
  an unlawful decision. `SelectionLedger` is also constructed from a list and
  round-tripped through `to_dict`/`from_dict`, so a contaminated ledger can
  arrive from a saved provenance file — and `assert_test_untouched` rejects it on
  sight rather than trusting that it was written honestly.

### 2.3 The recorded ledger for this run

11 entries. The whole protocol is visible in them:

```
feature_selection      train       373 features supplied explicitly by the caller
deduplication          train       326268 of 646315 rows retained before splitting
model_selection        validation  scored candidate xgboost_d6_lr03
model_selection        validation  scored candidate xgboost_d3_lr10
model_selection        validation  scored candidate xgboost_d10_lr05
model_selection        validation  scored candidate lightgbm_default
model_selection        validation  scored candidate logistic_regression_baseline
model_selection        validation  selected 'lightgbm_default' (val AUC 0.998765)
threshold_selection    validation  0.545357 by youden_j from 999 candidates
final_evaluation       test        single read at the already-chosen threshold
challenge_probe        challenge   AV-evasive set, all malicious
```

`test_access_count: 1`. The validation/test gap — AUC 0.99877 → 0.99735, FPR
0.01615 → 0.02768 — is **the expected shape of an honest held-out measurement**,
and it is the clearest available evidence that the test split was not consulted
during selection. A contaminated run reports a gap far smaller than this, because
it selected on the very rows it then reports.

## 3. Split construction

```
TRAIN + VALIDATION   EMBER2024 train weeks 1-52, de-duplicated  -> 260,000
  TRAIN              minus a stratified 15% slice                -> 221,000
  VALIDATION         the 15% slice                               ->  39,000
TEST                 EMBER2024 test weeks 53-64, whole          ->  59,953
CHALLENGE            EMBER2024 AV-evasive set, all malicious     ->   6,315
```

Two decisions, each with a reason:

**Validation is carved out of TRAIN only.** The test weeks stay whole. This costs
a realistic validation set — validation does not exercise the forward-in-time
shift the test set does, which is why the validation figures are optimistic
relative to the test figures — and buys a test metric that is a genuine
forward-in-time measurement. That trade is the right way round for a detector:
the number you report must be the one measured forward in time, and the number
you tune on only has to be stable.

**The EMBER test weeks are never repartitioned.** Re-splitting them would let
validation absorb part of the forward-in-time shift and the reported test figure
would stop meaning "later data".

The carve-out is stratified, so validation is 19,500 / 19,500. The imbalance is
small — 30,000 / 29,953 on test — and no resampling is applied, because a
resampled split would make the reported confusion matrix a statement about the
resampler rather than about the model.

`split.fingerprint()` = `9a415e762b2e4a96cf381d385963aa00`, a digest over the
exact index arrays of all four partitions. Both the v1.1.0 and v1.0.0 runs
recorded the same fingerprint, which is what makes their comparison *paired*.

## 4. De-duplication before splitting

Full details in `CORE_DATASET_EXPANSION.md` §5. The protocol rule:

> De-duplication runs on the TRAIN partition **before** it is split.

646,315 physical rows → **326,268 distinct samples**, keyed on the record's own
`sha256` (the hash of the *file*, not of the feature payload). 320,047 rows
removed, 49.5%.

Cross-split duplicate samples after de-duplication: **0**.

That zero is only a meaningful claim because of the ordering. With duplicates
intact, a random split places both copies of most samples on opposite sides of
the train/validation boundary — the measured figure in that configuration is a
large number, not a small one. De-duplicating *after* splitting would remove the
duplicate but leave the validation split optimistically populated by rows the
model was fitted on, which is the same defect in a harder-to-see form.

Label-conflict groups are **counted, listed and dropped** — never resolved by
majority vote, which would invent a label the corpus does not contain. This run
had **0** conflicts, so the policy never fired; it is implemented and tested
regardless.

## 5. Undefined metrics report `nan`, not `0.0`

The challenge set is 6,315 files that survived roughly 70 antivirus products.
Every row is malicious. Its confusion matrix therefore has **TN = 0**, and:

- **ROC AUC** — undefined. Ranking one class against nothing has no answer.
- **MCC** — undefined. The TN column it normalises by is zero.
- **Precision** — **1.0 by construction**, because there are no negatives to be
  falsely flagged. It is reported with an `interpretation` field saying so, and
  reading it as a quality figure would be a straightforward error.
- **FNR** — the only meaningful number.

`_matthews()` returns `nan` when the denominator is zero. Returning `0.0` would
place a challenge-set row in the same column as a classifier that got every
single sample wrong, and both would be read as a measured value.

A related honesty rule, applied to model comparison: `wrote_production_model_dir`
was originally a hardcoded `False` and is now derived from the resolved path;
`MCC` was originally `0.0`-on-undefined and is now `nan`; `delong_auc` was
returning `p=None` for every input (see §7). Each was a place where the code
reported a value it had not measured.

## 6. Threshold selection

**Youden's J on validation, in one dedicated function, applied unchanged to test.**

```
threshold 0.5453574852038652
objective youden_j, selected_on validation
objective value 0.969795, from 999 candidates
```

Why not the default 0.5: a malware detector's threshold is a real operating
decision, not a library default. 0.5 is "miss everything" for one population and
"quarantine the whole disk" for another, and where it lands depends on how the
base rate in the deployment population compares to the base rate in the corpus.
Here the corpus is ~50/50 by construction; a real fleet is not. Choosing the
threshold on validation makes the operating point an explicit, recorded decision
with a stated objective, instead of an accident of library defaults.

999 candidates over the validation score distribution. The threshold is chosen
once, from validation, and the test read applies it unchanged — no re-fitting of
the threshold on test.

`select_threshold` is a separate function rather than a flag on the metrics
routine, so "did anything consult test while computing a threshold" is a question
about a call graph rather than a question about a code review.

## 7. The DeLong fix

`delong_auc` had been **silently returning `p=None` for every input**, not just
for near-identical models. The recorded `feature_set_comparison.json` from the
first full run contained `p: null, reason: "covariance matrix is singular"` and
that was accepted as a legitimate finding.

Two separate defects:

**(a) The covariance was an outer product.**

```python
S = [[s10_a**2, s10_a * s10_b],
     [s10_a * s10_b, s10_b**2]] / m
```

Rank 1 **by construction**. Its determinant is identically zero, so the
singular-matrix guard fired for every possible input. The guard was working
correctly; the matrix was wrong.

**(b) `_placement_values` returned a scalar.**

It called `.sum()` instead of returning per-sample values, so the structural
components `V10`/`V01` were reduced to one number each and the per-sample
covariance could not be formed.

Rewritten as Hanley & McNeil:

```
V10_j = (pooled_midrank_j - within_class_midrank_j) / n
V01_i = 1 - (pooled_midrank_i - within_class_midrank_i) / m
Var   = S11 - 2*S12 + S22          # true cross-model covariance
```

The **within-class midrank subtraction** is the part that makes it tie-correct.
The textbook shortcut `(pooled_midrank - position)/n` is wrong per-sample under
ties — tied samples share a pooled midrank but keep consecutive positions — while
its *mean* stays exactly the AUC. So a mean-only check cannot detect this class of
bug, and AUC was correct throughout while the p-values were not.

Verified against brute-force pairwise counts on continuous, heavily-tied,
all-tied and 5-positive inputs: max abs error **6.9e-18** (`V10`), **1.1e-16**
(`V01`); p-value matched an independent computation to 1e-10. The regression tests
assert the per-sample brute-force count, not the mean.

The lesson is recorded rather than just fixed: **a `None` result was read as a
result.** A test that reported a refusal would have been as informative as one
that reported a number. `delong_auc` now always returns a `comparability_reason`
explaining *why* a p-value is absent, and the caller prints it.

## 8. Caching, and the two bugs it hid

Feature extraction over 646,315 records is the slow part, so rows are cached as
`.npy` / raw float64 blobs under `experiments/<run>/cache/`. Two defects were
found in the cache key, both of the same kind — a key that was too permissive, so
a cache built for one thing satisfied a request for another.

**`max_rows_per_source` was not in the cache key.** The 25,600-row smoke cache
would have silently satisfied the 646,315-row full run. A run reporting "221,000
training rows" from a cache holding 25,600 is the kind of result that passes
review. Now in the key payload, in the metadata, and in the reuse check, which
emits `cache is stale (schema/dtype/limit mismatch) -> rebuilding`.

**The dtype was not in the cache key.** Now derived (`f64`/`f32`) as the file
extension.

A third, smaller one: `matrix()` did a no-op column gather when the feature set
was already the whole contract, costing a **776 MB** copy per split on the full
run. Now short-circuits.

## 9. Smoke mode and resource requirements

```bash
python -m scripts.ml.train_pe_experiment \
  --run-name smoke-dotnet \
  --raw-dir D:\MalGuard\datasets\ember2024\pe\raw \
  --output-root D:\MalGuard\experiments \
  --schema-id b8ea3cc711f85c2b \
  --seed 20260903 --smoke --control-v1
```

25,600 rows max per source file, 2-candidate grid, `--control-v1` on.
**28.4 s end to end**, splits 8,840 / 1,560 / 2,398 / 5,729, fingerprint
`9ac2bf01ad7185be959a82398e5f7c86`.

Its metrics are **not a result** and the output says so. It exists to prove the
pipeline runs, and it is what CI would run.

### Full-training resources

| | |
| --- | --- |
| Host used | Windows 11, 12 logical CPUs, 15.8 GB RAM (10.6 GB free), D: 83.2 GB free |
| Python | 3.12.0; numpy 2.4.6, scikit-learn 1.9.0, xgboost 3.3.0, lightgbm 4.7.0 |
| Corpus on disk | 5.32 GB (128 JSONL files) |
| Feature cache | ~1.84 GB float64 (326,268 × 373) |
| Peak RAM | fits in ~10 GB with the float64 cache; `matrix()` short-circuit saves 776 MB/split |
| Wall clock | 302.5 s total, 169.3 s fitting |
| Peak disk | ~7.2 GB with corpus + cache |

Scaling note for a Win64 run (8.2 GB corpus, ~2.4 M samples): the float64 cache
would be ~7 GB and peak RAM would exceed this host's free memory. Either a
larger host or a memmap-backed matrix is required. That is the cost of the
`float64` decision in `CORE_FEATURE_ENGINEERING.md` §5.1, stated so it is not a
surprise.

## 10. A reproducibility caveat that must not be misreported

**The artifact SHA-256 is not reproducible across runs at a fixed seed.**

Three repeat smoke runs produced `7545d316…`, `d20ba1e5…`, `3e8befa2…`. The
corpus digest, schema id, split fingerprint, threshold and metrics are all
identical; only the serialized weights differ. The likely cause is
multi-threaded histogram accumulation in XGBoost, where floating-point addition
is not associative and thread completion order varies.

Therefore: **only the committed artifact's hash is a claim.** A second run's hash
is not a reproducibility check, and presenting one as such would be a false
verification. What *is* reproducible and is checked: dataset digest, schema id,
names digest, split fingerprint, threshold, and every metric.

The two experiments in `TRAINING_EXPERIMENT_001.md` are internally consistent —
same command, same protocol — and the v1.1.0 / v1.0.0 comparison is *paired* on
identical rows with an identical fingerprint, which is what makes it valid
regardless of serialisation noise.

## 11. Known limitations of this protocol

- **Validation is not forward-in-time.** It comes from the train weeks. The
  validation figures are therefore optimistic relative to test by roughly
  0.0014 AUC, and hyperparameter choices made on validation were made under a
  milder distribution shift than the model will face. This is a deliberate trade
  (§3), not an oversight.
- **One split, one seed.** No repeated stratified splits, no seed-averaged
  metric. The validation-vs-test gap is reported once, not as a distribution, so
  its sampling uncertainty is not quantified. The 59,953-row test set gives an
  AUC standard error of ~0.0006; differences smaller than ~0.0012 between two
  models should not be read as real, which is why §7 of
  `TRAINING_EXPERIMENT_001.md` uses a **paired** test on identical rows rather
  than comparing two independent numbers.
- **The candidate grid is 5 models**, not a search. It covers three boosting
  configurations and one linear baseline. It was not tuned, because tuning the
  grid on validation and then reporting test is the same defect one level up.
- **No calibration.** Raw probabilities are not calibrated, and the threshold
  assumes they are ordered. Calibration on validation would be legitimate and is
  not implemented.
- **No cross-validation.** A single train/validation carve-out; variance across
  splits is not estimated.
- **The ledger records intent.** It proves what was *logged*, and the code paths
  make bypassing it require reaching past `SplitBundle`. It does not instrument
  NumPy.

## 12. See also

- `CORE_DATASET_EXPANSION.md` — the corpus, its audit, its leakage traps
- `CORE_FEATURE_ENGINEERING.md` — the 373-feature contract and its defects fixed
- `TRAINING_EXPERIMENT_001.md` — the run, its results, and its comparison