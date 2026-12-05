# PE Evaluation Protocol (Sprint 5)

This is the rule set the Win32 model is measured under. It is written down
*before* the numbers exist so that the numbers cannot renegotiate it afterwards.
Where it conflicts with convenience, it wins; where it conflicts with an
existing report, the existing report is the one that gets relabelled.

The distinction the whole document turns on:

> **Selection** is allowed to look at validation data. **Reporting** is not
> allowed to look at anything else.

A threshold chosen after seeing test results is not a threshold, it is a
conclusion wearing a parameter's clothes. Every step below exists to make that
swap difficult to perform and easy to detect.

---

## 1. Scope

| In scope | Out of scope |
| --- | --- |
| The experimental Win32 candidate produced by `train_pe_experiment` | Production models under `models/` |
| The 231-feature control arm from the same run | Production activation state |
| The incumbent `xgboost_v1.0`, scored as a fixed reference | Any database migration |
| The frozen curated EMBER2024 Win32 corpus | G11 / CI / Docker work |

Nothing in this protocol writes to `models/`, changes `is_active`, or runs a
migration. `scripts/ml/stamp_win32_sidecar.py` enforces the first by refusing
to write under the models directory rather than merely defaulting away from it.

---

## 2. The data, and how it is identified

One corpus, frozen once, referenced by digest everywhere it is cited:

| Property | Value | Where recorded |
| --- | --- | --- |
| Curated digest | `85727204bf452b5ad2929d63d7a162efd0e3a2c811c72fbbefe3f24c777b0323` | `manifest.json` → `curated.digest_sha256` |
| Source digest | `ed7039b440059223eda6e564a79fba0c9c38ab9b726be9099382a3d13f3cc873` | `manifest.json` → `source.digest_sha256` |
| Rows | 1,862,117 (train 1,509,249 / test 346,553 / challenge 6,315) | `manifest.json` → `curated.rows` |
| Contract | schema 1.2.0, id `4e90a866324b0758`, 373 features | artifact payload → `schema_id` |

Both digests are `sha256(json.dumps(sorted([[name, sha256]]), separators=…))`
over the file listing, stated in the manifest as `digest_formula`, so a reader
can re-derive them rather than trust them.

`train_pe_experiment` re-derives the same digest at launch and the run logs it;
a mismatch between the log and the manifest means the bytes moved.

### 2.1 The three partitions are disjoint by identity

`cross_partition_identity` in the manifest records `train_test`,
`train_challenge` and `test_challenge`, each measured on the frozen artifact,
each **0**. The property is also asserted by
`TestCuratedDatasetIsFrozen::test_no_sample_identity_crosses_any_partition`, so
it fails loudly if a future curation run stops measuring it.

### 2.2 The split is temporal, and the seed is not an input

`temporal_split.rule = "temporal"`: the earliest 44 of 52 observed weeks are
training, the latest 8 are validation, and `max(train_weeks) <
min(validation_weeks)` is asserted rather than assumed. There is no random draw,
so reproducing the split requires no seed — which is why the seed `20261004`
reproduces the *model* while the *split* is reproducible from the data alone.

---

## 3. The measurement rule

### 3.1 Thresholds are per-artifact and validation-selected

`binary_metrics` computes metrics at a threshold it is handed.
`select_threshold` is the only function in the repository that *chooses* one,
and it takes validation data. The chosen value is written into the artifact
payload as `threshold` with `threshold_objective` alongside.

Consequences that follow mechanically:

* The evaluation script has no threshold flag. It reads `payload["threshold"]`.
* Validation and test are scored at the **same** threshold — asserted by
  `TestEvaluationProtocol::test_report_exists_and_splits_validation_from_test`.
* The incumbent records no threshold, so it is scored at `0.5` (the library
  default it shipped with) and that is labelled
  `NOT RECORDED by the artifact … assumed here`, because a threshold nobody
  chose is still a threshold.

### 3.2 Validation and test are reported apart

`evaluation.json` carries two separate headline blocks with identical
thresholds and different row counts. They are never averaged, never
cross-validated against each other, and the test block never feeds a decision
in this sprint.

### 3.3 The full metric set, every time

`precision, recall, f1, mcc, roc_auc, average_precision (PR AUC), accuracy,
fpr, fnr, specificity, balanced_accuracy, npv, brier, ece`, plus the confusion
matrix and the per-bin calibration detail.

Two additions relative to the training protocol's own metric set:

* **Brier score** — squared error of the probability, so a model that is right
  at the operating point but wildly overconfident is distinguishable from one
  that is calibrated.
* **Expected calibration error** over 10 equal-width bins, with the per-bin
  `n`, `mean_predicted`, `observed_rate` and `gap` recorded. The bin count is
  stated in the report because ECE is not comparable between reports that used
  different bins. An empty bin reports `gap: null`, not `0.0` — a zero gap in a
  region no sample occupied would read as perfect calibration.

**Undefined is `nan`, never `0.0`.** The challenge set is all-malicious, so
`specificity`, `fpr` and `mcc` are not computable there. `0.0` for specificity
would read as a perfect score on a statistic that was never measurable.

Brier and ECE live in `win32_subtype_evaluation.full_metrics` rather than in
`malguard.ml.training.binary_metrics`, because that module's stored reports are
the historical record and adding fields to it would change what an earlier
report means.

---

## 4. Subtypes: two detectors, two questions

| Population | Subtype source | Question answered |
| --- | --- | --- |
| Curated train/test | production `detect_pe_subtype`, applied at curation | "is this Win32?" (answered before any model ran) |
| Test partition, reported | `feature_subtypes` → `detect_pe_subtype` on corpus features | "what does the model do per subtype?" |
| Evaluation pool | `classify_subtype` on each raw record | same as curation, so counts reconcile |
| Challenge | `detect_pe_subtype` on corpus features | "does it survive AV evasion?" |

The pool uses the raw-record path because that is what curation used; the
buckets therefore add up to the manifest's
`eval_pool.by_detected_subtype` (win64 7,224 / unknown 2,869 / dotnet 1,966 /
`<unreadable>` 1,382). The cache rows use the feature path because the raw
records are not in the cache. Both paths call the same function on the same two
signals in the same order — `machine` and `dd_15_size` — which is the path the
routing gate uses.

**The pool is evaluation-only.** It is excluded from training by curation and
never used to select a model, a feature set, a hyperparameter or a threshold.
Metrics on it describe *coverage*, not capability: the model does not claim
those subtypes and `can_score()` returns `False` for each.

---

## 5. Challenge: reported twice

`evaluation.json → challenge` holds both:

* `all_formats_unfiltered` — the honest headline for "what happens to a PE
  upload from this set today", mixing a supported population with unsupported
  ones;
* `detected_win32_only` — the figure that speaks to the capability, with
  `rows_detected_win32` recorded beside `rows_total` so the reader can see how
  much was excluded and why.

Reporting only the filtered number would let a model look better by discarding
the hard cases. Reporting only the unfiltered number would attribute other
subtypes' failures to this model. Both are printed, with the note attached.

---

## 6. The three-model comparison is on identical samples

| Arm | Columns | Threshold | Source of threshold |
| --- | --- | --- | --- |
| Candidate (extended 1.2.0) | 373, gathered by name | from payload | validation-selected |
| Control (v1.0 baseline) | 231, gathered by name | from payload | validation-selected |
| Incumbent `xgboost_v1.0` | 231, gathered by name | `0.5` | not recorded; assumed |

All three are scored through one index (`bundle.test`) of one corpus, so
"identical samples" is structural rather than hoped for. It is still *proven*:
`identity_digest()` hashes the row identities **in stored order** along with
their dtype and shape, and the digest is written into the report. Hashing in
order matters — the same samples in a different order describe different
(sample, prediction) pairs, and every metric would then attribute scores to the
wrong files.

Columns are gathered by name, never position, so a 231-feature model and a
373-feature model read the same corpus without either being reordered to match
the other. A declared name that is absent is a hard refusal before scoring:
substituting a same-dtype column still produces plausible-looking numbers, and
there is no error to catch afterwards.

**No winner is declared.** The comparison exists to state where each arm
stands, not to promote one.

---

## 7. Reproducibility

Two runs, same seed (`20261004`), same corpus digest, same split. What must
match between them and what legitimately may not:

| Must match | May differ |
| --- | --- |
| Corpus digest, split assignment, row counts | Wall-clock timestamps |
| Feature list and schema id | `trained_at` |
| Threshold and `threshold_objective` | Log ordering of progress lines |
| Metric values to reported precision | — |

Anything else differing is a determinism defect, not noise, and is reported as
one rather than averaged away.

---

## 8. Capability declaration

The sidecar written by `scripts/ml/stamp_win32_sidecar.py` declares, explicitly
and at the root:

```json
{
  "supported_format": "pe",
  "trained_subtypes": ["win32"],
  "supported_pe_subtypes": ["win32"],
  "target_analyzer": "pe",
  "is_active": false,
  "activation": { "eligible": false, "auto_activate": false, "reason": "…" }
}
```

Three fields say the same thing on purpose:

* `supported_format` and `trained_subtypes` are the Sprint 5 contract, written
  literally so they can be read without reconstruction;
* `supported_pe_subtypes` is the key `ModelCapability.from_sidecar` actually
  reads — omitting it would produce a sidecar that looks complete and reads
  back as "declares nothing";
* `target_analyzer` is what `ModelCapability` derives `supported_format` from.
  `verify()` checks all three agree, because a sidecar saying `"pe"` in one
  place and something else in the other would have the routing gate reading the
  other one while the file looked correct.

`provenance.evaluation_subtypes` records the subtypes whose numbers back the
*capability claim* (`["win32"]`). The pool's subtypes are recorded separately as
`provenance.coverage_measured_subtypes` — folding them in would let "measured on
Win64" read as "validated for Win64", which is the historical conflation this
sidecar exists to prevent.

`ModelCapability.from_sidecar` now reads `evaluation_subtypes`; without that it
returned `()` unconditionally, so every sidecar read back reported all of its
supported subtypes as unevaluated — a reader defect that looks exactly like a
model claiming more than it measured.

---

## 9. Routing: verified, not activated

`malguard.ml.pe_routing` resolves on the detected subtype and the capability
record, with four outcomes (`PREDICT`, `UNSUPPORTED_SUBTYPE`,
`INCONCLUSIVE_SUBTYPE`, `NO_PE_CAPABILITY`). Sprint 5 verifies that:

* a Win32 file routes to the candidate;
* a Win64 or .NET file is refused by a Win32-only model, and the refusal
  *names* the model's scope rather than silently abstaining;
* a malformed file yields `INCONCLUSIVE_SUBTYPE`, which is not a coverage gap
  and must not be answered by collecting training data;
* the three production models still yield `NO_PE_CAPABILITY` — a new model
  appearing in the tree must not make the router start answering for the old
  ones;
* the subtype comes from the detector, so a caller cannot obtain `PREDICT` for
  a Win64 file by asserting it is Win32.

`route_pe` is pure: it returns a decision and never mutates state. Nothing in
this sprint activates anything.

---

## 10. What this protocol forbids

1. Training on, or selecting against, the challenge set.
2. Mixing non-PE challenge samples into PE metrics without saying so — the
   filtered and unfiltered figures are both reported.
3. Choosing a model, feature subset, hyperparameter or threshold from test or
   pool numbers.
4. Reporting a metric that was not computable as `0.0`.
5. Claiming "no near-duplicates" without a stated measurement, a threshold, a
   coverage figure and a chance baseline.
6. Writing an experimental artifact into `models/`, or setting `is_active`.
7. Declaring a winner between the three arms.

---

## 11. Reproducing this

```powershell
# 1. Freeze the corpus and record digests (already run; re-running is idempotent)
.venv\Scripts\python.exe -X utf8 -m scripts.ml.curate_win32_dataset --strict

# 2. Near-duplicate audit; exits 0 only when checks.ok
.venv\Scripts\python.exe -X utf8 -m scripts.ml.near_duplicate_audit

# 3. Train both baselines in one run (--control-v1 adds the 231-feature arm)
.venv\Scripts\python.exe -X utf8 -m scripts.ml.train_pe_experiment `
  --run-name exp-004-win32-model `
  --dataset-name "EMBER2024 Win32 (PE)" `
  --raw-dir "E:\MalGuard\datasets\ember2024\pe_win32_curated\raw" `
  --output-root "D:\MalGuard\experiments" `
  --schema-id 4e90a866324b0758 --seed 20261004 `
  --validation-fraction 0.15 --split-strategy temporal --control-v1

# 4. Evaluate: headline, per-subtype, challenge, three-model comparison
.venv\Scripts\python.exe -X utf8 -m scripts.ml.win32_subtype_evaluation `
  --cache experiments\exp-004-win32-model\cache `
  --candidate experiments\exp-004-win32-model\exp-004-win32-model.joblib `
  --control  experiments\exp-004-win32-model\exp-004-win32-model-control-v100.joblib `
  --incumbent models\xgboost_v1.0.json `
  --eval-pool E:\MalGuard\datasets\ember2024\pe_win32_curated\eval_pool\raw `
  --json experiments\exp-004-win32-model\evaluation.json

# 5. Declare capability; refuses to write under models/
.venv\Scripts\python.exe -X utf8 -m scripts.ml.stamp_win32_sidecar `
  --experiment experiments\exp-004-win32-model

# 6. The contract, as tests
.venv\Scripts\python.exe -X utf8 -m pytest tests\unit\test_ml\test_pe_sprint5.py -q
```

---

## See also

* `docs/ml/PE_SPRINT_5_REPORT.md` — the run, its numbers, and its verdict
* `docs/ml/WIN32_MODEL_EVALUATION.md` — the measurements themselves
* `docs/ml/WIN32_MODEL_ACTIVATION_PLAN.md` — what activation would require
* `docs/ml/WIN32_TRAINING_READINESS.md` — the curation decision this rests on
* `docs/ml/PE_SPRINT_4_REPORT.md` — the corpus-suitability evidence
