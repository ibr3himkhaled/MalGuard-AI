# APK Model Expansion: Experimental `apk_candidate v0.1.0`

**Status:** experimental, `is_active: false` — production APK serving is untouched.
**Machine record:** `experiments/apk_model_expansion.json`
**Artifact:** `experiments/exp-007-apk-model/exp-007-apk-model.joblib`
**Sidecar:** `experiments/exp-007-apk-model/apk_candidate.sidecar.json`
**Entry point:** `scripts/ml/train_apk_candidate.py`
**Tests:** `tests/unit/test_ml/test_apk_model_expansion.py` (10 focused tests)
**Run date:** 2026-10-06 · **Seed:** `20261006`

# CANDIDATE PROMISING — KEEP EXPERIMENTAL

---

## 1. Executive Summary

This sprint trained one experimental APK-only candidate on the entire local APK
corpus, evaluated it **once** on a held-out test set, and compared it against the
currently active APK model **on the identical rows**. It did not activate
anything, did not change routing, and did not touch PE, Win32, Win64 or .NET work.

The comparison is unusually clean, because the incumbent's own published APK
metrics were **reproduced to an absolute difference of 0.0 on all six reported
metrics** while scoring this run's de-duplicated test rows. That is the proof
that both models were measured on the same population, so every delta below is a
model difference and not a population difference.

| Metric (held-out test, n = 48,000) | `apk_candidate v0.1.0` | `xgboost_v1.0` (incumbent) | Δ (candidate − incumbent) | Favourable |
|---|---:|---:|---:|:--:|
| ROC AUC | **0.970894** | 0.953297 | +0.017597 | yes |
| MCC | **0.822946** | 0.757971 | +0.064976 | yes |
| F1 | **0.908472** | 0.876954 | +0.031518 | yes |
| Precision | **0.933873** | 0.890612 | +0.043261 | yes |
| Recall | **0.884417** | 0.863708 | +0.020708 | yes |
| False positive rate | **0.062625** | 0.106083 | −0.043458 | yes |
| False negative rate | **0.115583** | 0.136292 | −0.020708 | yes |
| Accuracy | **0.910896** | 0.878813 | +0.032083 | yes |

All eight metrics move in the favourable direction. The ROC AUC difference is
statistically significant by a paired DeLong test on the same 48,000 rows:
**p ≈ 1.09 × 10⁻²⁰⁰**, 95 % CI **[0.01646, 0.01874]**.

The candidate is nonetheless **not activated**. No registry entry, routing rule
or production threshold was changed (Section 14), and Section 15 lists what this
result does not establish before activation could even be considered.

---

## 2. The Current APK Model, and What This Sprint Was Meant to Change

| Property | `models/xgboost_v1.0` |
|---|---|
| Target analyzer | `universal` (pooled formats, not APK-specific) |
| Feature contract | 231 names, schema `d0382dd831d6348a` |
| Active | `is_active: true` |
| Recorded APK test AUC / MCC | 0.953297 / 0.757971 |
| Recorded threshold | 0.5, `threshold_source: library_default` |

Two defects are already recorded in the incumbent's own sidecar and are quoted
here rather than re-litigated:

* **Test-set model selection.** The shipped winner was chosen by maximum AUC *on
  the test set*, so every `test_*` number in `models/xgboost_v1.0.json` is the
  maximum of several optimistic estimates rather than a held-out score.
* **Threshold never chosen.** 0.5 is the library default, not a decision made on
  held-out data.

The framing for this sprint follows from that. The incumbent is a *universal*
model trained jointly across formats; the question here is whether a model
**trained only on APK**, with selection and thresholding confined to
validation, improves the APK numbers under a protocol that never lets the test
set influence a decision. The APK data is unchanged — what changed is the
training objective (APK-only), the volume of APK rows actually used for that
objective, and the honesty of the selection protocol.

---

## 3. Dataset Selection

Only local data was considered. The search was:

| Candidate | State | Decision |
|---|---|---|
| `datasets/ember2024/apk` | 70 files, 8,827,322,029 bytes, manifest row_count 512,000 | **selected** |
| `datasets/drebin` | directory exists, contains no files | rejected: empty |
| `datasets/cic_maldroid` | directory exists, contains no files | rejected: empty |
| `datasets/ember` | manifest records `files: 0`, `state: missing` | rejected: empty |
| `datasets/ember2024/pe*` | PE corpora | rejected: wrong format, out of scope |
| E: drive (`E:\MalGuard\datasets`) | `pe_win32_*` directories only | rejected: no APK data |

Nothing was downloaded.

* **Name / source:** EMBER2024 APK — `https://huggingface.co/datasets/joyce8/EMBER2024`
* **Dataset digest (this run):** `2cfc3f7e02de36e2a0c322f9ed6e650a116462e505f275200d855eb19ca50a0a`
* **Source files:** 64 weekly JSONL files (52 `*_APK_train.jsonl`, 12 `*_APK_test.jsonl`)
* **Manifest identity:** `datasets/MANIFEST.json` → `ember2024_apk`, `state: validated`,
  `sha256 b74d8cff2a01bd9f95d629a141aab029cbb8f6a69005efbfcaefa92a1ee24d53`,
  row_count 512,000, positives 256,000, label column `label`
* **License:** Apache-2.0 as recorded for `joyce8/EMBER2024` in
  `docs/ml/PE_SUBTYPE_COVERAGE.md` (read from the Hub card, not assumed). The
  local dataset manifest carries no license field; this is stated rather than
  papered over.
* **Label source:** EMBER2024's own binary `label`, carried verbatim. No label
  was created, edited, imputed or inferred by this sprint.

The `flat/` memmaps (`X_train.dat`, `y_train.dat`, …) were **not** used: they are
2,568-dim *thrember* vectors, a different feature space from the production
231-feature contract. Section 8 explains what was used instead.

---

## 4. Dataset Quality Check (FAST)

Every figure below is measured from the source rows, not inferred from the
manifest. Source: `dataset_quality` in `experiments/apk_model_expansion.json`.

| Check | Result |
|---|---|
| Total physical rows | **512,000** |
| Distinct sample identities (`sha256`) | **256,000** |
| Exact duplicate rows | **256,000** |
| Duplicate groups / largest group | 256,000 / **2** |
| Multiplicity histogram | `{"2": 256000}` — every sample appears exactly twice, no more, no fewer |
| Benign (raw) | 256,000 |
| Malicious (raw) | 256,000 |
| Class ratio (raw) | **1.0** |
| Benign (after dedup) | 128,000 |
| Malicious (after dedup) | 128,000 |
| Class ratio (after dedup) | **1.0**; malicious share 0.500000 |
| Invalid / unparseable records | **0** (rate 0.0) |
| Missing labels | **0** |
| Label conflicts (same identity, different label) | **0 groups / 0 rows** |
| Cross-split duplicates (identity in both train and test) | **0** |
| `non_finite_cells` | 0 |
| `required_key_violations` | 0 |

**Timestamps.** The per-record field `first_submission_date` is present on all
**512,000 / 512,000** rows (0 missing): range **2023-09-24 → 2024-12-14**
(unix 1695513933 → 1734220632). The weekly filenames independently give 64
collection weeks, first week start 2023-09-24, last week start 2024-12-08. The
two readings agree, which is why a temporal split is justified by the data
rather than by convenience.

**Reading.** The corpus is healthy *and* uniformly duplicated: the duplication
is a property of the corpus, not of a subset, and it is exactly 2×. Because the
ratio is 1.0 before and after deduplication, de-duplication does not change the
class balance — it changes only the effective sample size, which is the number
any confidence interval should be built on.

---

## 5. Deduplication, Identity, and Label Conflicts

* **Method:** `malguard.ml.training.preparation.deduplicate`, one row per
  `sample_sha256`.
* **Identity convention:** the file hash of the sample (`sha256`), i.e. the
  **same identity convention the project already uses**. No second definition of
  identity was introduced.
* **Order:** de-duplication ran **before** any split, so which partition a row
  lands in cannot be influenced by duplicates of that row elsewhere.
* **Label-conflict policy:** a group whose members disagree on the label is
  excluded **entirely** — never majority-voted, never resolved by first-writer
  wins. Zero such groups exist in this corpus, so the policy is stated even
  though it removed nothing.

Row accounting, and it **closes exactly**:

```
512,000 (before)
  = 256,000 (kept) + 256,000 (duplicates removed)
  + 0 (label-conflict rows) + 0 (invalid rows)
```

The identity is enforced in code (`reconcile_rows`), not asserted in prose: the
run aborts rather than publish a dedup figure that does not close. This is the
direct counterpoint to the previously recorded M9-LEAK-001 duplication defect —
the finding is now reported as a measured, checked number instead of being
absorbed silently.

**Exclusions:** 0 rows excluded for label conflict, 0 rows excluded as invalid.
No sample was dropped for any other reason.

---

## 6. Leakage-Safe Split

**Strategy: temporal** — the dataset has reliable per-record timestamps, so the
preferred strategy was available and used. No random stratified fallback was
needed.

| Split | Rows | Positives | Negatives | Weeks |
|---|---:|---:|---:|---|
| Train | 176,000 | 88,000 | 88,000 | 44 weeks, 2023-09-24 → 2024-07-21 |
| Validation | 32,000 | 16,000 | 16,000 | 8 weeks, 2024-07-28 → 2024-09-15 |
| **Test (held out)** | **48,000** | **24,000** | **24,000** | 12 weeks, 2024-09-22 → 2024-12-14 |

* The test set is the **official EMBER2024 APK test split**: 12 weekly files
  that are later in time than every train week. It is never repartitioned.
* Validation is a **week-granular time cut** out of the train partition
  (`make_temporal_split`), earliest `1 − 0.15` of weeks → train, latest →
  validation. Realised validation row fraction: 0.15385 (requested 0.15).
* `assert_temporal_ordering` passed: max training week (739088 = 2024-07-21) is
  strictly earlier than min validation week (739095 = 2024-07-28).
* Week granularity, not a date inside a week: samples submitted in the same
  collection week share scanning infrastructure, packers and campaigns, so
  splitting inside a week would reintroduce the leakage the temporal design
  exists to prevent.
* Split is a **pure function of the week ids** — `make_temporal_split` consumes
  no randomness, so the `seed` does not affect it.

**Was the test set ever used for selection or threshold tuning? No.** The
selection ledger records exactly **one** access to the test split:

```
final_evaluation / split=test / purpose=final_evaluation
  "single read of the held-out APK test weeks for the selected candidate and
   the incumbent on the identical rows; no parameter, feature or threshold
   was selected here"
```

Everything else in the ledger is on `split=validation` (three candidates scored,
winner selected, threshold selected) or `split=train` (deduplication). The
structurally enforced guard was exercised in tests: recording a selection
decision against `split="test"`, or requesting test rows with a selecting
purpose, raises `TestSetContaminationError`.

**Obvious-leakage checks:** cross-split duplicate identities = **0**; duplicate
groups removed before splitting = 256,000; temporal ordering asserted; held-out
test untouched flag = `true`; test access count = 1.

---

## 7. Reproducibility and Dataset Identity

| Item | Value |
|---|---|
| Experiment ID | `apk-model-expansion-v0.1.0` |
| Dataset digest | `2cfc3f7e02de36e2a0c322f9ed6e650a116462e505f275200d855eb19ca50a0a` |
| Split fingerprint | `d60b00b2d670f8adba01752f3d485551` |
| De-duplication method | one row per `sample_sha256` (existing project convention) |
| Split strategy | `temporal` |
| Seed | `20261006` |
| Feature schema | `9e8169dd826762ec` v1.0.0, 231 features |
| Trained at | `2026-10-06T11:18:48.548076+00:00` |
| Artifact file SHA-256 | `5a3ab3c264ac8a54963e4ab86c3a7def254c80c5f17c5085e2ecd760c93efb30` |
| **Artifact model SHA-256** | `99c1c42158664de31f1afa9f889306ea42f755fc26d6edf4f6f54a351e4323a5` |
| Software | Python 3.12.0, numpy 2.4.6, scikit-learn 1.9.0, xgboost 3.3.0, lightgbm 4.7.0 |

**Determinism was demonstrated, not assumed.** The full pipeline was executed
twice from a cold cache and then a warm cache. The two runs produced
`artifact_model_sha256 = 99c1c421…323a5` **both times**, while the artifact file
digest differed — because the file digest embeds the wall-clock `trained_at` and
the model digest deliberately excludes it. Same data, same seed, same estimator
state, same digest: only the clock moved. This is exactly the distinction
`model_payload_digest` was written to make, and it now holds for the APK path
too.

Feature extraction is cached at `experiments/exp-007-apk-model/cache`; the cache
key covers the source file digests, the schema, and `max_rows_per_source`, so a
stale or partial cache cannot silently satisfy a full run.

---

## 8. Feature Extraction and Contract Compliance

* **Pipeline reused unchanged:** `malguard.ml.universal_features.flatten_features`
  via `malguard.ml.training.preparation.prepare`. This is the same flattener the
  incumbent was trained through; nothing was re-implemented.
* **Contract:** 231 names, `universal_schema` v1.0.0, schema `9e8169dd826762ec`.
  The script refuses to run if the corpus does not expose exactly 231 columns —
  an APK candidate built on a different column set could neither be compared
  against the incumbent nor be served by the existing pipeline.
* **Verified compatible with the incumbent:** `models/xgboost_v1.0.json` records
  its own `feature_names`, and that list is **equal to** the corpus column order.
  Both models therefore read the same 231 columns in the same positions.
* **Static analysis only.** No APK was executed, installed or emulated at any
  point. The extractor reads already-extracted JSON records.
* **Zero-filled cells:** mean **38.0** per row, max **38** — i.e. every APK row
  zero-fills exactly the same 38 PE-structural-optional columns, and never a
  different subset of them. The uniformity (mean = max) is the point: a spread
  here would mean some APK rows are missing a *different* set of keys, which is
  a silent quality gradient rather than an error.
* `required_key_violations = 0`, `non_finite_cells = 0`.
* The `flat/` memmaps were deliberately not used — they are 2,568-dim thrember
  vectors, a different feature space.

Feature importance for the winner is recorded in `provenance.feature_importance_top`.
The top features are APK-plausible static string/entropy signals rather than PE
structure: `str_encode` (0.128), `str_clipboard` (0.049), `hist_min` (0.047),
`entropy` (0.027), `string_entropy` (0.026), `str_process`, `str_service`. No
feature's contribution depends on executing the sample.

---

## 9. Model Selection

**Grid — three configurations, from the shared `DEFAULT_CANDIDATES` tuple:**

| Candidate | Family | Parameters (as held in `DEFAULT_CANDIDATES`) |
|---|---|---|
| `xgboost_d6_lr03` | XGBoost | n_estimators 400, max_depth 6, learning_rate 0.3, subsample 0.9, colsample_bytree 0.9 |
| `xgboost_d3_lr10` | XGBoost | n_estimators 600, max_depth 3, learning_rate 0.1, subsample 0.9, colsample_bytree 0.7 |
| `lightgbm_default` | LightGBM | n_estimators 400, num_leaves 63, learning_rate 0.1 |

No random search, no Bayesian optimisation, no broad sweep.

**Selection metric (documented, and read off the code as well as the report):**

* **Primary:** validation MCC, computed at *that candidate's own* threshold
  chosen on validation by Youden's J.
* **Tie-break:** validation ROC AUC.

Both numbers come from the **validation partition only**. Every candidate gets
its own operating point before being compared, so none is credited or penalised
for a lucky default cutoff.

**Threshold selection:** `malguard.ml.training.binary_metrics.select_threshold`,
Youden's J (TPR − FPR), evaluated over a 999-point grid of validation
probabilities, ties broken toward the higher threshold. This is the project's
approved method and the single place a threshold is ever chosen. The chosen
value is **0.4462785**, objective value 0.850000, `selected_on: validation`.

**Recorded divergence.** `malguard.ml.training.experiment.run_experiment` ranks
on validation ROC AUC with MCC as tie-break; this run ranks on validation MCC
with AUC as tie-break. The reversal follows the sprint brief's suggested
primary metric (MCC) and is stated here because a silent change of objective
would be exactly the kind of drift that makes "selected on validation" an
unverifiable claim. The runner-up (`lightgbm_default`, val MCC 0.845006) is
close to the winner (0.850376), so the ordering is worth naming: under
AUC-primarily ranking the winner would still be `xgboost_d6_lr03` (val AUC
0.977552 vs 0.977370), so **the choice of metric does not change the winner**.
The third candidate (`xgboost_d3_lr10`) trailed on both: val MCC 0.777335,
val AUC 0.958257.

---

## 10. Validation Results (the only partition used for decisions)

n = 32,000 (16,000 / 16,000), threshold 0.4462785 (Youden's J on this partition).

| Metric | Value |
|---|---:|
| ROC AUC | 0.977552 |
| MCC | **0.850376** |
| F1 | 0.923868 |
| Precision | 0.938031 |
| Recall | 0.910125 |
| Accuracy | 0.925000 |
| False positive rate | 0.060125 |
| False negative rate | 0.089875 |
| Average precision | 0.978988 |
| Confusion | tp 14,562 · fp 962 · tn 15,038 · fn 1,438 |

Train metrics (reported for context only, never used to select anything):
AUC 0.998751, MCC 0.969209. The train→validation gap (MCC 0.969 → 0.850) is
real and is visible here precisely because validation is a *later* period than
training rather than a random slice of it.

---

## 11. Held-Out Test Evaluation

The test partition was read **once**, after selection and thresholding were
complete, through `SplitBundle.test_rows(purpose=FINAL_EVALUATION)`.

**Population:** the 12 official EMBER2024 APK test weeks, de-duplicated on
`sample_sha256`. **48,000 rows, 48,000 distinct samples** (24,000 positive,
24,000 negative). Distinct = row count, confirming the de-duplication held.

| Metric | Candidate @ 0.4462785 | Candidate @ 0.5 (reference) |
|---|---:|---:|
| ROC AUC | 0.970894 | 0.970894 |
| MCC | **0.822946** | 0.818083 |
| F1 | 0.908472 | 0.904318 |
| Precision | 0.933873 | 0.940869 |
| Recall | 0.884417 | 0.870500 |
| Accuracy | 0.910896 | 0.907896 |
| FPR | 0.062625 | 0.054708 |
| FNR | 0.115583 | 0.129500 |
| Confusion | tp 21,226 · fp 1,503 · tn 22,497 · fn 2,774 | tp 20,892 · fp 1,313 · tn 22,687 · fn 3,108 |

The `@ 0.5` column is included so the comparison in Section 12 cannot be
attributed to the candidate having been handed a better operating point: at the
incumbent's own default threshold the candidate still leads on every reported
metric and still cuts the false positive rate by more than half.

Validation AUC 0.977552 → test AUC 0.970894; validation MCC 0.850376 → test MCC
0.822946. The drop is modest and consistent across metrics — the expected
signature of a model selected honestly on an earlier period and measured on a
later one.

---

## 12. Comparison With the Current APK Model

Both models scored the **identical 48,000 rows**, in the same process, from the
same matrix.

**Why this comparison is valid.** The incumbent's published APK evidence
(`docs/audit/evidence/m3/heldout_split_metrics.json`, evidence class A) reports
accuracy / AUC / F1 / precision / recall / MCC over 96,000 physical rows. This
run reproduced all six from its 48,000 distinct rows with
**absolute difference 0.0 on every metric**:

| Metric | Reproduced here | Published | \|Δ\| |
|---|---:|---:|---:|
| accuracy | 0.878813 | 0.878813 | 0.0 |
| roc_auc | 0.953297 | 0.953297 | 0.0 |
| f1 | 0.876954 | 0.876954 | 0.0 |
| precision | 0.890612 | 0.890612 | 0.0 |
| recall | 0.863708 | 0.863708 | 0.0 |
| mcc | 0.757971 | 0.757971 | 0.0 |

That identity is possible because the corpus duplication is exactly 2× and
uniform: de-duplicating a set in which every row appears twice leaves
accuracy, AUC, MCC, precision, recall and F1 unchanged while halving the
nominal sample size. It confirms both models were scored on the same
population, so the deltas below are model deltas.

**Primary comparison — each model at its own recorded threshold**
(candidate 0.4462785 chosen on validation; incumbent 0.5, its recorded library
default): see the table in Section 1. All eight metrics favourable.

**Secondary comparison — both at 0.5**, so the operating point cannot explain
the result:

| Metric | Candidate @ 0.5 | Incumbent @ 0.5 | Δ |
|---|---:|---:|---:|
| ROC AUC | 0.970894 | 0.953297 | +0.017597 |
| MCC | 0.818083 | 0.757971 | +0.060112 |
| F1 | 0.904318 | 0.876954 | +0.027364 |
| Accuracy | 0.907896 | 0.878813 | +0.029083 |
| FPR | 0.054708 | 0.106083 | −0.051375 |
| FNR | 0.129500 | 0.136292 | −0.006792 |

**Statistical significance (paired, same rows):**

```
method       : DeLong (Sun & Xu fast two-AUC covariance)
n_rows       : 48,000   n_positive: 24,000
difference   : +0.0175971
95% CI       : [0.0164560, 0.0187382]
p_value      : 1.0886e-200
comparable   : true  (identical held-out rows, identical labels,
                      identical threshold-free metric definitions)
```

The AUC gain is not sampling noise. Existing statistical utilities
(`malguard.ml.training.comparison.delong_auc`) were reused rather than
re-derived.

**Honest reading of the comparison.** The candidate differs from the incumbent
in two ways at once: it was trained on APK-only data, and it was selected under
a leakage-safe protocol where the incumbent was not. The result therefore
measures *the candidate recipe*, not the isolated effect of either change
alone. Separating those would need the ablation the incumbent's own defect note
already calls for, and is out of scope here.

---

## 13. Candidate Artifact and Sidecar

**`apk_candidate v0.1.0`** — written as new experiment artifacts; nothing
protected was overwritten.

| Field | Value |
|---|---|
| Name / version | `apk_candidate` / `0.1.0` |
| Model type | `xgboost` (`xgboost_d6_lr03`) |
| Feature count / schema | 231 / `9e8169dd826762ec` v1.0.0 |
| Supported format | `apk` |
| Target analyzer | `apk` |
| Capability | `apk_malware_classification` |
| **`is_active`** | **`false`** |
| `status` | `experimental_candidate` |
| `experimental` | `true` |
| Threshold | 0.4462785 (`youden_j`, selected on validation) |
| Validation MCC / AUC | 0.850376 / 0.977552 |
| Test MCC / AUC | 0.822946 / 0.970894 |
| Dataset digest | `2cfc3f7e02de36e2a0c322f9ed6e650a116462e505f275200d855eb19ca50a0a` |
| Training seed | `20261006` |
| Trained at | `2026-10-06T11:18:48.548076+00:00` |
| Activation | `eligible: false`, `auto_activate: false`, with a stated reason |

`is_active` is **not a parameter of the sidecar builder** — a caller cannot ask
for an active candidate; a test asserts that the keyword does not exist. The
sidecar is derived from the artifact payload rather than assembled separately,
so the threshold and schema it claims are the ones the bundle actually carries.

Files written:

```
experiments/exp-007-apk-model/exp-007-apk-model.joblib    (artifact payload)
experiments/exp-007-apk-model/apk_candidate.sidecar.json  (§24 sidecar)
experiments/exp-007-apk-model/metrics.json                (train/validation/test)
experiments/exp-007-apk-model/evaluation.json             (same-row comparison)
experiments/exp-007-apk-model/provenance.json             (full provenance)
experiments/exp-007-apk-model/cache/                      (feature cache)
experiments/apk_model_expansion.json                      (machine record)
```

Production is untouched: `models/xgboost_v1.0.joblib` and its sidecar were only
ever read, and the run records `production_dir_hit: false`. The output directory
is resolved through `resolve_output_dir`, which refuses the production model
directory by construction rather than by convention.

---

## 14. Inference Verification and Routing Decision

**Verified — candidate round-trip smoke test.** The artifact was reloaded from
disk with `joblib.load` and scored against the in-memory model on the same 64
rows:

```
artifact_reloads              : True
feature_names_match           : True
feature_names_match_contract  : True   (== universal_schema.FEATURE_NAMES)
schema_id_match               : True
threshold_match               : True
scores_identical              : True
max_abs_score_difference      : 0.0
activated_flag                : False
scores_finite                 : True   (range 1.09e-05 … 0.999989)
```

The run aborts with a non-zero exit if any of these is false. A payload that
scores only inside the process that built it proves nothing about the file, so
the check is on the file. The smoke test uses **training** rows, never test
rows.

**Routing: not changed, deliberately.** The brief permits routing integration
only if the architecture already supports safe experimental registration. It
does, but only for PE:

* `scripts/ml/stamp_subtype_sidecar.py` hardcodes `SUPPORTED_FORMAT = "pe"` and
  *refuses* a sidecar whose `target_analyzer` is anything else;
* `scripts/ml/register_subtype_candidate.py` is built on that helper and on
  `supported_pe_subtypes`, so using it for an APK record would either fail its
  own guard or produce a capability declaration that is false;
* `ModelRegistry.register_experimental` would write `experiments/<name>_v<ver>`
  and is never active, but wiring an APK candidate through it means authoring a
  new capability path — new code in the serving surface, which is exactly what
  "only if the architecture already supports it" rules out.

No routing, threshold or schema configuration was modified. A simple inference
smoke test against the candidate artifact was used instead, which the brief
states is sufficient. Consequently the candidate is **not discoverable by the
inference service**, and production APK requests continue to be served by
`xgboost_v1.0` with no behavioural change whatsoever.

---

## 15. Verification, Limitations, and Next Steps

### What was verified

| Check | Result |
|---|---|
| Focused tests (`tests/unit/test_ml/test_apk_model_expansion.py`) | **10 passed** (synthetic fixtures only; no dataset read, no model fitted) |
| `ruff check` on changed/new files | **clean** (`scripts/ml/train_apk_candidate.py`, the test file) |
| Row accounting closes | yes — `reconciles: true` |
| Held-out test read exactly once, no selection on test | yes — ledger `test_access_count: 1` |
| Temporal ordering asserted | yes |
| Candidate artifact round-trips from disk with identical scores | yes — max abs diff 0.0 |
| Candidate `is_active: false` | yes, and not settable |
| Production dir untouched | yes — `production_dir_hit: false` |
| Incumbent published metrics reproduced on the same rows | yes — all six, \|Δ\| = 0.0 |
| Deterministic rerun | yes — identical `artifact_model_sha256` across two runs |
| APKs executed / installed / emulated | **never** — static analysis only |
| PE / Win32 / Win64 / .NET work touched | none |

`FULL SUITE SKIPPED — time-constrained APK ML sprint; focused verification passed.`

### Limitations — what this result does not establish

1. **It does not isolate the cause.** The candidate changes the training data
   scope (APK-only) *and* the selection protocol (leakage-safe) at the same
   time. Section 12's comparison measures the combined recipe.
2. **One dataset, one family.** EMBER2024 APK only, two boosted-tree families.
   There is no second local APK corpus to confirm the result on
   (`datasets/drebin` and `datasets/cic_maldroid` are empty).
3. **Validation is a later period than training by design.** That is the honest
   choice, but it means validation and test differ in period too; the 0.006658
   AUC gap between them (0.977552 → 0.970894) is unexplained rather than
   diagnosed.
4. **The 2× duplication means effective n is 256,000, not 512,000.** All split
   sizes here are de-duplicated sizes. Anyone quoting the raw manifest's
   512,000 alongside these metrics would be double-counting.
5. **The class balance is exactly 50/50 by construction.** Precision, FPR and
   accuracy on a balanced corpus will not transfer to a deployment base rate;
   the deployment-relevant numbers are TPR/FPR, not precision.
6. **The incumbent's own test-set-selection defect is not corrected here.** Its
   published numbers remain the optimistic maximum its sidecar says they are;
   reproducing them exactly is a comparability check, not an endorsement.
7. **`lightgbm_default` was a near tie** (val MCC 0.845006 vs 0.850376, val AUC
   0.977370 vs 0.977552). With a different seed or a slightly different cut the
   runner-up could win; only the winner's validation metrics are reported as the
   candidate's, and no test result was used to break the tie.
8. **No activation analysis was performed** — no false-positive review, no
   rollout plan, no rollback plan, no production threshold study. Those are
   prerequisites for activation, not part of this sprint.

### Next steps (in order, none taken here)

1. Keep `apk_candidate v0.1.0` experimental; leave `models/xgboost_v1.0`
   active and unchanged.
2. If activation is ever pursued: an ablation that isolates APK-only training
   from protocol change, a deployment-base-rate threshold study, and a
   false-positive review — each a separate, deliberately authorised step.
3. Re-run this experiment once `datasets/drebin` or `datasets/cic_maldroid`
   holds real data, to test whether the gain survives a second APK corpus.

### Reproducing

```powershell
# from D:\MalGuard
& .\.venv\Scripts\python.exe -X utf8 -m scripts.ml.train_apk_candidate `
    --run-name exp-007-apk-model --output-root D:\MalGuard\experiments --seed 20261006
& .\.venv\Scripts\python.exe -X utf8 -m pytest tests/unit/test_ml/test_apk_model_expansion.py -q
& .\.venv\Scripts\python.exe -m ruff check scripts/ml/train_apk_candidate.py `
    tests/unit/test_ml/test_apk_model_expansion.py
```

First run extracts 512,000 rows and takes ~3.5 minutes; a warm cache takes ~1
minute. Both produce `artifact_model_sha256 = 99c1c42158664de31f1afa9f889306ea42f755fc26d6edf4f6f54a351e4323a5`.

---

# Sprint 2 — `apk_candidate v0.2.0`

Everything above is v0.1.0's report and is left as written. This section adds
the improvement sprint only.

**Status:** experimental candidate, `is_active: false` — production APK serving untouched.
**Machine record:** `experiments/apk_model_expansion_v02.json`
**Artifact:** `experiments/exp-008-apk-model-v02/exp-008-apk-model-v02.joblib`
**Sidecar:** `experiments/exp-008-apk-model-v02/apk_candidate.sidecar.json`
**Run date:** 2026-10-06 · **Seed:** `20261006`

# PROMISING

## 16.1 Experiment objective

Produce an APK candidate meaningfully better than `apk_candidate v0.1.0` without
touching evaluation integrity: identical frozen dataset and split, identical
231-feature contract, selection on validation only, and exactly one read of the
48,000-row held-out test set for final evaluation.

## 16.2 Candidate configurations

Three configurations including the baseline — a comparison, not a search. No
grid, random or Bayesian optimisation was run.

| # | name | type | parameters | fit |
|---|------|------|------------|-----|
| A | `xgboost_d6_lr03` | XGBoost | n_estimators 400, depth 6, lr 0.3, subsample 0.9, colsample 0.9 — the exact v0.1.0 configuration, resolved from `DEFAULT_CANDIDATES` by name | 10.9 s |
| B | `xgboost_lr005_es` | XGBoost | n_estimators 4000, depth 6, lr 0.05, subsample 0.8, colsample 0.8, min_child_weight 3, reg_lambda 1.0, `early_stopping_rounds` 200 | 96.3 s |
| C | `lightgbm_lr005_es` | LightGBM | n_estimators 4000, num_leaves 63, lr 0.05, subsample 0.8, colsample 0.8, `early_stopping` 200 | 31.8 s |

B and C replace v0.1.0's aggressive 0.3 learning rate with a long, regularised,
low-rate fit that stops itself on validation. Depth/leaves were kept at v0.1.0's
level because v0.1.0's own grid already showed shallower trees lose
(`xgboost_d3_lr10` scored 0.777 validation MCC against 0.850). Early stopping
watches the validation split only and never sees test; that is validation
selection, which is what validation is for.

## 16.3 Validation results (the only partition used for decisions)

n = 32,000 (16,000 positive / 16,000 negative), threshold chosen per candidate on
validation by Youden's J.

| configuration | thr | AUC | MCC | F1 | FPR | FNR |
|---|---|---|---|---|---|---|
| A `xgboost_d6_lr03` | 0.4462785 | 0.977552 | 0.850376 | 0.923868 | 0.060125 | 0.089875 |
| B `xgboost_lr005_es` | 0.3974339 | 0.982397 | 0.865917 | 0.932210 | 0.057313 | 0.076938 |
| **C `lightgbm_lr005_es`** | **0.3786888** | **0.982658** | **0.867234** | **0.933031** | **0.058500** | **0.074375** |

Configuration A reproduced v0.1.0's recorded validation metrics exactly (AUC
0.977552, MCC 0.850376, F1 0.923868, FPR 0.060125, FNR 0.089875, threshold
0.4462785). That is the control: same rows, same pipeline, so the deltas below
are attributable to the configuration and not to the corpus.

## 16.4 Selected candidate

**`lightgbm_lr005_es`**, chosen before the test set was read, by validation MCC
with validation ROC AUC as tie-break (`training.selection_metric` and
`training.selection_tie_break` in the experiment record). Runner-up
`xgboost_lr005_es` trailed by 0.001318 validation MCC. No test metric
influenced this choice.

## 16.5 Threshold

`0.3786888`, selected by Youden's J on the validation split from a 999-point
grid. It was not adjusted after test results were seen.

## 16.6 Held-out test results (read once)

n = 48,000 (24,000 positive / 24,000 negative).

| metric | v0.2.0 |
|---|---|
| ROC AUC | 0.976951 |
| MCC | 0.845492 |
| F1 | 0.921319 |
| accuracy | 0.922542 |
| precision | 0.936097 |
| recall | 0.907000 |
| FPR | 0.061917 |
| FNR | 0.093000 |
| confusion | tp 21,768 · fp 1,486 · tn 22,514 · fn 2,232 |

`experiments/exp-008-apk-model-v02/evaluation.json` → `protocol` records
`held_out_test_read_count: 1` and `test_used_for_selection: false`; the run's
selection ledger records `test_access_count: 1` with purpose
`final_evaluation` only.

## 16.7 v0.2.0 vs v0.1.0 — identical 48,000 rows

v0.1.0 was re-scored on this run's test rows inside the same single read. That
re-scoring reproduced v0.1.0's shipped test metrics to within 1e-9 on every
metric (48,000 / 48,000 rows) — the proof that the two candidates were measured
on the same population.

| metric | v0.1.0 | v0.2.0 | Δ (v0.2 − v0.1) | favourable |
|---|---|---|---|---|
| ROC AUC | 0.970894 | 0.976951 | **+0.006057** | yes |
| MCC | 0.822946 | 0.845492 | **+0.022545** | yes |
| F1 | 0.908472 | 0.921319 | **+0.012847** | yes |
| accuracy | 0.910896 | 0.922542 | +0.011646 | yes |
| precision | 0.933873 | 0.936097 | +0.002224 | yes |
| recall | 0.884417 | 0.907000 | +0.022583 | yes |
| FPR | 0.062625 | 0.061917 | -0.000708 | yes |
| FNR | 0.115583 | 0.093000 | -0.022583 | yes |

Paired DeLong on the same rows: **ΔAUC = +0.006057**, 95 % CI
**[+0.005454, +0.006661]**, p ≈ 3.10 × 10⁻⁸⁶, `comparable: true`. All eight
metrics move in the favourable direction, so this is not a single-metric claim.

## 16.8 v0.2.0 vs production APK model — identical 48,000 rows

Production is `xgboost_v1.0`, scored at its own threshold 0.5; its published APK
metrics were reproduced from `docs/audit/evidence/m3/heldout_split_metrics.json`
with |Δ| ≤ 1e-9.

| metric | production | v0.2.0 | Δ (v0.2 − prod) | favourable |
|---|---|---|---|---|
| ROC AUC | 0.953297 | 0.976951 | **+0.023655** | yes |
| MCC | 0.757971 | 0.845492 | **+0.087521** | yes |
| F1 | 0.876954 | 0.921319 | +0.044365 | yes |
| accuracy | 0.878812 | 0.922542 | +0.043729 | yes |
| precision | 0.890612 | 0.936097 | +0.045485 | yes |
| recall | 0.863708 | 0.907000 | +0.043292 | yes |
| FPR | 0.106083 | 0.061917 | -0.044167 | yes |
| FNR | 0.136292 | 0.093000 | -0.043292 | yes |

Paired DeLong: **ΔAUC = +0.023655**, 95 % CI **[+0.022580, +0.024730]**,
p underflows to 0.0, `comparable: true`. At a common 0.5 threshold — so the gap
cannot be an artefact of the candidate's validation-chosen operating point —
v0.2.0 still leads on accuracy (0.916729 vs 0.878812), MCC (0.835868 vs
0.757971) and FPR (0.045333 vs 0.106083).

**Production remains active and unchanged.** `models/xgboost_v1.0.joblib` was
read for scoring only; it was not modified, and `production_dir_hit: false` was
confirmed for the v0.2 run.

## 16.9 Final decision

**PROMISING.** v0.2.0 improves on v0.1.0 on all eight test metrics with a
statistically significant AUC gain (p ≈ 3.10 × 10⁻⁸⁶), and improves on
production on all eight with a larger gain. The candidate is recorded as
`apk_candidate v0.2.0`, status `experimental_candidate`, `is_active: false`.
No routing, schema, threshold or production change was made; activation remains
a separate, deliberately authorised sprint.

## 16.10 Limitations

1. **A config comparison, not a search.** Three configurations, no sweeps. The
   gain may partly be what v0.1.0's grid simply never tried.
2. **Both candidates come from the same corpus.** One EMBER2024 population, one
   temporal cut. The gain is unproven on any second APK corpus; `datasets/drebin`
   and `datasets/cic_maldroid` are still empty.
3. **The winner is a near tie with its runner-up.** Validation MCC 0.867234 vs
   0.865917. A different seed could plausibly swap them; only the winner's
   metrics are reported as the candidate's, and no test result broke the tie.
4. **Temporal drift is real.** Validation AUC 0.982658 falls to 0.976951 on the
   later test weeks (gap 0.005707), so production performance will sit below the
   validation figure.
5. **Early stopping used validation.** Legitimate — it is validation selection
   and never saw test — but it means configuration B and C were fitted with
   knowledge of the validation split, not with it held out entirely.
6. **Static features only.** The 231-key contract was reused unchanged; no
   feature engineering was performed.
7. **No activation analysis.** No false-positive review, rollout plan, rollback
   plan or deployment-base-rate threshold study. Those are prerequisites for
   activation, not part of this sprint.

### Reproducing

```powershell
# from D:\MalGuard
& .\.venv\Scripts\python.exe -X utf8 -m scripts.ml.train_apk_candidate `
    --grid v02 --label "apk_candidate v0.2.0" --candidate-version 0.2.0 `
    --experiment-id apk-model-expansion-v0.2.0 `
    --previous-artifact D:\MalGuard\experiments\exp-007-apk-model\exp-007-apk-model.joblib `
    --previous-label "apk_candidate v0.1.0" `
    --run-name exp-008-apk-model-v02 --output-root D:\MalGuard\experiments `
    --cache D:\MalGuard\experiments\exp-007-apk-model\cache `
    --record D:\MalGuard\experiments\apk_model_expansion_v02.json
& .\.venv\Scripts\python.exe -X utf8 -m pytest `
    tests/unit/test_ml/test_apk_model_expansion.py tests/unit/test_ml/test_apk_candidate_v02.py -q
& .\.venv\Scripts\python.exe -m ruff check scripts/ml/train_apk_candidate.py `
    tests/unit/test_ml/test_apk_model_expansion.py tests/unit/test_ml/test_apk_candidate_v02.py
```

The run reuses the v0.1.0 feature cache, so no rows are re-extracted. Before any
tree is fitted it refuses to continue unless the dataset digest, the split
fingerprint `d60b00b2d670f8adba01752f3d485551` and all four split sizes match
v0.1.0's recorded values, and after the single test read it refuses to publish a
comparison unless re-scoring v0.1.0 on those rows reproduces its shipped test
metrics. Full run: ~180 s. The command was executed twice; both produced
`artifact_model_sha256 = 01d540981bc8dee41bbe71a8e3c16bfd30cbabbe4e74841308a091226de9df37`,
so the fit, the threshold and the selection are reproducible from the recorded
seed, configuration and dataset.
