# Training Pipeline (M9)

**Status:** audited. The historical pipeline is documented as it actually is,
including the parts that cannot be re-run. Nothing was retrained.

## Entry points

| Path | Role | State |
| --- | --- | --- |
| `train_universal.py` (438 lines) | the script that produced the three shipped models | **not re-runnable**; see below |
| `train_full_apk.py` (1,526 bytes) | superseded APK-only attempt | obsolete, not on the production path |
| `scripts/evaluation/eval_heldout_split.py` | M3 held-out reproducer | superseded by `evaluate_model.py` |
| `scripts/evaluation/evaluate_model.py` | M9 evaluator | current, one command, hash-verified |

`scripts/ml/stamp_provenance.py` is what gave the sidecars their
`provenance` blocks. `train_universal.py` itself writes none — see
"Bypasses the registry".

## The historical flow, as written

```
E:/EMBER2024/*_{Win32,Win64,Dot_Net,APK,PDF,ELF}_{train,test}.jsonl   (line 38, 39)
  -> get_file_list()          glob per format                            (line 167)
  -> count_rows()             preallocate float32 matrices              (line 183)
  -> flatten_features()       one record -> flat dict                    (line 55)
  -> feature_names = sorted(first_flat.keys())                          (line 198)  <-- see P-1
  -> X_train_full / y_train_full   (lines 206-207)
  -> X_test_full  / y_test_full    (lines 236-237)
  -> train_test_split(test_size=0.1, random_state=42, stratify=y_train_full)  (line 259)
       -> X_train, X_val  used for fitting and early stopping
       -> X_test_full      used for scoring, SELECTION and ACTIVATION
  -> fit XGBoost / LightGBM / RandomForest                             (lines 271-300)
  -> evaluate() on X_test_full                                          (line 302)
  -> best = max(results, key=lambda r: r["auc_roc"])                    (line 337)  <-- P-2
  -> joblib.dump each model to D:/MalGuard/models/{name}_v1.0.joblib    (line 411)  <-- P-3
  -> hand-written sidecar, no provenance                                (line 425)  <-- P-3
  -> registry.activate(best_name, "1.0", "universal")                   (line 429)  <-- P-2
```

Hyperparameters as written:

| | XGBoost | LightGBM | RandomForest |
| --- | --- | --- | --- |
| `n_estimators` | 300 | 300 | 300 |
| `max_depth` | 8 | 8 | 20 |
| `learning_rate` | 0.1 | 0.1 | — |
| `subsample` / `colsample_bytree` | — | 0.8 / 0.8 | — |
| `min_samples_split` / `min_samples_leaf` | — | — | 5 / 2 |
| early stopping | 30 rounds on `X_val` | 30 rounds on `X_val` | none |
| `random_state` | 42 | 42 | 42 |
| other | `tree_method="hist"`, `n_jobs=-1` | `n_jobs` default | `n_jobs=-1` |

The `random_state=42` here is the **current source text**. The sidecars record
`random_seed: null`, because nothing recorded it at training time. M9 does not
backfill it — see `REPRODUCIBILITY_CONTRACT.md`.

## Why it cannot be re-run

### P-1 (blocking) the feature schema is derived from a single record

```python
sample_file = train_files[0]
first_sample = json.loads(sample_file.readlines()[0])
feature_names = sorted(first_flat.keys())        # line 198
```

A schema inferred from one record is not a schema. It happened to be correct
because `train_files[0]` was a PE record carrying all 231 keys. Locally only APK
and PDF remain, and those records carry **193** keys:

| Format | Keys per record |
| --- | --- |
| APK | 193 |
| PDF | 193 |
| shipped `FEATURE_NAMES` | **231** |

The 38 absent keys are PE-only: 32 `dd_*` (data directories), 4 `sec_*` (PE
sections), 2 `vc_*`.

**Consequence: re-running the script today would build a 193-feature model that
is incompatible with the shipped 231-feature models and with
`malguard.ml.universal_schema.FEATURE_NAMES`.** It would not be a worse model —
it would not load through the normal inference path. The 231-feature contract
depends on data that is not in this repository, which is precisely why the schema
lives in `universal_schema.py` as an explicit constant rather than being inferred.

M9 did not change this line. Changing it would alter what the script produces
relative to the artifacts it is supposed to explain; the finding is recorded
instead, and the durable fix (assert the inferred schema equals the constant) is
specified below.

### P-2 (blocking) the winner is chosen on the test split

Line 337 selects by `max(results, key=auc_roc)` where `results` are test-split
scores, and line 429 activates that winner. Two consequences: the published
`test_auc_roc` is the maximum of three optimistic estimates, and the model that
goes live is the one that scored best on the data it is then judged on. Not
fixable without retraining on a nested split. Already in each sidecar's
`provenance.defects` from M8; M9 re-detects it from source.

### P-3 (blocking) it bypasses the registry entirely

The script imports `ModelRegistry` and then uses it only for `activate()` and
`list_models()`. It writes artifacts with `joblib.dump` and the sidecar with a
hand-built dict at a hardcoded `v1.0`. So every M9 registry guard — no
overwrite, provenance required, no activation on register — is bypassed by the
existing script. The guards protect a *future* entry point, not this one.

The sidecar it writes contains only `name`, `version`, `model_type`,
`target_analyzer`, `feature_names`, `metrics`, `is_active`. The `provenance`
block in the shipped sidecars was added afterwards by
`scripts/ml/stamp_provenance.py`, not by training. That is why `trained_at` and
`random_seed` are `null` and why the pooled metrics carry `evidence: null`.

## Other findings

**P-4 — hardcoded absolute paths.** `E:/EMBER2024` (line 38) and
`D:/MalGuard/models` (lines 374, 395, 400). The second is the production model
directory, written directly. A machine without an `E:` drive fails at line 38; a
machine with a different layout would scatter artifacts.

**P-5 — no resource limit.** `n_jobs=-1` on XGBoost and RandomForest. Nothing
enforces the project's 16 GB ceiling, and nothing would prevent an OOM on a
smaller machine. Colab is the documented fallback for workloads above 16 GB
(Roadmap F-4); the script neither measures nor escalates.

**P-6 — `inference_speed_ms_per_sample` is not per-sample.** `evaluate()` times
two full passes over the test set (`predict` and `predict_proba`) and divides by
the row count, so the figure is batch throughput amortised over 1.2M rows,
including the probability pass. M8 recorded this; it remains wrong in the
sidecars, marked evidence class D.

**P-7 — the corpus feeding this script is 2× duplicated.** Every row appears
twice, so the effective training set is 208,000 distinct APK and 52,000 distinct
PDF samples, not 416,000 and 104,000. See
[`DATA_LEAKAGE_AUDIT.md`](DATA_LEAKAGE_AUDIT.md).

**P-8 — the inner split is not recorded.** Line 259 splits the concatenated
per-format training data 90/10 for train/validation, but the resulting index
identities are never persisted. Even for APK and PDF, the validation split
cannot be reconstructed, so early stopping is not reproducible.

## What is verifiable about the shipped models

| Property | Status | How |
| --- | --- | --- |
| Feature order = sorted 231 keys = `FEATURE_NAMES` | verified | sidecar `feature_names` compared element-wise |
| Model input width = 231 | verified | `provenance.n_features` |
| Artifact digest matches sidecar | verified | `verify_bindings()` |
| APK/PDF held-out metrics | reproduced | `evaluate_model.py`, delta 0.0 |
| APK/PDF split disjointness | verified leak-free | `audit_split_integrity.py` |
| Pooled six-format metrics | **not** reproducible | 4 formats + PE absent |
| Training data, split, seed, timestamp | **not** recorded | sidecars `null` |
| Full training rerun | **not** possible | P-1, P-2, P-3 |

## Requirements for a replacement entry point

Not written in M9 — retraining is out of scope and needs approval. The
specification:

1. Take the feature list from `universal_schema.FEATURE_NAMES`; assert the
   flattener's key set is a subset. Never infer the schema from a record (P-1).
2. Stratified train/val/test with the seed recorded; **selection on validation
   only**, test touched once at the end (P-2).
3. Persist `TrainingConfig` from `malguard.ml.reproducibility` next to the
   artifact, with `SplitIdentity` for all three splits.
4. Register through `ModelRegistry.register()` with complete provenance, into
   `experiments/` first (P-3).
5. Bound resources explicitly, and report measured peak memory; escalate to
   Colab above 16 GB (P-5).
6. Measure latency as a distribution — p50/p95 on single-sample calls — not one
   amortized number (P-6).
7. Deduplicate on sample digest before splitting, and report both counts (P-7).
8. No hardcoded absolute paths (P-4).

`malguard.ml.splits.stratified_split_indices` and
`malguard.ml.reproducibility.TrainingConfig` exist to make items 2, 3 and 7
mechanical rather than a matter of discipline.
