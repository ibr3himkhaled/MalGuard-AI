# Metric Provenance

**Scope:** what each number in a model sidecar is, and how much weight it can
carry.

A metric in a sidecar is a **claim**. This document classifies every claim in
the shipped sidecars and says which ones can be quoted.

---

## 1. Evidence classes

| Class | Meaning | Quotation |
| --- | --- | --- |
| **A** | reproduced in this repository, from the held-out split, by a durable harness, against a digest-bound artifact | quotable, with scope |
| **B** | reproduced from the original held-out split, but the evidence is not durable in-repo | quotable with the caveat stated |
| **C** | recorded at training time by a pipeline that is no longer runnable here; neither confirmed nor refuted | attribute, do not assert |
| **D** | unsupported or mislabelled; the number does not mean what its name says | do not quote |

Classes are per-metric, not per-model. A sidecar can hold A, C, and D
simultaneously.

---

## 2. Current assignment

| Sidecar | A | C | D | Worst |
| --- | --- | --- | --- | --- |
| `xgboost_v1.0` | 6 | 10 | 1 | D |
| `lightgbm_v1.0` | 0 | 10 | 1 | D |
| `random_forest_v1.0` | 0 | 10 | 1 | D |

Every sidecar's worst class is **D**, because all three record an
`inference_speed_ms_per_sample` whose name misdescribes what was measured. See
§4.

### Class A: the six reproduced XGBoost metrics

`pdf_test_accuracy`, `pdf_test_auc_roc`, `pdf_test_mcc`,
`apk_test_accuracy`, `apk_test_auc_roc`, `apk_test_mcc`.

Each is reproduced by `scripts/evaluation/eval_heldout_split.py` from the
held-out split, and the reproduction is asserted bit-identical by the test
suite. The artifact is digest-bound, so the number provably describes the
shipped binary.

| | Rows | Accuracy | AUC-ROC | F1 | MCC |
| --- | --- | --- | --- | --- | --- |
| PDF test | 24,000 | 0.9423333333333334 | 0.9801176388888889 | 0.9402314734841941 | 0.8868629431063326 |
| APK test | 96,000 | 0.8788125 | 0.9532965442708333 | 0.8769539925965097 | 0.7579709196157741 |

### Class C: the pooled six-format metrics

Eleven metrics were computed over **1,212,000 rows pooled across six formats**
(24,000 each of PDF, APK, PE, ELF, DOC, XLS).

| Metric | Value |
| --- | --- |
| `test_accuracy` | 0.9621848184818482 |
| `test_auc_roc` | 0.9944686695095253 |
| `test_precision` | 0.9685528067933165 |
| `test_recall` | 0.9553894389438944 |
| `test_f1` | 0.961926091825308 |
| `test_mcc` | 0.9244550183637873 |
| confusion | TP 578966, FP 18798, TN 587202, FN 27034 |

These are **class C**: the training pipeline that produced them cannot be rerun
here, so they are neither confirmed nor refuted. They are attributed to the
training run, not asserted as current behaviour.

The pooling is a defect in its own right. A single accuracy over six formats
hides per-format behaviour completely: the 24,000-row PDF and 24,000-row APK
slices differ by more than six accuracy points (§2, class A). A pooled number
describes no individual format, so the UI labels it "pooled, 6 formats" rather
than presenting it as a headline accuracy.

### Defects recorded on every sidecar

| Defect | Effect |
| --- | --- |
| Test-set selection | the winning model was chosen by `max(auc_roc)` **on the test set**, so the reported test metrics are optimistically biased |
| Throughput mislabelled | see §4 |
| No per-format evaluation | LightGBM and Random Forest have no per-format metrics at all |

The selection leak is a property of the historical run and cannot be undone
without retraining, which is out of scope. It is recorded on the artifact so no
reader mistakes the figures for a clean held-out estimate.

---

## 3. Sidecar binding

Each sidecar's `provenance` block binds its claims to the binary it describes:

| Field | Purpose |
| --- | --- |
| `artifact_sha256` | the exact `.joblib` the metrics describe |
| `schema_id` | the feature contract the artifact consumes |
| `worst_evidence_class` | the floor across all metrics |
| `defects` | the recorded problems above |
| `to_reach_a` | what would be needed to promote a class |

`ModelRegistry.verify_bindings()` re-hashes each artifact and compares. The
`/api/v1/models/provenance/verify` endpoint exposes it and is **admin-only**,
because it reads 1.4 GB of binary. `/api/v1/models/provenance` is authenticated
but cheap: it reports recorded provenance without loading a model, so the
1.4 GB Random Forest is never deserialized just to render a card.

Current bindings, all matching:

| Artifact | SHA-256 |
| --- | --- |
| `models/xgboost_v1.0.joblib` | `a763c06f3bc03798d6916c335422baa17e650c7a3889a110cf706e7fc58c7ab8` |
| `models/lightgbm_v1.0.joblib` | `71cea658cb6f875882965f107915a1be33e2d88c6aaeccdb636f75a091ded5fe` |
| `models/random_forest_v1.0.joblib` | `9925e613ed71f1e01e8462af0d953597afaf3410d9034e0f0d1cee28e0d19ebd` |

Stamping is strictly additive: `provenance` is a new top-level key. Historical
`metrics`, `features`, and every other existing key are byte-identical, verified
by diffing against the M8 starting checkpoint.

---

## 4. `inference_speed_ms_per_sample` is not latency

The historical value is **batch-amortised throughput**: the wall time of two
full passes (`predict` **and** `predict_proba`) over the entire test set,
divided by the row count. It includes a second pass that a latency-sensitive
caller would not make, and it amortises away per-call overhead.

Quoting it as per-sample inference latency would overstate real-world
responsiveness by an unknown factor. It is class **D** and the UI renders it as
throughput in **samples/s** with the "batch-amortised" qualifier visible.

The benchmark path in `malguard/ml/benchmarking/benchmark_framework.py` and
`TrainingPipeline` now measures throughput correctly: `perf_counter`, a warm-up
pass discarded before timing, six-decimal precision, and explicit batch
metadata. **The historical sidecar values are unchanged** — a correct
measurement of a past run is not obtainable, and rewriting them would destroy
the record. Only new runs get the corrected measurement.

---

## 5. Promoting a metric to class A

`to_reach_a` on each metric states the specific gap, for example:

- rerun the pipeline that produced it, or
- evaluate the digest-bound artifact on a held-out split with a harness kept
  in-repo, and
- bind the result to the artifact digest.

A metric cannot reach A by being re-typed, and no class is ever raised without
a reproduction that the test suite re-verifies.

---

## 6. How to read a model card

1. Check `worst_evidence_class` first. A D anywhere means something on the card
   is not what it appears to be.
2. Prefer a class A per-format metric over a class C pooled one. They are not
   comparable: the pooled figure is both weaker evidence and a different
   population.
3. Read `defects` before quoting an accuracy.
4. Treat throughput as samples/s, never as latency.

## 7. Code and tests

| Path | Role |
| --- | --- |
| `malguard/ml/provenance.py` | `MetricClass`, `MetricProvenance`, `ProvenanceRecord`, binding verification |
| `scripts/ml/stamp_provenance.py` | writes the `provenance` block; verifies after writing |
| `malguard/ml/registry/model_registry.py` | `provenance`, `provenance_report()`, `verify_bindings()` |
| `malguard/api/routes/models.py` | the two provenance endpoints |
| `tests/unit/test_m8_provenance.py` | class assignment, bit-identical reproduction, binding, sidecar immutability, migration parity |
| `tests/unit/test_m8_regressions.py` | split binding and throughput labelling |
