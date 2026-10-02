# M9 Completion Report — Reproducible ML

**Milestone:** M9. **Gate:** G9. **Date:** 2026-09-27.
**Verdict: G9 CLOSED on the first branch** — one documented command regenerates
the recorded per-format metrics from hash-verified data.

Protected state held throughout. No retraining, no model overwrite, no
activation.

## The gate

> one documented command regenerates the metrics in `models/xgboost_v1.0.json`
> from hash-verified data (or the recorded metrics are replaced by what *can* be
> reproduced, with the old ones removed).

**First branch, met.** The per-format class-A metrics in the sidecars are exactly
reproducible:

```bash
python -m scripts.evaluation.evaluate_model --model xgboost --format pdf --compare-sidecar
python -m scripts.evaluation.evaluate_model --model xgboost --format apk --compare-sidecar
```

All 9 comparable values per format match, delta `0.0`.

**Second branch, not exercised.** The pooled 1,212,000-row figures cannot be
reproduced — four of six formats and the PE collection are absent, so there is
640,000 rows (320,000 distinct) locally against 1,212,000 recorded. G9 would
license deleting or replacing them. **M9 deliberately did not**, because
deleting a recorded number is a different decision from reproducing one and
warrants explicit approval. They remain, labelled class C, and are withheld from
display. This is a deferred decision, not a blocked one.

## The headline finding

The metrics were never the problem. The **sample counts were**.

Every row in all 128 canonical files appears **exactly twice within its own
file**. The multiplicity histogram is `{2: N}` for every split — not "most
samples twice", but every sample, uniformly.

| Split | Files | Rows | Distinct | Inflation |
| --- | --- | --- | --- | --- |
| APK train | 52 | 416,000 | 208,000 | 2.00× |
| APK test | 12 | 96,000 | 48,000 | 2.00× |
| PDF train | 52 | 104,000 | 52,000 | 2.00× |
| PDF test | 12 | 24,000 | 12,000 | 2.00× |
| **Total** | **128** | **640,000** | **320,000** | **2.00×** |

This is a second duplication layer, independent of the file-level one M8
removed. M8's census counted **rows**, so it inherited the inflation: its
"1,408,000 → 640,000 rows" is right, but 640,000 rows is 320,000 samples.

### What survives, and what does not

Uniform duplication weights every sample equally, so it cannot move a point
estimate. Verified directly in the integration suite, not assumed:

| Metric | Recorded | Deduplicated | Delta |
| --- | --- | --- | --- |
| APK accuracy / AUC / F1 / MCC | 0.8788125 / 0.9532965442708333 / 0.8769539925965097 / 0.7579709196157741 | identical | **0.0** |
| PDF accuracy / AUC / F1 / MCC | 0.9423333333333334 / 0.9801176388888889 / 0.9402314734841941 / 0.8868629431063326 | identical | **0.0** |

So **M3's and M8's metric values are confirmed correct and remain valid.** What
is wrong is the `n` published next to them:

- Every sidecar scope string ("24,000 rows", "96,000 rows") overstates by 2×.
- Any confidence interval, standard error or power calculation using them is
  wrong — the true effective sizes are 12,000 and 48,000.
- The training set is 208,000 distinct APK and 52,000 distinct PDF samples, not
  416,000 and 104,000.

`evaluate_model.py` reports `n` (raw, for parity with the recorded figures) and
`distinct_sample_digests` (effective) side by side, warns when they differ, and
offers `--deduplicate` to score each sample once.

## Second finding: the pipeline is not re-runnable

`train_universal.py` line 198 infers the feature schema from a single record:

```python
sample_file = train_files[0]
feature_names = sorted(first_flat.keys())
```

That was correct only because `train_files[0]` was a PE record with all 231
keys. Locally, only APK and PDF exist and both carry **193** keys. Re-running the
script today would produce a **193-feature model that cannot load through the
normal inference path**. The 38 missing keys are PE-only: 32 `dd_*` (data
directories), 4 `sec_*` (sections), 2 `vc_*`.

M9 did not change the line. Editing it would change what the script produces
relative to the artifacts it is meant to explain. The finding is recorded as P-1
and the durable fix — take the schema from `universal_schema.FEATURE_NAMES` and
assert the flattener's keys are a subset — is specified as a requirement for a
replacement entry point.

## Third finding: confirmed selection leakage

```python
best = max(results, key=lambda r: r["auc_roc"])   # line 337, test-split scores
registry.activate(best_name, "1.0", "universal")  # line 429
```

The shipped model is the one that scored best on the data it is judged on, and
the published `test_auc_roc` is the maximum of three optimistic estimates. Not
fixable without a nested retrain. M8 had already recorded this from the
sidecars; M9 re-detects it from source, so the artifact and the audit cannot
drift apart.

## What was delivered

| Module | Purpose |
| --- | --- |
| `malguard/ml/splits.py` | label-independent `sample_digest`, deterministic class-stratified splitting, `audit_splits`, `selection_is_clean` |
| `malguard/ml/evaluation.py` | explicit undefined metrics, named confusion cells, tolerance comparison |
| `malguard/ml/reproducibility.py` | `TrainingConfig`/`SplitIdentity` contract and canonical digests |
| `malguard/ml/metric_display.py` | one evidence policy for footer, pages and API |
| `scripts/evaluation/evaluate_model.py` | the reproduction command |
| `scripts/evaluation/audit_split_integrity.py` | duplication and leakage audit, CI-gated on cross-split leakage |

Registry hardening: no silent overwrite, no overwrite of an active model, no
`activate=True` on register, and required provenance on every registration, with
`register_experimental()` for candidates.

Docs: `DATA_LEAKAGE_AUDIT.md`, `EVALUATION_PROTOCOL.md`, `TRAINING_PIPELINE.md`,
`REPRODUCIBILITY_CONTRACT.md`, `PE_EVALUATION_STATUS.md`, this report.

Evidence: `docs/audit/evidence/m9/` — one `split_integrity.json` and four
evaluation reports (raw and deduplicated, PDF and APK).

## Bugs fixed

- **`TrainingConfig.config_digest` was self-referential.** `asdict(self)`
  recursed into nested configs, and the digest was made finite by a second,
  path-dependent key exclusion — so the same config hashed differently depending
  on the caller. Payload is now built explicitly, with self-assessment fields
  excluded.
- **`validate_split_consistency` compared `Path` *names*.** `a/train.jsonl` and
  `b/train.jsonl` passed. It now compares resolved paths and content digests.
- **`evaluate()` mislabels latency.** It times two full passes over the test set
  (`predict` and `predict_proba`) and divides by row count, so
  `inference_speed_ms_per_sample` is batch throughput, not per-sample latency.
  Recorded rather than changed — it is in the historical sidecars, and correcting
  it silently would misrepresent what was measured.
- **The footer showed a pooled number as a generic accuracy.** "96.22% test
  accuracy" became a withheld value with a reason, because only per-format
  figures are independently reproduced.

## Not done, and why

- **No lockfile.** Dependency pinning is M11 scope.
- **`train_universal.py` still hardcodes `E:/EMBER2024` and
  `D:/MalGuard/models`** — the latter is the production model directory, written
  with `joblib.dump` and a hand-built sidecar containing no provenance. The
  script imports `ModelRegistry` and uses only `activate()`/`list_models()`, so
  **every M9 registry guard is bypassed by the existing pipeline.** The guards
  protect a future entry point. Moving the paths is coupled to rewriting the
  entry point, which is retrain-adjacent; requirements are specified in
  `TRAINING_PIPELINE.md`.
- **0-byte training logs not regenerated.**
- **PE not evaluated.** `datasets/ember2024_pe/` does not exist;
  `datasets/ember2024/pe/raw/` is empty. Twelve benign System32 binaries
  characterize the extractor; they cannot yield a confusion matrix. No PE
  accuracy was estimated or extrapolated.
- **Pooled metrics not removed.** See the gate discussion.
- **Full six-format reproduction impossible.** Requires `E:/EMBER2024` and the
  four missing formats.

## Verification

| Check | Result |
| --- | --- |
| Full suite | **922 passed, 0 failed** (1,172 warnings) |
| New M9 tests | 132, of which 19 run against the real 10 GB corpus |
| `ruff check` on 13 M9 files | clean |
| `mypy` | 5 errors, all pre-existing in untouched `middleware.py` / `auth.py`; no M9 file errors |
| Manifest `--check` | 142/142, 10,797,760,166 bytes, digest `2b92489b…` matches |
| Cross-split leakage | 0 shared samples, both formats |
| Label conflicts | 0 |

## Protected state

Verified two ways: each binary's SHA-256 against its sidecar attestation, and
each sidecar against the copy inside the pre-M9 checkpoint.

| Artifact | SHA-256 | Status |
| --- | --- | --- |
| `models/xgboost_v1.0.joblib` | `a763c06f3bc03798d6916c335422baa17e650c7a3889a110cf706e7fc58c7ab8` | matches attestation |
| `models/lightgbm_v1.0.joblib` | `71cea658cb6f875882965f107915a1be33e2d88c6aaeccdb636f75a091ded5fe` | matches attestation |
| `models/random_forest_v1.0.joblib` | `9925e613ed71f1e01e8462af0d953597afaf3410d9034e0f0d1cee28e0d19ebd` | matches attestation |
| `models/xgboost_v1.0.json` | `28639dddf77f7c0f8c1d779782d6eff5d6f41df46489f508930dcf95e8bf309f` | identical to checkpoint |
| `models/lightgbm_v1.0.json` | `d5ca9b9efd45db55ce7ad4dfcaf776c11ce63be399392a8c746aa49d239e98c6` | identical to checkpoint |
| `models/random_forest_v1.0.json` | `4ee670e883ebdfccb3171a514a25674aa1de8e5e8738bac0e45b550cbb15baf3` | identical to checkpoint |
| `datasets/MANIFEST.json` corpus digest | `2b92489b50b9f15494bf1a7abc899f101e6bc406cf74056afcb55008d3a4a62d` | 142/142 files, 10,797,760,166 bytes |
| `flat/*.jsonl` | 0 | unchanged |
| `models/experiments/` | does not exist | no candidate was registered |
| active model | `xgboost` | unchanged; M9 activated nothing |

**The checkpoint zip does not contain the `.joblib` binaries** — it holds 316
members totalling 2,795,475 bytes (source, sidecars, and the two training
PNGs). The binary baseline therefore rests on the attestation chain rather than
on the archive: the sidecars are byte-identical to their checkpoint copies, and
those sidecars attest digests that still match the binaries on disk. That chain
is sound, but it is worth stating precisely rather than implying the archive
covers everything.

Pre-M9 checkpoint:
`E:\MalGuard_checkpoints\m9_start_20260927_055243.zip`, SHA-256
`952f31f3ec8d6e7999a29a67456a498c228478c36d15808fb4cce603ca38b629` — verified
intact.

No model file, sidecar, or manifest was modified by M9. The evaluation and audit
scripts write only under `docs/audit/evidence/m9/`.

## Carried into M3b

1. The 2× row duplication — decide whether to regenerate the corpus or accept
   the effective counts.
2. A nested train/validation/test retrain to obtain an unbiased metric, the only
   way to fix M9-LEAK-002.
3. A replacement training entry point meeting the eight requirements in
   `TRAINING_PIPELINE.md`.
4. An explicit decision on the pooled class-C figures.

## Standing honesty statement

The system reports what it can support. The per-format APK and PDF metrics are
reproduced from hash-verified data and can be relied on within their stated
scope. The pooled six-format accuracy cannot be reproduced here and is not
presented as a headline number. PE has no evaluation data and makes no
detection claim. `D:\MalGuard` is not a Git repository, so code-provenance
digests are `null` rather than guessed — including `random_seed`, where the
source reads 42 but the artifact does not record it, and where the 2×
duplication is direct evidence that the corpus diverged from what the current
source describes.
