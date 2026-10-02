# Reproducibility Contract (M9)

**Status:** mechanism in place and tested; the shipped artifacts predate it.

## The rule

A result is reproducible only if a fresh run, from hash-verified inputs, in a
new process, on another machine, reproduces the recorded number. Anything less
is an assertion. This document says which is which for the current artifacts.

## What is pinned

| Item | Pinned how | Verified by |
| --- | --- | --- |
| Raw input bytes | per-file SHA-256 + aggregate manifest digest | `scripts/datasets/build_manifest.py --with-labels --check` |
| Split identity | `sample_digest` per row, `split_digest` per split | `splits.audit_splits` |
| Label content | `label_digest` per split | `build_manifest.py --with-labels` |
| Training config | `TrainingConfig.config_digest`, canonical JSON | `reproducibility.py` |
| Feature order | `universal_schema.FEATURE_NAMES`, sorted, 231 keys | schema ID `d0382dd831d6348a` |
| Model bytes | SHA-256 in sidecar `provenance` | `registry.verify_bindings()` |
| Evaluation | split digest, threshold + source, tolerance, library versions | `evaluate_model.py` reports |

Current corpus state: 142 files, 10,797,760,166 bytes, manifest digest
`2b92489b50b9f15494bf1a7abc899f101e6bc406cf74056afcb55008d3a4a62d`, matching
`datasets/MANIFEST.json`.

Split digests: PDF `b7d040a417d79787a3e649cbeace91a2…`, APK
`519314356582038c…`.

## What the shipped models do *not* record

This is the important half. `provenance` in each sidecar is honest about these
being `null` because nothing recorded them at training time:

| Field | Value | Why |
| --- | --- | --- |
| `dataset_manifest_digest` | `null` | no manifest existed |
| `code_commit` | `null` | the project is not a Git repository |
| `train_artifact_digest` | `null` | digesting the training set was not implemented |
| `config_digest` | `null` | see below |
| `trained_at` | `null` | never recorded |
| `random_seed` | `null` | source says 42, but 42 is what the *current* file says, not a record of what ran |
| `n_samples` | `null` | not recorded at training time |

M9 did not backfill any of these. `random_seed` is the tempting one: the source
reads `random_state=42`, so `42` would look like a discovery. It is a guess —
that line could have been edited after the fact, and nothing in the artifact
corroborates it. The uniform 2× row duplication found by the audit is direct
evidence that the pipeline produced the corpus in a state the current text does
not describe. A value the pipeline never wrote down stays `null`.

`config_digest` requires the training config, which was never persisted, so it
cannot be computed after the fact either.

## The `config_digest` recursion bug

`TrainingConfig.config_digest` hashes `asdict(self)`. `asdict` recurses into
nested `TrainingConfig` members, so the digest was a function of itself. The
actual failure mode was not a non-terminating call: `config_digest` was already
excluded from the payload, so the recursion terminated through a second,
path-dependent exclusion. The digest therefore depended on which parent excluded
which keys, and the same config produced different digests from different
objects.

Fixed by building the payload explicitly and dropping the self-assessment fields
(`config_digest`, `validation_status`) from it. A digest must not cover its own
output or its own opinion about the output.

`malguard.ml.splits.validate_split_consistency` had the same class of problem
in a different form: it compared `Path` objects for name equality, so
`a/train.jsonl` and `b/train.jsonl` passed. It now compares resolved paths *and*
file content digests.

## The contract, going forward

`malguard.ml.reproducibility.TrainingConfig` is the shape a new run must
persist. It carries dataset manifest digest, code commit, train artifact digest,
feature names, feature schema ID, config digest, training timestamp, seed,
environment, notes, and a `fully_reproducible` assessment that is explicitly
**not** part of the digest.

`SplitIdentity` names a split, its `split_digest`, row count, distinct sample
count, `label_digest`, stratification, and fraction. A run that records
everything except `fully_reproducible` is reproducible; that flag is a derived
judgement, so hashing it would make the contract circular for the same reason
`config_digest` was.

## Enforcement

`ModelRegistry.register()` now rejects a candidate whose provenance omits
`dataset_manifest_digest`, `code_commit`, `train_artifact_digest`,
`config_digest`, `feature_names`, `feature_schema_id`, `trained_at`, or
`random_seed`. It also refuses to overwrite an existing model, refuses to
overwrite an *active* model, and refuses `register(activate=True)`.

This is a gate for new registrations. It does not and cannot reach the
historical models: `train_universal.py` writes with `joblib.dump` and never
calls `register()` (see `TRAINING_PIPELINE.md`, P-3). Its sidecars were stamped
after the fact by `scripts/ml/stamp_provenance.py`, which records the missing
values as `null` rather than inventing them.

`ModelRegistry.register_experimental()` writes under `models/experiments/` with
a relaxed provenance requirement, so candidates can be built and scored before
they meet the full contract.

## Honest limits

- Code commit reproducibility is structurally unavailable: `D:\MalGuard` is not
  a Git repository. M9 does not create one — that is M11's decision to make.
- The four absent formats and the missing PE collection mean the pooled
  six-format split identities are unknown. Only APK and PDF splits are pinned.
- The 90/10 inner train/validation split was never persisted, so the validation
  data that drove early stopping cannot be reconstructed. Even a correct config
  would not make the recorded models re-derivable.
- `fully_reproducible` is a judgement made at registration time by whoever
  registers, and M9 does not attempt to verify that judgement independently.
  It is a claim with a named author, not a proof.
