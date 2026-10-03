# `experiments/` — training run outputs

Output of `scripts/ml/train_pe_experiment.py`. **Nothing in here is an input to
production**, and nothing here is activated automatically. A model becomes live
only when a person calls `ModelRegistry.activate()` after reading the metrics.

## Tracked

| | |
| --- | --- |
| `metrics.json` | per-split confusion matrices and metrics, the candidate grid, the chosen threshold and how it was chosen, the artifact digest |
| `provenance.json` | dataset identity + digest, schema id, seed, label mapping, preprocessing steps, the full selection ledger, environment and library versions |
| `feature_set_comparison.json` | the paired v1.1.0-vs-v1.0.0 comparison (`--control-v1`) |
| `<run>.joblib` | the model artifact whose SHA-256 the reports quote |

## Not tracked

`cache/` — the vectorised feature matrix. **1.9 GB for the full run** (326,268 ×
373 float64), regenerable from the committed pipeline plus the committed dataset
digest, and keyed by schema id, dtype and row limit so a stale cache is detected
rather than silently reused.

`*.log` — console transcripts.

## Runs present

| Run | What it is |
| --- | --- |
| `exp-001-dotnet-pe/` | The full experiment. EMBER2024 `.NET` (PE) + challenge, 326,268 distinct samples. Test AUC 0.99735, MCC 0.95202, challenge FNR 0.08456. **Not activated.** |
| `exp-001-dotnet-pe-control-v100/` | The `--control-v1` arm: the v1.0.0 231-feature contract, same corpus, same split fingerprint, same winner. |
| `smoke-dotnet*/` | `--smoke` runs. They prove the pipeline executes in ~28 s and **their metrics are not results.** |

## Reading the output

`provenance.json` → `split.ledger` is the part to read first. It lists every
decision and the split it consulted. `test_access_count` should be `1`. If a
selection decision ever appears against `split: "test"`, the run is invalid and
`assert_test_untouched` will have refused to write it.

Full write-ups: [`docs/ml/`](../docs/ml/) —
`CORE_DATASET_EXPANSION.md`, `CORE_FEATURE_ENGINEERING.md`, `TRAINING_PROTOCOL.md`,
`TRAINING_EXPERIMENT_001.md`.