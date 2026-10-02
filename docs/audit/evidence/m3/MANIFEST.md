# M3 Evidence Manifest

Evaluation evidence preserved in-repo during **M8** (2026-09-27).

## Why this directory exists

M3 (2026-09-26) produced legitimate, high-quality independent evaluation evidence.
The defect was not the evidence — it was **durability**: the harness, its metric
dump, and its sample dump all lived in a volatile OS temp directory
(`%LOCALAPPDATA%\Temp\opencode\mgaudit\`) outside the repository. They were not
version-controlled, were not in any checkpoint, and were subject to temp cleanup.

M8 copied them into the repository, made the harnesses repo-relative and
re-runnable, and regenerated the metric dump with hash binding. No dataset file
was modified.

## Files

| Path | Role |
|---|---|
| `scripts/evaluation/eval_heldout_split.py` | Held-out EMBER2024 split evaluation harness |
| `scripts/evaluation/collect_pe_evidence.py` | PE feature-parity / determinism evidence collector |
| `heldout_split_metrics.json` | Reproduced per-format metrics for `xgboost_v1.0` |
| `pe_inference_samples.json` | 12 signed Windows binaries: parity + prediction |

## Reproduction

```powershell
# full held-out splits (~45 s; read-only w.r.t. datasets/)
python -m scripts.evaluation.eval_heldout_split

# row-limited smoke check
python -m scripts.evaluation.eval_heldout_split 2000

# PE feature-parity / determinism evidence
python -m scripts.evaluation.collect_pe_evidence
```

## What the harness actually proves

1. **Flattener parity** — it AST-extracts `safe_float` / `flatten_features`
   directly out of `train_universal.py` and asserts the shipped
   `malguard.ml.universal_features.flatten_features` produces identical values
   on every real row (`flattener_diff_vs_training == []`).
2. **Service parity** — the shipped `InferenceService` single-row path is
   compared against the raw booster on sample rows
   (`inference_service_matches_bulk == true`).
3. **Split honesty** — it globs only `*_test.jsonl` under
   `datasets/ember2024/{pdf,apk}/raw/`, which training never reads.
4. **Hash binding** — each result records the model artifact SHA-256 and the
   feature-schema digest, so the numbers cannot silently drift from the artifact.

## Reproduction result (2026-09-27, full splits)

Bit-identical to the original M3 run.

| Split | n | accuracy | auc_roc | mcc | confusions (tp/fp/tn/fn) |
|---|---|---|---|---|---|
| PDF | 24,000 | 0.9423333333333334 | 0.9801176388888889 | 0.8868629431063326 | 10886 / 270 / 11730 / 1114 |
| APK | 96,000 | 0.8788125 | 0.9532965442708333 | 0.7579709196157741 | 41458 / 5092 / 42908 / 6542 |

Artifact binding: `xgboost_v1.0.joblib`
SHA-256 `a763c06f3bc03798d6916c335422baa17e650c7a3889a110cf706e7fc58c7ab8`.
Feature schema digest
`d0382dd831d6348adf52bf8e1dae08833855e71d5a1393b11f48c8f72cf778db`
(231 features).

## Scope limits (do not overstate)

- Covers **`xgboost_v1.0` only**. LightGBM and RandomForest were never run
  through this harness — their sidecar metrics stay class C.
- Per-format only (`pdf`, `apk`). There is **no** reproduced PE, ELF, DOC, or
  XLS number.
- The 12 PE samples are **signed Microsoft system binaries** — a legitimate
  class-0 smoke set, *not* a malware corpus. It proves the inference path works
  and is deterministic; it proves nothing about malware detection accuracy.
- Sidecar `xgboost_v1.0.json` reports 0.96218 accuracy / 0.99447 AUC on
  1,212,000 pooled rows. That is a **pooled multi-format** figure and does not
  match either per-format number above. See
  `docs/ml/METRIC_PROVENANCE.md`.

## The two non-reproducible features

`collect_pe_evidence.py` sections G/H demonstrate the root cause directly:

- Current shipped extractor: identical vector SHA-256 across
  `PYTHONHASHSEED` in `{1, 987654321, 31337}` — **deterministic**.
- Legacy training-time `hash()`: `hash('IMAGE_FILE_MACHINE_I386') % 65536`
  returns `18725` vs `52582` — **not deterministic**.

So `machine` and `subsystem` (2 of 231) are not exactly reproducible. They are
not dead weight either — `subsystem` carries `426449.4` total split gain, and
`machine` is a contract feature. M8 documents this deviation rather than
silently changing feature values, because changing them would invalidate the
shipped models.
