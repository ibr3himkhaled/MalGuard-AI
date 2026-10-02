# PE Evaluation Status (M9)

**Status: not evaluable. No retraining started.**

`PE_EVALUATION_READINESS.md` (M8) characterised the extractor. M9 audited PE
provenance and compatibility specifically, and the conclusion is unchanged and
now formally recorded. This document is deliberately short: it records why PE
cannot be evaluated, not a plan to work around it.

## Blocking finding: there is no PE evaluation corpus

| Path | State |
| --- | --- |
| `datasets/ember2024_pe/` | **does not exist** |
| `datasets/ember2024/pe/raw/` | exists, **empty** |
| APK and PDF canonical rows | present, 640,000 rows / 320,000 distinct |

The PE slice of the pooled figure has no data behind it locally. Not a
small sample — none. So the question "how well does the model do on PE?" cannot
be approached empirically, and no amount of careful methodology substitutes for
the rows.

## What exists instead: 12 benign System32 binaries

`docs/audit/evidence/m3/pe_inference_samples.json`, from
`scripts/evaluation/collect_pe_evidence.py`. Twelve legitimate Microsoft binaries
(`kernel32.dll`, `ntdll.dll`, `cmd.exe`, `shell32.dll`, `advapi32.dll`, …),
all clean.

All 12 predict benign, confidence `0.0013`–`0.0036`. A model that labelled
everything benign would score identically on this set. It is extractor
characterization, not evaluation, and M8's category-error warning stands.

What it does establish: the extractor runs on real PE images, all 55 required
contract keys are present, the bulk and single-row vectorization paths agree to
`1e-6`, and extraction is deterministic across `PYTHONHASHSEED` values.

## Feature and schema compatibility

| Item | Value | Status |
| --- | --- | --- |
| Contract schema ID | `9e8169dd826762ec` | distinct namespace from the feature schema |
| Feature schema ID | `d0382dd831d6348a` | matches the shipped models |
| Required keys present | 55/55 on all 12 samples | pass |
| PE flattener output width | 240 keys | 231 in `FEATURE_NAMES` |
| `machine`, `subsystem` | were derived from salted `hash()` | fixed, now deterministic |

The 240-vs-231 gap is not a mismatch: the extra keys are not in the 231-feature
contract and are dropped at the model boundary. The feature schema ID agreeing
is the check that matters, and it does.

The `machine`/`subsystem` deviation is fixed. It was worth fixing because the
extractor's cross-process determinism could then be *measured* rather than
assumed, and that measurement is preserved. The remaining
`diff_vs_reference: ["machine", "subsystem"]` on the 12 samples reflects
comparison against the pre-fix reference, not an open defect.

## The PE slice of the pooled metric

The sidecars record per-format metrics for PDF and APK only. The PE contribution
exists solely inside the pooled six-format figure — 1,212,000 rows, class C,
unreproducible here. There is no way to isolate the PE contribution from a
pooled number even if the other five formats were present. M9 did not estimate,
extrapolate, or back out a PE accuracy. That number does not exist.

## Preconditions before PE evaluation is possible

None of these are M9 work; they are the honest dependency list.

1. A labeled PE corpus with a recorded dataset identity and per-file hashes.
2. A documented label definition (what counts as malicious, what the ground
   truth actually is), and agreement on the train/test boundary.
3. A recorded split identity, so results are reproducible under the contract
   above.
4. A decision on the training timeline: the shipped model was trained on a PE
   slice that is no longer present, so either it is retrained on the new corpus
   or the new corpus is scored against a model trained on data nobody has.

Item 4 is the one most likely to be underestimated. Even with a perfect corpus,
evaluating the current model against a *different* PE distribution measures
generalization across a distribution shift, not reproduction. That may be the
right experiment, but it has to be labelled as such rather than reported as
"PE accuracy".

## What M9 did not do

- Did not create a PE corpus, synthetic or otherwise.
- Did not retrain, fine-tune, or register any model.
- Did not produce a PE accuracy, FPR, or threshold.
- Did not modify the PE extractor or the shipped model.
- Did not present extractor characterization as evaluation.

Recreating the original PE training slice is a dataset-recovery question, not an
ML one, and it depends on sources outside this repository. If the corpus cannot
be recovered, the correct outcome is a permanent, documented gap in the PE
claim — not a number.
