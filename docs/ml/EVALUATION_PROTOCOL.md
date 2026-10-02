# Evaluation Protocol (M9)

**Status:** complete. One command produces one machine-readable report.

## The reproduction command

```bash
# PDF held-out split
python -m scripts.evaluation.evaluate_model --model xgboost --format pdf

# APK held-out split
python -m scripts.evaluation.evaluate_model --model xgboost --format apk

# compare against the metrics recorded in the model sidecar, and write a report
python -m scripts.evaluation.evaluate_model \
    --model xgboost --format pdf --compare-sidecar \
    --out docs/audit/evidence/m9/pdf_evaluation.json

# effective sample size rather than raw row count
python -m scripts.evaluation.evaluate_model \
    --model xgboost --format apk --deduplicate --compare-sidecar
```

Exit code is `0` when every comparable metric is within tolerance, `1` on a
mismatch, `2` on a split-digest mismatch. That makes it a CI gate, not just a
report generator.

`--expect-digest <sha256>` pins the split aggregate. A silently swapped corpus
then fails instead of producing plausible numbers.

## What the command guarantees

**The split is hash-verified before anything is scored.** Every input file's
SHA-256 and the aggregate `split_digest` go into the report. The number of files
resolved is checked against the expected count for a named split; a corpus that
grew or shrank stops the run rather than being compared against metrics recorded
for a different split.

**Undefined metrics are `null`, never `0`.** ROC-AUC with one class present, F1
or precision with no predicted positives, FPR with no negatives — each is
reported as `null` alongside a `undefined` entry giving the reason. The M3
harness passed `zero_division=0`, which turns "cannot be computed" into a
confident `0.0`. A dashboard cannot tell those apart; this format can.

**The threshold is recorded**, with a `threshold_source` saying whether it came
from the artifact, a validation split, or the library default. Every rate in the
report is a function of it.

**The confusion matrix is explicit.** Cells are named (`true_positive`,
`false_positive`, …) and also given as a 2×2 with `rows: "true"`,
`columns: "predicted"`. sklearn's `confusion_matrix()` returns fewer than four
cells when only one class is present, so `ravel()` would silently mis-assign
them; the cells here are derived arithmetically and asserted to sum to `n`.

**Full metric set**, not just accuracy: precision, recall, F1, MCC, FPR, FNR,
TPR, TNR, ROC-AUC, and the four confusion counts.

**Comparison uses explicit tolerances** and reports the delta either way.
Counts use tolerance `0`; rates default to `1e-6` (overridable with
`--rate-tolerance`). A metric that cannot be reproduced locally is reported as
`undefined_locally`, not as a pass. The tolerances used are echoed into the
report.

## Current results

All four evaluations reproduce every comparable metric exactly
(`all_within_tolerance: true`, delta `0.0`):

| Split | Mode | n | Distinct | Compared | Matched |
| --- | --- | --- | --- | --- | --- |
| PDF | raw rows | 24,000 | 12,000 | 9 | 9 |
| PDF | deduplicated | 12,000 | 12,000 | 9 | 9 |
| APK | raw rows | 96,000 | 48,000 | 9 | 9 |
| APK | deduplicated | 48,000 | 48,000 | 9 | 9 |

Split digests: PDF `b7d040a417d79787a3e649cbeace91a2…`, APK
`519314356582038c…`. Both splits hash identically in raw and deduplicated mode —
deduplication changes which rows are scored, not which files were read.

## What is deliberately not compared

The sidecars' bare `test_accuracy`, `test_auc_roc`, … are **pooled six-format
figures over 1,212,000 rows**, of which only 640,000 rows (320,000 distinct
samples) exist here, and four of the six formats are absent entirely. Comparing a
single-format split against them would be comparing two different measurements.
The report lists them under `comparison.pooled_sidecar_metrics` with that
explanation, and does not treat them as checked.

The per-format class-A keys (`pdf_test_accuracy`, `apk_test_auc_roc`, …) *are*
compared, and are read from `provenance.metrics` — the top-level `metrics` block
holds only the pooled figures.

## The recorded-scope defect

Each class-A sidecar entry carries a scope string quoting the raw row count, e.g.
`"EMBER2024 PDF held-out test split (24,000 rows)"`. The audit established that
those 24,000 rows are 12,000 distinct samples. The report therefore includes a
`recorded_scope_audit` block:

```json
{
  "recorded_row_count": 24000,
  "distinct_samples": 12000,
  "row_count_is_inflated": true,
  "inflation_factor": 2.0
}
```

The sidecar is **not** edited. The mismatch is reported on every run so it cannot
be forgotten, and the finding is recorded in
[`DATA_LEAKAGE_AUDIT.md`](DATA_LEAKAGE_AUDIT.md).

## Presentation rules

`malguard/ml/metric_display.py` implements one rule so the footer, the models
page, the about page and the API cannot disagree:

- Evidence class **A or B** may be shown as a number, carrying its scope.
- **C or D may not** be shown as a headline number. The value is withheld and
  the reason is given instead.
- A **pooled** figure is never shown under a per-format label. The scope travels
  with the value, so "PDF 96.2%" cannot be rendered from a pooled measurement.
- A **generic** accuracy headline will not silently substitute a per-format
  number. If only per-format figures are reproduced, the headline is withheld and
  the per-format values appear where they are labelled with their format.

The raw `metrics` blocks in the sidecars and in `/api/v1/models/` are unchanged
for existing consumers; a `display` block is added alongside.

### What was changed

| Surface | Before | After |
| --- | --- | --- |
| `dashboard/templates/base.html` | `96.22% test accuracy` | withheld, with reason |
| `dashboard/routes.py::footer_stats` | read `metrics.test_accuracy` raw | resolved via `metric_display` |
| `dashboard/templates/about.html` | "Held-out accuracy / pooled, all 6 training formats" | resolved via `metric_display` |
| `dashboard/templates/models.html` | Precision/Recall/MCC with no evidence label | labelled, pooled values struck through |
| `api/routes/models.py` | raw `metrics` only | `display` block + response-level `caveat` |

## Known limitations

- XGBoost is the only model the CLI scores. LightGBM and random forest load fine
  but are not covered by the comparison tables, which are XGBoost's.
- The harness covers APK and PDF only. The pooled figures cannot be reproduced
  without the four absent formats.
- `--max-rows` produces a smoke check, not evidence; the report is not marked
  as partial, so do not file one as a result.
- The 1,212,000-row pooled metrics remain in the sidecars as class C. Removing
  them is a separate, explicitly-approved decision, not an M9 side effect.
