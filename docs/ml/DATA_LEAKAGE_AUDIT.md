# Data Leakage and Split Integrity Audit (M9)

**Status:** complete. Machine-readable evidence:
[`docs/audit/evidence/m9/split_integrity.json`](../audit/evidence/m9/split_integrity.json)

Reproduce with:

```
python -m scripts.evaluation.audit_split_integrity
```

Read-only. Exit code is non-zero if cross-split leakage is found, so this is
usable as a CI gate.

---

## Summary

| Question | Answer |
| --- | --- |
| Do train and test share any sample? | **No.** 0 shared distinct samples in both formats. |
| Are the splits internally duplicated? | **Yes, uniformly 2×.** Every row in all 128 files appears exactly twice. |
| Are there label conflicts? | **No.** 0 samples with contradictory labels. |
| Was the model selected on the test set? | **Yes.** `train_universal.py` picks the winner by `max(auc_roc)` on test. |
| Does preprocessing leak? | **No.** The flattener is a pure per-record function with no fitted state. |

Two high-severity findings and one medium. The duplication is a
**reporting defect, not a fabricated result** — see "Why the metrics still stand"
below, which is the most important section in this document.

---

## M9-LEAK-001 (high) — every row appears exactly twice

| Split | Files | Rows | Distinct samples | Inflation |
| --- | --- | --- | --- | --- |
| APK train | 52 | 416,000 | 208,000 | 2.00× |
| APK test | 12 | 96,000 | 48,000 | 2.00× |
| PDF train | 52 | 104,000 | 52,000 | 2.00× |
| PDF test | 12 | 24,000 | 12,000 | 2.00× |
| **Total** | **128** | **640,000** | **320,000** | **2.00×** |

The multiplicity histogram is `{2: N}` for every split with no exceptions: not
"most samples twice", but *every* sample exactly twice, in every one of the 128
files. Within any single file, distinct lines are exactly half the row count
(`2024-09-22_2024-09-28_PDF_test.jsonl`: 2,000 rows, 1,000 distinct).

This is a within-file duplication, not the same file stored twice. M8 already
removed the file-level duplication between `flat/` and `raw/`.

### Why the metrics still stand

Uniform duplication of every sample weights every sample equally, so it cannot
move a point estimate. Verified directly, in
`tests/integration/test_m9_split_integrity.py::TestRecordedMetricsSurviveDeduplication`:

| Metric | Recorded | Deduplicated | Delta |
| --- | --- | --- | --- |
| PDF accuracy | 0.9423333333333334 | 0.9423333333333334 | 0.0 |
| PDF ROC-AUC | 0.9801176388888889 | 0.9801176388888889 | 0.0 |
| PDF F1 | 0.9402314734841941 | 0.9402314734841941 | 0.0 |
| PDF MCC | 0.8868629431063326 | 0.8868629431063326 | 0.0 |
| APK accuracy | 0.8788125 | 0.8788125 | 0.0 |
| APK ROC-AUC | 0.9532965442708333 | 0.9532965442708333 | 0.0 |
| APK F1 | 0.8769539925965097 | 0.8769539925965097 | 0.0 |
| APK MCC | 0.7579709196157741 | 0.7579709196157741 | 0.0 |

So the M3/M8 **metric values are reproducible and remain valid**. What is wrong
is the **sample count attached to them**.

### What is actually affected

- Any confidence interval, standard error, or power calculation built on
  `n = 96,000` or `n = 24,000`. Those are 2× the effective sample size.
- The sidecar scope strings, which read "24,000 rows" and "96,000 rows".
- Any statement of the form "evaluated on N samples".
- Effective training set size: 208,000 distinct APK and 52,000 distinct PDF
  samples, not 416,000 and 104,000.

The reproducer reports both counts. `n` is the raw row count for parity with
previously recorded figures; `distinct_sample_digests` is the effective size, and
every report carries a warning when the two differ. `--deduplicate` scores each
sample once.

## M9-LEAK-002 (high) — model selected on the test split

`train_universal.py` selects the shipped model with:

```python
best = max(results, key=lambda r: r["auc_roc"])
```

where `results` holds test-split scores, then calls
`registry.activate(best_name, "1.0", "universal")` on the winner. The reported
`test_auc_roc` is therefore the **maximum of three optimistic estimates**, not a
clean held-out score, and the model that is served is the one that happened to
score best on the data it is then judged on.

This is independent of M9-LEAK-001 and is **not** fixed by deduplicating. It
cannot be fixed at all without retraining on a nested split. Already recorded in
each sidecar's `provenance.defects` by M8; M9 re-detects it mechanically from
the source so the audit and the artifact cannot drift apart.

## M9-LEAK-003 (medium) — M8's census was row-based

M8 correctly removed 194 duplicate files and reported 1,408,000 → 640,000 rows.
That census counted **rows**, so it inherited the 2× inflation. The corpus is
640,000 rows but 320,000 distinct samples.

`datasets/MANIFEST.json` is unchanged and still correct as a **file** manifest
(142 files, digest `2b92489b…`). It makes no row-count claim. Sample counts
belong in the leakage audit, not the file manifest.

## Checked and clean

**Cross-split overlap.** APK: 208,000 train vs 48,000 test distinct samples, 0
shared. PDF: 52,000 vs 12,000, 0 shared. The provider splits are genuinely
disjoint at the sample level, not merely at the filename level.

**Label conflicts.** Zero samples appear with contradictory labels. The
duplication is faithful duplication, not a labelling error.

**Preprocessing leakage.** `flatten_features()` is a pure function of one record
with no fitted state, no corpus-level statistics, and no normalisation learned
from data. There is no scaler to fit on train and apply to test, so the usual
preprocessing leak cannot occur. Recorded explicitly in
`PreprocessingConfig` (`normalization: "none"`, `missing_key_policy: "zero_fill"`).

**Feature-order consistency.** The sorted 231-key `FEATURE_NAMES` order is used
identically by the training flattener, the shipped flattener, and inference.
Schema ID `d0382dd831d6348a`.

## What is still unknown

- The four missing formats and PE were not audited; `E:/EMBER2024` is absent.
- The full six-format split's row identities are unknown, so cross-split overlap
  **cannot** be checked for the pooled corpus the shipped models were selected
  on. Only the APK and PDF provider splits are verified leak-free.
- `train_test_split(..., test_size=0.1, random_state=42, stratify=...)` runs
  *within* each format's concatenated data in `train_universal.py`. That inner
  split is not separately recorded, so its identities are not reproducible even
  for APK/PDF.

## Remediation

1. **Do not** retro-edit the sidecar `metrics` blocks. History stays as recorded;
   presentation is qualified instead (see `docs/ml/EVALUATION_PROTOCOL.md`).
2. Re-derive any published sample count from `distinct_sample_digests`.
3. Regenerating the corpus from source would resolve the duplication, but that
   is a data-pipeline change and is out of M9's scope — the finding is recorded
   so the decision is made deliberately rather than inherited.
4. M3b is the natural home for a retrain with a nested selection split. Not
   started; requires approval.
