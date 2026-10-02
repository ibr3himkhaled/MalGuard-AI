# Dataset Cardinality Correction (M9.1)

**Status:** complete
**Scope:** local EMBER2024 APK + PDF corpora
**Evidence:** `docs/audit/evidence/m9_1/cardinality_verification.json`
**Tests:** `tests/unit/test_m9_1_cardinality.py`,
`tests/integration/test_m9_1_cardinality_evidence.py`

## What was wrong

M9 reported sample counts by counting JSONL lines. Those counts were correct
as *row* counts and wrong as *sample* counts. Every corpus file is the same
data written twice: the file is repeated end-to-end, so it contains two
identical halves.

Counting lines therefore reported each sample twice. The reports were
internally consistent and arithmetically correct for rows, but every downstream
consumer read the number as `n`, and `n` was inflated by a factor of exactly
2.0.

## What the data actually is

Measured over all 128 files, using both raw-line equality and canonical-JSON
equality as independent checks:

| Split | Format | Rows | Distinct samples | Multiplicity |
|---|---|---:|---:|---:|
| train | APK | 416,000 | 208,000 | 2.0 |
| train | PDF | 104,000 | 52,000 | 2.0 |
| test | APK | 96,000 | 48,000 | 2.0 |
| test | PDF | 24,000 | 12,000 | 2.0 |
| **total** | | **640,000** | **320,000** | **2.0** |

Corroborating properties, all asserted by the integration test:

- Multiplicity is exactly `2.0` for every one of the 128 files. Nothing is
  duplicated a different number of times.
- All 128 files match the pattern `two identical halves (file repeated
  end-to-end)`.
- `files_where_raw_and_canonical_disagree` is `0`, so the repetition is byte
  exact. There is no partial-duplicate case hiding underneath.
- Cross-split identical samples: APK `0`, PDF `0`.
- Cross-format identical samples: `0`.
- Labels stay balanced at both levels, so the duplication did not shift class
  balance and nothing was mislabelled.

Two independent implementations agree on the totals: the verifier above, and
the streaming deduplicator in `train_universal.py`, which reports
`520,000 -> 260,000` training and `120,000 -> 60,000` test. That is
corroboration rather than the same code counted twice.

## Why this matters and where it does not

**Unchanged.** Point estimates are unaffected. Duplicated rows carry identical
features and identical labels, so every model that was fitted on this data
learned the same function it would have learned from the deduplicated set. The
M9 metrics are not wrong. No model is being retired and no production artifact
was modified.

**Changed.** The effective sample size is `320,000`, not `640,000`. This
changes:

- confidence intervals and any variance estimate derived from `n`;
- power calculations and the minimum detectable effect;
- learning-curve plots and any "how much data would we need" reasoning;
- the `n` recorded in evaluation reports, where it had been read as sample
  size;
- any per-split budget allocation done on row counts.

The failure mode is the part worth naming: a duplicated corpus looks like a
larger, healthier dataset. Doubling `n` makes a result look more certain than
it is, and a duplication audit that reports "row count" in a field called
`num_samples` will never flag itself.

## The correction

`num_samples` now means distinct samples. Row counts are published separately
and are never silently converted.

| Concept | Field | Meaning |
|---|---|---|
| Distinct samples | `num_samples` | canonical-JSON dedup count |
| Physical rows | `num_rows` | lines in the file |
| Multiplicity | `duplicate_multiplicity` | `num_rows / num_samples` |
| Explanation | `duplicate_note` | prose, so a reader cannot misread the fields |

Touched surfaces:

- `malguard/datasets/validation.py` — duplicate identity, per-file and
  cross-file detection, multiplicity, balance.
- `malguard/datasets/base.py` — dataset metadata and validation reports.
- `malguard/common/types.py` — `DatasetMetadata` and health report fields.
- `malguard/datasets/pipeline/health_report.py` — health reporting.
- `malguard/api/schemas/__init__.py` and `malguard/api/routes/datasets.py` —
  the fields are exposed, so a consumer cannot be handed a bare `n`.
- `scripts/ml/stamp_provenance.py` — the inflated `n` key is now `rows`, with
  `distinct_samples` and `multiplicity` added.

Already corrected in place:

- `docs/datasets/DATASET_INVENTORY.md`
- `docs/datasets/DEDUPLICATION_REPORT.md`
- `docs/datasets/DATASET_COMPATIBILITY.md`

The count fields are computed in a single place and unit-tested against
synthetic inputs covering exact duplicates, non-identical rows that collide
after canonicalisation, cross-file overlap, and the 200,001-row boundary where
a chunked implementation would leak state between chunks.

## What is not corrected

The six-format pooled historical metrics are untouched by this document. They
cover `1,212,000` rows and the distinct count is unknown, because the
duplication structure of the other four formats was never measured. They are
preserved verbatim in `docs/audit/evidence/m9_1/historical_metrics.json`, marked
unverified and withheld, and are not published as validated results. See
`docs/ml/METRIC_PROVENANCE.md` and the M9.1 completion report.

The underlying corpus files were deliberately not modified. The duplication is
in the data as downloaded; rewriting 10 GB of protected corpus bytes to make
the numbers look right would destroy the evidence for this finding and would
breach corpus custody. The correction is in the reporting layer, which is where
the error actually was.

## Verifying this yourself

```powershell
.\.venv\Scripts\python.exe -m pytest tests\unit\test_m9_1_cardinality.py tests\integration\test_m9_1_cardinality_evidence.py -q
.\.venv\Scripts\python.exe scripts\datasets\build_manifest.py --check
```

The integration test reads only the committed evidence file and the corpus
filenames, so it runs in about two seconds. The corpus-gated tests skip
cleanly where the 10 GB corpus is absent.
