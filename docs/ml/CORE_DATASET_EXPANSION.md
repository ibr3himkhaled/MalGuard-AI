# Core Dataset Expansion

**Milestone:** M12.1 · **Status:** integrated · **Date:** 2026-10-03
**Code:** `malguard/datasets/adapters/ember2024_adapter.py`, `malguard/ml/training/preparation.py`
**Artifact digest of the ingested corpus:** `sha256:ac6b33b3ddbc7e7803b58b1a007fb45d`

Every number in this document is measured from the corpus on disk. Nothing here is
quoted from a paper, a README or an earlier report.

---

## 1. What was already in place

The repository already had an EMBER2024 adapter (`ember2024_adapter.py`) and a
feature contract for its records. Neither had been run end to end, and both had
defects that only a real run would expose:

| Check | State before M12.1 |
| --- | --- |
| Dataset present on disk | none — no labelled corpus at all |
| Adapter could narrow PE subtypes | **no** — `file_type="pe"` pulled all three subtypes |
| Adapter could exclude the challenge set | **no** — 185 MB of all-malicious rows came with every fetch |
| Train / test / challenge separable | by filename only, untested |
| Row de-duplication | none |
| Record validity audit | none |

The consequence of the second row is the reason this section exists: asking the
existing adapter for `"pe"` fetches **Win32 + Win64 + Dot_Net**, and on HuggingFace
those three together are **23.1 GB**. The run decided on uses .NET, which is
**1.19 GB**. A 19× over-fetch for a corpus whose PE subtype is a parameter.

## 2. Candidates evaluated

Verified against the official dataset card (`joyce8/EMBER2024` on HuggingFace) and
against the published EMBER paper (Kretschmer et al., *EMBER: An Open Source
Dataset for Threat Intelligence*, 2024; dataset card version 2024 release).

| Candidate | Size | Licence | Labelled | Temporal split | Fit for this run |
| --- | --- | --- | --- | --- | --- |
| **EMBER2024 `.NET` (PE) + challenge** | **1.19 GB** | **Apache-2.0** | yes | **by construction** | **selected** |
| EMBER2024 `Win64` (PE) | 8.2 GB | Apache-2.0 | yes | by construction | viable, 7× the cost for a narrower arch |
| EMBER2024 full PE (all 3 subtypes) | 23.1 GB | Apache-2.0 | yes | by construction | viable, 19× the cost |
| EMBER2024 test split only | 2.0 GB | Apache-2.0 | yes | test only | **rejected** — cannot train on it |

### Why `.NET`

Three reasons, in order of weight:

1. **Size.** 1.19 GB against 8.2 GB and 23.1 GB. The corpus has to be re-derivable
   on a developer machine; a 23 GB fetch is not a thing a contributor will repeat.
2. **The extractor already matches.** EMBER2024's own features come from
   `thrember`/`pefile`, which is the extractor the existing v1.0.0 contract was
   written against. A different corpus with a different feature provenance would
   mean the extraction step is being validated at the same time as the model, and
   a regression in either is indistinguishable.
3. **The temporal split is real, not constructed.** EMBER2024's train weeks are
   weeks 1–52 and its test weeks are weeks 53–64. Splitting this corpus is
   therefore *forward-in-time by publication*, not a random shuffle that happens to
   be called a test split. Any random split of the train weeks would still be
   forward-in-time relative to the test weeks, because the whole train partition
   predates the whole test partition.

### What the choice costs

Stated plainly, because the corpus is narrow:

- **Managed code only.** .NET PEs are IL assemblies wrapped in a PE. They are not
  native C binaries. A model trained on this corpus is a **.NET malware detector**,
  and its measured performance does not transfer to Win32/Win64.
- **8.2 GB of Win64 sits unused.** If deployment targets native binaries, this
  corpus is a stepping stone and not the destination. Nothing in the code prevents
  a Win64 run: `pe_subtypes=("Win64",)` is the whole change.
- **Format-specific.** These are PE records. The APK and PDF paths are untouched by
  this milestone and remain covered only by the v1.0.0 universal contract.

## 3. Adapter changes

`Ember2024Adapter` gained two parameters. Both are validated, and both refuse
rather than widen:

```python
Ember2024Adapter(file_type="pe", pe_subtypes=("Dot_Net",)).download(
    dest=..., include_challenge=True
)
```

- **`pe_subtypes`** (constructor) — must be a non-empty subset of
  `("Win32", "Win64", "Dot_Net")`. An unknown name raises `ValueError`; so does an
  empty tuple, because an empty selection reads as "no restriction" and silently
  becomes a 23 GB fetch.
- **`include_challenge`** (`download`, defaults to `False`) — the challenge archive
  is 185 MB of **all-malicious** files that survived ~70 AV products. Fetching it
  by default would make every class-balance figure read off a fetch wrong, since
  the challenge rows carry no benign counterpart.

Both are pinned by tests in
`tests/unit/test_ml/test_pe_training_protocol.py::TestDatasetAdapter`.

## 4. What was fetched

```
datasets/ember2024/pe/raw/    128 files, 5.32 GB
  52  2023-09-24_..._Dot_Net_train.jsonl
  12  2024-09-22_..._Dot_Net_test.jsonl
  64  2023-09-24_..._challenge_malicious.jsonl
```

Partition assignment is read from the filename and is the only mechanism used.
`_test` is checked *after* `challenge`, because the challenge filenames also end
in `_test` and a naive `endswith` puts all 64 challenge files in the test split —
which would have silently tripled the test set with evasive samples.

The provenance digest `sha256:ac6b33b3…` is a SHA-256 over the sorted per-file
SHA-256 digests of all 128 source files. It is recorded in `provenance.json` for
every run, so two runs claiming the same dataset can be compared by hash rather
than by assertion.

## 5. Data quality audit — the headline finding

Run before any model was fitted. Every figure below is from
`experiments/exp-001-dotnet-pe/provenance.json`.

### 5.1 Rows are not samples

| | Count |
| --- | ---: |
| Physical rows in 128 files | **646,315** |
| **Distinct samples** (unique `sha256`) | **326,268** |
| Duplicate groups | 319,953 |
| Rows removed by de-duplication | **320,047 (49.5 %)** |
| Largest duplicate group | 4 |

Multiplicity distribution:

| Copies | Groups |
| ---: | ---: |
| 1 | 6,315 (exactly the challenge set) |
| 2 | 319,906 |
| 4 | 47 |

**Essentially every row in the corpus appears exactly twice.** This is the single
most consequential measurement in the milestone, and it has three consequences:

1. **Training on raw rows halves the effective sample size.** A report of "646k
   training samples" would have overstated the data by 2×.
2. **A naive random split leaks.** Both copies of a sample would land on opposite
   sides of the train/validation boundary for most samples, so validation would be
   partly scoring rows the model was fitted on. The reported validation number
   would be optimistic by an unknown amount.
3. **De-duplication must run before splitting, not after.** It does here — see §5.4.

De-duplication keys on the record's own `sha256`, i.e. the hash of the *file*, not
of the feature payload. Two genuinely different files that happen to flatten to
identical features are two samples; two rows with the same file hash are one.
Conflating those would have discarded real data and retained leakage.

### 5.2 Label conflicts

| | Count |
| --- | ---: |
| Groups labelled both ways | **0** |
| Rows dropped for conflict | 0 |

Zero, so the policy never fired. The policy is nonetheless implemented and tested:
a conflicting group is **dropped and listed**, never resolved by majority vote.
Majority vote would invent a label the corpus does not contain and would make the
conflict count look cleaner than it is. `drop_label_conflicts=False` is available
for auditing, and records the groups without removing them.

### 5.3 Validity and class balance

| Check | Result |
| --- | --- |
| Invalid rows | **0** (no reasons) |
| Rows missing `sha256` | 0 |
| Non-finite feature cells | **0** |
| Required-key violations | **0** |
| Feature names not in the contract | **0** |
| Zero-filled features per row | mean **0.117**, max **52** of 373 |
| Class balance, raw | 320,000 benign / 326,315 malicious |
| Class balance, de-duplicated | 159,953 benign / 166,315 malicious |

The class balance is near 50/50 by construction — EMBER2024 samples benign files to
match malicious counts per week — so no resampling is applied and none is needed.

### 5.4 Cross-split contamination

| Split | Physical rows | Distinct samples |
| --- | ---: | ---: |
| train + validation (weeks 1–52) | 520,000 | 260,000 → 221,000 / 39,000 |
| test (weeks 53–64) | 120,000 | **59,953** |
| challenge | 6,315 | 6,315 |
| **Cross-split duplicate samples** | — | **0** |

Zero, and zero is only a meaningful claim because de-duplication ran first. With
duplicates in place the same check returns a large number, since both copies of
most samples fall on different sides of any boundary.

Note the test partition is **59,953**, not the 60,000 implied by the dataset card's
per-week counts. The 47 quadruple-copy groups and the exact week boundaries account
for the difference. The measured number is the one reported; the card's is not
asserted as a target the run has to hit.

### 5.5 The challenge set is a separate thing

6,315 files that evaded roughly 70 antivirus products, all malicious by
construction. Two consequences:

- Its confusion matrix **always has TN = 0**, so MCC and ROC AUC are mathematically
  undefined there. They are reported as `nan`, not `0.0` — see §5 of
  `TRAINING_PROTOCOL.md`.
- The only informative number is **FNR**. It is a probe, not an evaluation split,
  and it is labelled `post_hoc_reporting` in the selection ledger so it can never
  be mistaken for a tuning signal.

## 6. Leakage-critical fields that are excluded

EMBER2024 records carry several fields that are label- or analyst-derived. **None is
a feature**, and this is enforced by a test rather than by convention:

| Field | Why it is excluded |
| --- | --- |
| `detection_ratio` | the label, restated as a real number |
| `family`, `family_confidence`, `group` | analyst judgement about the label |
| `capa`, `mbc`, `ttps`, `caps` | behaviour reports computed **only for malicious files** — their mere presence is a perfect label proxy |
| `week_id`, `first_submission_date`, `last_analysis_date` | collection time; a model reading these learns when it was asked, not what the file is |
| `label` | the target |

The `capa` case is the dangerous one and is worth stating explicitly: including
*capa results* as features would be direct label leakage, and including even an
empty-vs-present *capa block* would be worse, because EMBER only runs capa on
malicious samples. A model given that column would score near-perfectly and mean
nothing. A test asserts none of these names appears in the contract.

## 7. Limits of this dataset

- **Single arch (.NET), single format (PE).** Measured performance does not
  transfer to native PE, APK or PDF.
- **EMBER2024's own label provenance is a grey area.** Malicious labels come from
  AV verdicts over time and 6,315 of the challenge files are AV-*evasive* by
  construction, so the label set is biased toward what AV engines detect. A model
  trained on it inherits that bias.
- **The challenge set is not a random sample of anything.** It is the residue that
  defeated the labelling process. FNR on it measures performance on the hardest
  cases, which is useful, but the rate is not comparable to the test-split FNR and
  is not reported as if it were.
- **No training/validation carve-out of the test weeks.** Validation is taken
  entirely from the train partition, so the test weeks are never observed during
  model or threshold selection — but this also means the validation set does not
  exercise the forward-in-time shift the test set does. The validation figures are
  therefore optimistic relative to the test figures, which is visible in the
  results and is discussed in `TRAINING_EXPERIMENT_001.md`.

## 8. Reproducing the fetch

```bash
python -c "
from pathlib import Path
from malguard.datasets.adapters.ember2024_adapter import Ember2024Adapter
Ember2024Adapter(file_type='pe', pe_subtypes=('Dot_Net',)).download(
    dest=Path('datasets/ember2024/pe/raw'), include_challenge=True,
)
"
```

Expected result: **128 files, 5.32 GB**, digest
`sha256:ac6b33b3ddbc7e7803b58b1a007fb45d`. A different digest means different
bytes, and every provenance record for this corpus will carry the new one rather
than matching these.

## 9. See also

- `CORE_FEATURE_ENGINEERING.md` — what is computed from each record
- `TRAINING_PROTOCOL.md` — how the splits are built and guarded
- `TRAINING_EXPERIMENT_001.md` — the controlled run and its results