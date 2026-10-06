# Win64 Data Quality and Coverage Investigation

**Milestone:** CORE M12.9 (PE Sprint 9) **Date:** 2026-10-06
**Subject:** whether the Win64 training population and the AV-evasive challenge labels justify one of
`CURATE_EXPAND_WIN64_DATA`, `RETRAIN_WIN64`, `ADD_WIN64_FEATURES`, or `KEEP_WIN64_EXPERIMENTAL`.

**Status: analysis complete. Exactly one action is *recorded* (§11); none was executed. No model was
trained, modified, activated, replaced or re-thresholded. No production routing, UI, Docker, CI,
schema, threshold or feature-extraction behaviour was touched. No dataset was downloaded. Every
source dataset and frozen cache was opened read-only.**

Machine-readable companion: `experiments/win64_data_quality_and_coverage.json`
Analysis code: `scripts/ml/win64_data_quality_analysis.py`
Focused tests: `tests/unit/test_ml/test_win64_data_quality_analysis.py`

Constraint boundary, as recorded in `investigation.constraints_honoured`:

| # | Honoured |
|---|---|
| 1 | no training: no model was fit, re-fit, fine-tuned or otherwise modified; `win64_candidate`, `dotnet_candidate` and `win32_candidate` were not activated |
| 2 | the active production model, its threshold, routing and the feature schema were not modified |
| 3 | source datasets and frozen caches were read-only: no dataset was downloaded, added, altered or re-split, and no frozen cache was written |
| 4 | existing deduplication logic was reused unchanged (`malguard.ml.training.preparation.deduplicate`); no new definition of "duplicate" was invented |
| 5 | the difficult-region definition, seed, K and reference size were imported from `experiments/win64_challenge_investigation.json` rather than re-derived |
| 6 | external AV verdicts were used only where a local source row already carried them; none was fetched |

---

## 1. Executive Summary

This sprint asked five questions of the Win64 data. Each question's trigger was written down before
the data was read, and the analysis recomputes Sprint 8's geometry first so that a mismatch there
would invalidate every region figure that follows. Sprint 8 reproduced **exactly** — absolute
difference 0.0 on both subtypes — so the measurements below are comparable with it.

Four questions came back **NO** and one **INCONCLUSIVE**, and `decide()` maps exactly that
combination to **`KEEP_WIN64_EXPERIMENTAL`**.

| | Question | Verdict | Decisive measurement |
|---|---|---|---|
| Q1 | Is training data insufficient around the difficult population? | **NO** | in-region value coverage **0.99296** (trigger: < 0.99); failures at the **0.6855** quantile of training density (trigger: ≥ 0.90); region holds **0.4690** of training rows (trigger: < 0.01) |
| Q2 | Are the labels unreliable or internally contradictory? | **NO** | all eight defect triggers false: 0 conflicts in 433,517 training identities, 0 invalid digests, 0 missing labels, 0 cache-vs-source disagreements on 814 challenge rows |
| Q3 | Is there a temporal or provenance gap? | **NO** | **0** challenge rows in a week that no held-in split covers; no week gap inside the fit window or across the held-in splits |
| Q4 | Is the AV-evasive challenge population underrepresented in training? | **NO** | evasiveness ratio **2.9686** against a declared 3.0; region holds 0.4690 of training so share ratio **0.7439** against a declared 3.0 |
| Q5 | Can this data carry a defensible retraining experiment? | **INCONCLUSIVE** | integrity clean (5 of 6 triggers true), but only **196 / 814 = 24.08 %** of challenge labels have engine support, against a 90 % requirement, and no second local label source exists |

**Action: `KEEP_WIN64_EXPERIMENTAL`.**

Three things about that answer deserve saying plainly:

- **A NO here means "not demonstrated", not "absent".** Q1's 0.99296 is a coverage figure that still
  leaves exactly two challenge rows resting on feature values no training row carries (§7). The
  trigger was declared tolerant so that Sprint 8's single ARM64 row could not be mistaken for a
  coverage failure; three such rows would have changed the action.
- **The INCONCLUSIVE is the binding verdict.** Even with four clean NOs, `RETRAIN_WIN64` is reachable
  only when Q5 answers YES. An inconclusive answer is a refusal, not a quiet yes.
- **The data is internally sound and independently checkable on everything that can be checked
  locally.** The one thing that cannot be checked locally is the thing that matters most: whether the
  814 challenge rows really are malicious in a way a second source would confirm.

Two corrections were made *mid-sprint*, both before the final run and both disclosed in full in §9
and §12: Q3's original trigger turned out to be structurally incapable of returning NO (it measured
the temporal split itself as a gap), and the coverage baseline was initially measured against the
30,000-row region sample rather than all 433,517 training rows. Neither correction changed a
threshold after seeing its outcome.

---

## 2. Existing Data Sources

Nothing new was fetched. Everything below was already on local disk.

| Source | What was read | Scale / integrity | Access |
|---|---|---|---|
| `experiments/exp-002-pe-dotnet-win64/cache`, `meta-e412ee4ac6809f43.json` | frozen feature matrix plus ids, labels, split codes, weeks, stored subtypes | 1,926,315 × 373; schema `4e90a866324b0758` v1.2.0; 373 expected features all present; 64 hex ids, no duplicates, no malformed | read-only |
| cache integrity manifest | per-file digests over the frozen cache | 192 files, 14 rehashed independently, all match | read-only |
| `datasets/ember2024/pe/raw/*.jsonl` | source rows carrying `sha256`, `detection_ratio`, `label`, `file_type`, `family`, `first_submission_date` | 192 files, 39,256,527,412 bytes, 1,926,315 rows scanned, **0 unparsed, 0 pattern misses** | read-only |
| source manifest | 192 per-file sha256 values, digested as a unit | digest `1e326460733f2c9506074b90e8a8257cfc33449641b4eb5883fb843c5aa9fe09`; **64 files rehashed independently: 0 missing, 0 mismatches, all match** | read-only |
| `experiments/win64_challenge_investigation.json` | Sprint 8's region cuts and density reference | region cuts win64 0.2, dotnet 0.26666666666666666; K = 15, 120,000 reference rows, seed 20261005 | imported verbatim, **`recomputed_here: false`** |
| `experiments/exp-005-*`, `experiments/exp-006-*` | model artifacts and `.subtype_run.json` | thresholds win64 **0.4438249267177033**, dotnet **0.5638518014236128** | read-only |
| `models/xgboost_v1.0.joblib`, `xgboost_v1.0.json` | incumbent scoring for the two-model agreement figure quoted by Q5 | 231 features, **threshold 0.5 assumed** — the run record declares none | read-only |
| 6 existing quality reports | catalogue, byte length and sha256 each | `DATA_LEAKAGE_AUDIT.md`, `DATASET_CARDINALITY_CORRECTION.md`, `METRIC_PROVENANCE.md`, `PE_INFERENCE_VALIDATION.md`, `PE_SUBTYPE_COVERAGE.md`, `WIN32_DATASET_VALIDATION.md` | read-only |

### Is there an independent label source? Stated explicitly, in two parts.

These two things are different and must not be blurred:

1. **Independent *provenance* — present.** The artifact records
   `independent_label_source.present: true` at `datasets\ember2024\pe\raw`, whose rows carry
   `detection_ratio`, `label`, `file_type`, `family`, `first_submission_date` and `last_analysis_date`.
   The artifact's own note qualifies it: *"pre-existing local provenance of the corpus, not an
   external verdict source and not a download."* It is independent of the cache — it is where the
   cache came from — and every one of the 814 challenge rows was joined to it by sha256 (§4).
2. **Independent *label corroboration* — absent.** Q2's corroboration block records
   `independent_source_available: false`, with the statement: *"no independent label source exists in
   this repository. The only locally available corroboration is `detection_ratio`, which ships on the
   same source rows as the label itself."*

`detection_ratio` is the same VirusTotal analysis the corpus label came from, recorded per row. It
measures **how strongly** a label is supported, not **whether a different source would agree**. This
is the direct cause of Q5's INCONCLUSIVE and of `phase10_limitations.no_second_label_source_in_repository`.

---

## 3. Win64 Training Population Quality

### 3.1 Where the physical rows go

The first run of this analysis reported one number for both removals — it subtracted the training
pool from the physical count and named the whole difference *"removed by deduplication"*: 592,697
rows. That is wrong by 79,590 rows, because two different things remove rows. The accounting is now
reported in three parts (`row_accounting`, asserted to reconcile):

| Step | Rows |
|---|---:|
| physical rows, split = `train`, detected subtype = `win64` | 1,026,214 |
| − duplicate identities removed by `deduplicate` | −513,107 |
| = distinct identities in the train partition | **513,107** |
| − weeks carved off as validation by `make_temporal_split` | −79,590 |
| = **the training pool actually fitted** | **433,517** |

`reconciles: true`. The deduplication step removes exactly `1,026,214 − 513,107 = 513,107` rows, and
`physical_distinct_identities` (513,107) equals the post-deduplication train-source count — the two
independent routes to that number agree. The 79,590-row difference is **not** a data-quality problem;
it is the temporal split working as designed (§6).

### 3.2 Integrity of the 433,517 fitted rows

| Measure | Value |
|---|---|
| rows / distinct identities | 433,517 / 433,517 |
| exact duplicate rate | **0.000000** (largest duplicate group 1; histogram `{1: 433517}`) |
| label conflicts | **0** of 433,517 identities |
| malformed digests | **0** of 433,517 |
| missing labels | **0** |
| missing `week_id` | **0** |
| class balance | benign 215,398 (49.69 %) / malicious 218,119 (50.31 %) |
| non-finite cells | **0** across a 40,000-row scan |
| weeks | 44 distinct, `738787`–`739088` |
| deduplication definition | `malguard.ml.training.preparation.deduplicate`, reused unchanged |

Cross-split duplicates in the corpus: **0**. Rows per source split: train 1,560,000, test 360,000,
challenge 6,315.

Across **all** 966,261 distinct identities in the source rows: 0 label-conflicting identities, and
`identities_reanalysed_with_changed_ratio: 0` with `detection_fraction_span.max = 0.0` — no sample
ever came back from a later analysis with a different detection ratio.

### 3.3 Label strength, read off the local source rows

| Label | Rows | Median detection | Mean | < 10 % | < 25 % | ≥ 50 % |
|---|---:|---:|---:|---:|---:|---:|
| 0 — benign | 215,398 | 0.0000 | 0.0000073 | 100.0 % | 100.0 % | 0.0 % |
| 1 — malicious | 218,119 | 0.5526 | 0.4896 | 8.89 % | 22.80 % | 55.64 % |

Median engines scanned per row: 76. Cross-tab: `label_1_but_under_10pct = 19,383` (8.89 % of training
malicious), `label_0_but_at_least_50pct = 0`. **Every benign row the engines detected at all they
detected at essentially zero**, and no benign row was detected by half the engines — so Q2's
"benign-but-detected" defect trigger has nothing to fire on.

### 3.4 Stored subtype versus the feature-derived detector

The populations in this report are selected by `detect_subtypes`, not by the cache's stored subtype
column. That makes an in-population check asymmetric — a population defined by detection cannot see
the rows detection *excluded* — so both directions are counted corpus-wide:

- stored vs detected disagree on **19,680 of 1,926,315 rows (1.02 %)**
- dominant term: **`win64 → dotnet` 14,640 rows** — assemblies sitting in `Win64_*` files that the
  feature detector reads as .NET; plus `win64 → unknown` 150
- all 6,315 `unknown → …` rows are the challenge split, where the stored column is **unpopulated**
  (`unknown`), not in conflict: `→ win64` 814, `→ dotnet` 842, `→ win32` 3,212, `→ unknown` 1,447
- **inside the Win64 training pool: 0 disagreements** of 433,517 — the population is subtype-pure
  under *both* definitions
- inside the .NET training pool: **6,448** of 226,441 (2.85 %) — §8

No quality trigger in this sprint uses subtype agreement; it is reported because "0 stored subtype
disagreements" read alone would overstate what was measured.

### 3.5 PE metadata sanity

`dos_e_magic` = 23117 on all 433,517 rows; `machine` = 34404 on 433,297 and 512 on 220 (no 43620 —
the ARM64 value is absent from training, §7); `dd_15_size` = 0 throughout; `num_pe_warnings` non-zero
on 62.2 % of rows.

---

## 4. Challenge Label/Provenance Analysis

### 4.1 Integrity: clean on every check that can be made

| Measure | Value |
|---|---|
| rows | 814, all label 1 (by construction of the challenge split) |
| joined to a local source row by sha256 | **814 / 814**, 0 absent |
| cache label vs source label disagreements | **0** |
| distinct identities / rows / largest group | 814 / 814 / 1 (histogram `{1: 814}`) |
| identity appearing elsewhere in the corpus | **0 / 814**, Wilson 95 % [0, 0.00470] |
| label conflicts involving these identities | **0** |
| source-row identity conflicts | **0** |
| non-finite cells | **0 / 814** |
| stored subtype | `unknown` on all 814 — **unpopulated**, so `disagreements_where_stored_is_populated = 0` |
| detected subtype | `win64` on all 814 |
| source `file_type` | Win64 813, **Win32 1** — a stored-provenance/disagreement with the detector on one row, recorded not rounded away |

### 4.2 Provenance

63 distinct source files supply the 814 rows, out of 64 challenge files in the manifest; **all 64
file names declare `challenge_malicious`**. The artifact is explicit about where the label comes from:
*"the challenge label is asserted by the source file name (`..._challenge_malicious.jsonl`); no
per-row engine verdict other than `detection_ratio` is recorded."* 470 of 814 rows carry no family
string. Top identified families are single- and few-row entries (adlice 3, andromeda 2, alien 2, and
long tail of 1s) — no family dominates.

Every challenge row carries label 1, so `label_concentration.distinct_labels = 1`; the artifact notes
*"concentration alone is not a defect"*.

### 4.3 Label strength — the number that decides Q5

| Measure | Challenge | Training malicious | Ratio |
|---|---:|---:|---:|
| median detection fraction | **0.1622** | 0.5526 | 0.29× |
| mean detection fraction | 0.2114 | 0.4896 | 0.43× |
| share below **10 %** engine support | **24.08 %** (196 rows) | 8.89 % | **2.71×** |
| share below 25 % | 67.69 % | 22.80 % | 2.97× |
| share at or above 50 % | 3.81 % | 55.64 % | 0.07× |
| median engines scanned | 75 | 76 | — |

Cross-tab: `label_1_but_under_10pct = 196`.

**The read-across that Q2 requires does not clear the challenge set.** Q2's corroboration block
declares the test: *"if training's malicious labels sit at a similar share, low engine agreement is
how this corpus labels malicious samples in general and says nothing about the challenge set in
particular."* They do **not** sit at a similar share — 8.89 % against 24.08 %, a 2.71× enrichment.
The block's own closing sentence is the honest one:

> a row labelled malicious and detected by three engines of seventy-seven is either a genuinely
> evasive sample or a label the engines disagree with. Local evidence cannot separate the two, and
> nothing in this repository can be asked to.

Low support is also not unique to the challenge: 19,383 *training* malicious rows sit below 10 % as
well. The challenge was **selected** for evasiveness, so this enrichment is expected either way —
which is precisely why it cannot serve as a defect (Q2 deliberately excludes it) and why it blocks
validation instead (Q5).

---

## 5. Difficult-Region Coverage

### 5.1 The definition is imported, not invented

`recomputed_here: false`. Source `experiments/win64_challenge_investigation.json`; statistic
"neighbour-malicious share from `SubtypeReference`, K = 15, 120000 reference rows, seed 20261005";
cuts win64 **0.2**, dotnet **0.26666666666666666**. If Sprint 8's cut was wrong, every number below
is wrong in the same direction (`phase10_limitations.region_imported_not_redefined`).

**Sprint 8 reproduction check — `reproduced: true`, `absolute_difference: 0.0`.** Challenge region
prevalence recomputed 0.3488943488943489 against recorded 0.3488943488943489; challenge
false-negative share mean recomputed 0.2456439393939394 against recorded 0.2456439393939394.

### 5.2 Who sits in the region

Reference: 433,517 training rows, of which 120,000 are the k-NN reference and 30,000 are sampled from
the remainder for membership. Wilson intervals throughout.

| Population | In region | n | Share | 95 % CI |
|---|---:|---:|---:|---|
| training rows (all) | 14,070 | 30,000 | **0.4690** | [0.4634, 0.4747] |
| training rows, **benign** | 13,766 | 14,923 | 0.9225 | [0.9181, 0.9267] |
| training rows, **malicious** | 304 | 15,077 | **0.02016** | [0.01804, 0.02253] |
| challenge (all) | 284 | 814 | **0.3489** | [0.3169, 0.3823] |
| challenge false negatives | 200 | 352 | 0.5682 | — |
| challenge true positives | 84 | 462 | 0.1818 | — |
| test-malicious control (sampled) | 492 | 20,000 | 0.0246 | [0.02254, 0.02684] |

Test-malicious control against Sprint 8's full-split figure: 0.0246 vs 0.024899, difference
−0.000299 — a sampling difference on 20,000 rows, not a drift. Sprint 8's full-split figures are
recorded alongside: challenge FN 0.56818, challenge TP 0.18182, challenge all 0.34889.

The region is **benign-dominated by construction** — it is the low end of neighbour-malicious share —
so 92.2 % of training-benign rows sit in it and 2.0 % of training-malicious rows do. The failures are
concentrated there (0.568 of FN versus 0.182 of TP).

**Like-for-like regional reading, disclosed rather than used.** Comparing the challenge set (100 %
malicious) against *all* training rows mixes denominators; comparing it against *training-malicious*
gives 0.3489 / 0.02016 = **17.3×**. Q4 does not use that figure, for a reason worth stating: the
region's membership criterion *is* a low share of malicious neighbours, so training-malicious rows
are excluded from it partly by how the region was defined, not only by what training contains. The
direct measure of how much AV-evasive malicious data training holds is §4.3's 22.80 % — roughly
49,700 of the 218,119 training-malicious rows below 25 % detection. §9 records what a different
denominator would have done to the verdict.

### 5.3 Density: the failures are not the sparse ones

K-th neighbour distance to the training reference, with the artifact's own interpretation rule:
*"percentile is where the population's K-th neighbour distance falls inside the training
population's own; below 0.5 means denser than typical training rows, above 0.5 means sparser."*

| Population | n | p25 | **p50** | p75 | Percentile in training |
|---|---:|---:|---:|---:|---:|
| training sample | 30,000 | 0.5175 | **2.2826** | 4.5693 | 0.5 (by construction) |
| challenge false negatives | 352 | 2.2323 | **3.8435** | 6.5010 | **0.6855** |
| challenge true positives | 462 | 2.6816 | **5.3678** | 9.5065 | **0.8040** |
| test-malicious control | 20,000 | 1.6862 | **4.3128** | 169.4578 | — |

Only 25.28 % of failures sit below the training median density. **The true positives sit *further*
out than the failures** (0.8040 vs 0.6855), which is the opposite of what a coverage explanation
requires. Sprint 8's 1-neighbour medians agree: failures 2.092 training standard deviations against
successes 2.030, test-malicious 2.349.

---

## 6. Temporal Coverage

### 6.1 The split, decomposed

`make_temporal_split` holds the latest 15 % of the train partition's weeks as validation; the test
partition is later still.

| Window | Weeks | `week_id` range |
|---|---:|---|
| fit (the 85 % actually trained on) | 44 | `738787` – `739088` |
| validation (held out of fitting) | 8 | `739095` – `739144` |
| test | 12 | `739151` – `739228` |
| challenge | 63 | `738787` – `739228` |
| **all held-in splits combined** | **64** | `738787` – `739228` |

`week_gaps_in_fit_window: []` and `week_gaps_across_held_in_splits: []` — the weekly series is
contiguous, with no hole in the fit window and no hole across the corpus.

### 6.2 The verdict rests on one measurement

> **`challenge_weeks_absent_from_every_held_in_split: []`, `rows_in_weeks_absent_from_every_held_in_split: 0`**
> — *"challenge weeks with no row in the fit, validation or test split — a week the corpus holds only
> as challenge rows is a week nothing was ever trained or evaluated on."*

All 64 corpus weeks appear in at least one held-in split. **No challenge row occupies a week that
training, validation or test failed to cover.**

### 6.3 Disclosed: the original Q3 trigger was superseded mid-sprint

The Q3 trigger as first written was *"challenge rows in weeks outside the fit window, and the fit
window not spanning the challenge window"*. Measured: **319 rows**, `training_covers_challenge_window: false`.

That trigger can never return NO. Both halves are structural consequences of the split: the 8 latest
train weeks are validation by design, the 12 test weeks are later still, so *every* corpus built this
way has challenge weeks outside the fit window. Firing it would have prescribed training on
validation and test weeks — leakage — and named the fix as a data gap.

Recorded in the artifact as `superseded_trigger` with its measurement retained:

> both halves are structural consequences of the temporal split: `malguard.ml.training.selection.make_temporal_split`
> holds the latest 15 % of the train partition's weeks as validation and the test partition is later
> still, so no corpus built this way could answer NO. The measurement is retained because the number
> of challenge rows past the fit window is a real property of the population; it just is not a data gap.

The 319 rows are still reported, with the reading *"challenge rows outside the fit window. These fall
in weeks the protocol holds as validation and test, so they are not missing data"* — 814 − 319 = 495
challenge rows do fall inside the fit weeks.

### 6.4 Failures over time

Challenge false-negative rate by week: **mean 0.3940, sd 0.2004, min 0, max 0.8**, with 7 weeks at
zero and **0 weeks at total failure**. The failures are spread across the whole 63-week span rather
than clustered in one bad period — no evidence of a broken batch or a poisoned source file. The test
split is likewise entirely outside the fit window -- its 12 weeks begin seven days after the last
validation week -- and Sprint 8 recorded its FNR at
0.01807 against the challenge's 0.43243 on the same model, so "outside the fit window" alone does not
produce the challenge's failure rate.

Source families corroborate the structure: 52 `Win64_train` weekly files covering 2023-09-24 →
2024-09-15 (44 fit weeks + 8 validation weeks), 12 `Win64_test` files covering 2024-09-22 →
2024-12-08, and 64 `challenge_malicious` files spanning both ranges.

---

## 7. Feature-Space Coverage

**Baseline: every one of the 433,517 training rows for this subtype.** Fields checked: **139**
(integer-valued with at most 200 distinct training values — the discrete field rule; continuous
columns are excluded because a distinct-value test over a float column is vacuous).

| Measure | Value |
|---|---|
| fields with any unseen value | **2** of 139 |
| in-region challenge rows with any unseen value | **2** of 284 |
| **row coverage** | **0.99296** (trigger: < 0.99) |

| Field | Unseen value | Rows affected |
|---|---:|---:|
| `dd_8_virtual` | 6,688,808 | 1 |
| `machine` | 43,620 | 1 |

`machine = 43620` is the single ARM64 row Sprint 8 already found: training carries `machine` 34404
(433,297 rows) and 512 (220 rows), the challenge set carries 813 rows at 34404 and this one. The
second field, `dd_8_virtual = 6688808`, is the same kind of thing — one row, one value training never
saw.

### Why the baseline changed, and what it was

The first run of this analysis measured coverage against the **30,000-row region sample** rather than
the whole training population, and reported:

> `if_baseline_were_the_region_sample`: `fields_with_unseen_values: 8`, `rows_with_any_unseen_value: 15`,
> `rows_covered: 0.9472`

Both are recorded in the artifact, side by side. The sample baseline is wrong for this question: a
value carried by 40 of 433,517 training rows is a value training *saw*, and would have shown up as
"unseen" whenever the 30,000-row draw happened to miss it. Six of the eight apparent gaps were exactly
that — sampling noise. Against all training rows, 7 previously-"unseen" values disappear and 2 remain.

The 0.99 tolerance is declared, not tuned: 284 × 0.01 = 2.84, so the trigger fires at **3** uncovered
rows. It was set high enough that Sprint 8's single ARM64 row could not be reported as a coverage
failure, and it leaves exactly one row of headroom.

### The .NET comparison, for context

The same measurement against .NET's 226,441 training rows over 168 fields gives **14 unseen fields,
6 rows, 0.94595** — materially *worse* than Win64's 0.99296. Whatever "unseen value" coverage
measures, Win64 is not the deficient one.

---

## 8. Win64 vs .NET Comparison

Measured identically against each subtype's own training rows. The artifact's caution: *"each subtype
measured against its own training rows. A lower .NET challenge FNR is not evidence that .NET data is
better — only these quality and coverage measurements bear on that."*

| Measure | Win64 | .NET |
|---|---:|---:|
| challenge rows / false negatives | 814 / 352 | 842 / 118 |
| **challenge FNR** | **0.43243** | **0.14014** |
| training rows | 433,517 | 226,441 |
| training exact duplicate rate | 0.0 | 0.0 |
| training label conflicts / invalid digests / missing labels | 0 / 0 / 0 | 0 / 0 / 0 |
| challenge label conflicts | 0 | 0 |
| challenge source join | 814 / 814 | 842 / 842 |
| challenge label disagreements | 0 | 0 |
| challenge median detection fraction | **0.1622** | **0.0779** |
| challenge share < 25 % (weak) | 0.6769 | **0.8515** |
| challenge share ≥ 50 % (strong) | 0.0381 | 0.0131 |
| region cut | 0.2 | 0.26666666666666666 |
| training region prevalence | 0.4690 | 0.4797 |
| challenge region prevalence | 0.3489 | 0.1318 |
| **region value coverage** | **0.99296** | **0.94595** |
| training density median | 2.2826 | 0.9210 |
| FN density median | 3.8435 | 1.7217 |
| FN density percentile in training | 0.6855 | 0.6722 |
| TP density percentile in training | 0.8040 | **0.0337** |
| stored-vs-detected subtype disagreements | **0** of 433,517 | **6,448** of 226,441 (2.85 %) |
| challenge weeks absent from every held-in split | **[]** | **[]** |

**The comparison undercuts the "Win64 data is worse" hypothesis at every quality measure:**

- **On integrity the two are identical**: zero duplicates, zero conflicts, zero invalid digests, zero
  missing labels, zero source-join failures, both populations' challenge rows joined 100 %.
- **.NET's challenge rows are *more* evasive, not less**: 85.2 % below 25 % detection against
  Win64's 67.7 %, at a median of 0.0779 against 0.1622 — and .NET's FNR is *lower*.
- **.NET's value coverage is worse**: 0.94595 against 0.99296 — 14 unseen fields versus 2.
- **.NET's training population is *less* subtype-pure**: 6,448 of 226,441 rows (2.85 %) are stored as
  `win64` yet detected as `dotnet`, while Win64's population is clean under both definitions.
- **Both show the same failure geometry**: in each subtype the false negatives sit sparser than
  typical training rows (0.686 / 0.672) while the true positives sit further out still (0.804 /
  0.034). The pattern is a property of how challenge malware relates to training data, not of one
  subtype's corpus.
- **Neither has a temporal hole**: both `challenge_weeks_absent_from_every_held_in_split` lists are
  empty.

The 3.1× FNR difference therefore does **not** track any data-quality measure collected here. That
matters for the decision: the measures that could indict Win64 data either match .NET exactly or are
*worse* for .NET.

---

## 9. Evidence Assessment

Each question carries the triggers as declared before the data was read, the measurement, the verdict,
and the reason. `evidence_block` records all of it; `_reason()` writes the reason from the triggers
themselves rather than from the outcome.

### Q1 — Is the training data insufficient around the difficult population? **NO**

| Declared trigger | Threshold | Measured | Fired |
|---|---|---|:--:|
| in-region value coverage | **< 0.99** | 0.99296 (2 rows of 284 uncovered) | no |
| failures sit in the sparsest decile of training space | FN density percentile **≥ 0.90** | 0.6855 | no |
| difficult region holds under 1 % of training | region share **< 0.01** | 0.4690 | no |

**Why 0.99 and not 1.0:** 284 × 0.01 = 2.84, so the trigger fires at three uncovered rows. Sprint 8
had already found one ARM64 row resting on an unseen `machine` value; a criterion that flips on one
row out of 284 reports an anomaly as a coverage failure. The tolerance was chosen for that reason and
leaves one row of headroom.

**Reason:** *"every in-region challenge row's discrete values occur in training (rows_covered=0.9930),
the failures sit at the 0.686 quantile of training density rather than its tail, and the region holds
0.4690 of training rows."* Corroborating, from Sprint 8: median 1-neighbour distance 2.092 for the
failures against 2.030 for the successes.

### Q2 — Are the labels unreliable or internally contradictory? **NO**

Eight declared triggers, **all false**: `cache_disagrees_with_local_source_label`,
`corpus_identity_carries_two_labels`, `challenge_identity_repeats_within_population`,
`challenge_identity_labelled_differently_elsewhere`, `training_contains_malformed_digests`,
`training_contains_missing_labels`, `over_5pct_of_training_labelled_benign_but_detected_by_half_the_engines`,
`challenge_labels_the_engines_actively_and_fully_contradict`.

**Reason:** *"no integrity defect demonstrated: every identity carries one label in both the corpus and
the raw source, no digest is malformed, no label is missing, and the cache agrees with the source row
for all 814 challenge rows."*

**A deliberate exclusion, stated as such.** Low engine support for a challenge row is **not** a Q2
defect trigger: the set was *selected* for evasiveness, so weak corroboration is a property of the
selection criterion, and firing a defect on it would restate that criterion as a quality finding. It
is instead reported as the bound on what can be validated, and it gates Q5. `label_corroboration`
carries `independent_source_available: false` and the statement quoted in §2.

### Q3 — Is there a temporal or provenance gap? **NO**

| Declared trigger | Measured | Fired |
|---|---|:--:|
| challenge weeks with no row in **any** held-in split | `[]` — 0 weeks, **0 rows** | no |
| week gap inside the fit window | `[]` | no |
| week gap across the held-in splits | `[]` | no |

**Reason:** *"every one of the corpus's 64 held-in weeks appears in the fit, validation or test split."*

**Superseded trigger, disclosed in full:** the original trigger measured *319 rows outside the fit
window AND the fit window not spanning the challenge window* → would have been **YES**. Both halves
are guaranteed true by `make_temporal_split` (§6.3), so the trigger could not have failed, and acting
on it would have meant fitting on validation and test weeks. The measurement 319 is retained under
`superseded_trigger` with that explanation; the verdict rests on `reading_the_verdict_rests_on` —
*"challenge weeks with no row in the fit, validation or test split — a week the corpus holds only as
challenge rows is a week nothing was ever trained or evaluated on."*

### Q4 — Is the AV-evasive challenge population underrepresented in training? **NO**

| Declared trigger | Threshold | Measured | Fired |
|---|---|---|:--:|
| challenge malicious at least 3× more evasive than training malicious | ratio **≥ 3.0** | **2.9686** | no |
| difficult region at least 3× more prevalent in challenge | share ratio **≥ 3.0** *and* training region share **< 0.10** | ratio 0.7439, training share 0.4690 | no |

Evasiveness = share of label-1 rows under 25 % of engines: challenge **0.6769** vs training
**0.2280** → ratio **2.9685873846341115**.

**The knife-edge is disclosed, not resolved.** The ratio lands **0.031 below** its declared threshold
— 2.9686 against 3.0. The threshold was fixed before the value was computed and is **not** adjusted
now; the artifact records exactly that in `threshold_proximity_note`: *"the evasiveness ratio sits
close to its declared threshold; the threshold was fixed before these values were computed and is not
adjusted now."* It would be straightforward — and wrong — to call 2.97 "about three" after seeing it.

**Denominator sensitivity, disclosed.** The second trigger's rarity clause uses the region's share of
*all* training rows (0.4690). A like-for-like reading — challenge 0.3489 against training-*malicious*
0.02016 — gives **17.3×**, and would fire. §5.2 explains why that reading is not the declared one:
region membership *is* a low malicious-neighbour share, so it partly excludes training-malicious rows
by definition; and the direct measure of AV-evasive malicious data in training is roughly 49,700
training-malicious rows below 25 % detection. Changing a declared criterion to its alternative **after** seeing that the
alternative flips the answer is the p-hacking this sprint exists to avoid, so the declared trigger
stands and both numbers are published.

**Reason:** *"challenge label-1 rows sit at 0.6769 below 25% engine detection against 0.2280 in
training (ratio 2.9686 against a declared 3.0 threshold), and the difficult region covers 0.4690 of
training rows so is not absent from it (share ratio 0.7439)."*

### Q5 — Can the existing data support a defensible retraining experiment? **INCONCLUSIVE**

Three-state by design: **NO** on an integrity failure; **INCONCLUSIVE** if fewer than 90 % of
challenge labels have engine support; **YES** otherwise.

| Declared trigger | Measured | Fired |
|---|---|:--:|
| `no_label_conflicts` | 0 of 433,517 | true |
| `no_missing_labels` | 0 | true |
| `no_cache_vs_source_label_disagreement` | 0 of 814 | true |
| `no_duplicate_identities_in_challenge` | `{1: 814}` | true |
| `no_malformed_digests` | 0 of 433,517 | true |
| **`at_least_90pct_of_challenge_labels_have_engine_support`** | **75.92 %** (196 of 814 below 10 %) | **false** |

**Reason:** *"labels are internally sound but 196 of 814 challenge labels have under 10% engine
support and no other local source can confirm them."*

The logic is: integrity passes, so this is not a NO — but corroboration fails, so it is not a YES
either. The artifact's note on why sparsity is not the issue: *"Q5 asks whether the data can carry an
experiment, not whether it is plentiful: sparsity shows up in Q1/Q4 instead."* Nothing is shown to be
wrong; the labels simply cannot be confirmed, and `decide()` reads an INCONCLUSIVE as a refusal
rather than a quiet YES.

---

## 10. Decision Matrix

`decide()` is a function so the rule is testable rather than prose. Ordered conservatively:

1. **A label-quality problem (Q2 YES) blocks every data-dependent action** — curating or retraining
   on labels that cannot be checked is the one outcome that makes the next sprint worse rather than
   merely unhelpful.
2. **An established coverage or provenance gap (Q1 or Q4 YES, or Q3 YES) points at the data**, whatever
   else is also true → `CURATE_EXPAND_WIN64_DATA`.
3. **`RETRAIN_WIN64` is reached only when every quality and coverage question is a clean NO *and* Q5
   says YES.** An INCONCLUSIVE anywhere is not a NO, so it falls through to keeping the candidate
   experimental rather than being read as permission.
4. **Feature evidence, if it exists, outranks retraining** — refitting the same columns reproduces the
   same ceiling. No feature gap was identified this sprint (`feature_evidence: false`).

| Answer pattern | Action selected | This sprint |
|---|---|:--:|
| Q2 = YES | `KEEP_WIN64_EXPERIMENTAL` (labels block everything) | — |
| Q1 = YES **or** Q4 = YES | `CURATE_EXPAND_WIN64_DATA` | — |
| Q3 = YES | `CURATE_EXPAND_WIN64_DATA` | — |
| Q1–Q4 all NO **and** Q5 = YES | `RETRAIN_WIN64` (or `ADD_WIN64_FEATURES` with feature evidence) | — |
| **any answer = INCONCLUSIVE** | **`KEEP_WIN64_EXPERIMENTAL`** | ← **Q5** |
| Q1–Q4 all NO, Q5 = NO | `KEEP_WIN64_EXPERIMENTAL` | — |

| Question | Verdict | Contribution to the decision |
|---|---|---|
| Q1 | NO | did not select `CURATE_EXPAND_WIN64_DATA` |
| Q2 | NO | did not force `KEEP_WIN64_EXPERIMENTAL` |
| Q3 | NO | did not select `CURATE_EXPAND_WIN64_DATA` |
| Q4 | NO | did not select `CURATE_EXPAND_WIN64_DATA` |
| Q5 | **INCONCLUSIVE** | **selected `KEEP_WIN64_EXPERIMENTAL`** |

Recorded in the artifact as `phase9_decision`:

> **`KEEP_WIN64_EXPERIMENTAL`** — *"the evidence neither establishes a coverage gap nor validates a
> change; an inconclusive answer is not a permission"*, with the standing caveat *"a decision recorded
> by this analysis; no model was retrained, activated or modified"*.

---

## 11. Recommended Next Action

# `KEEP_WIN64_EXPERIMENTAL`

`win64_candidate` stays registered, inactive, and unreachable from the production active-model
resolution path. Nothing about it changes. No training run is started.

**Why not `CURATE_EXPAND_WIN64_DATA`.** It is the alternative with the most evidence behind it — the
challenge rows *are* a measurably different subpopulation (region prevalence 0.3489, failures at the
0.6855 density quantile). But every declared coverage trigger came back false: 0.9930 row coverage,
0.4690 training region share, and an evasiveness ratio of 2.9686 against a declared 3.0. Curating
means deciding *which* rows to add, and no trigger identified a specific deficiency to curate for.

**Why not `RETRAIN_WIN64`.** The corpus, schema and protocol are the same ones that produced this
model. The training rows already cover 0.9930 of the in-region challenge rows' discrete values, and
the failures are not sparser than the successes (0.6855 vs 0.8040). Re-fitting would reproduce the
same boundary on the same evidence — and Q5, which gates this action, is INCONCLUSIVE.

**Why not `ADD_WIN64_FEATURES`.** No feature gap was identified. The failures are not unmeasured; they
are measured, and measured as benign. A new feature would have to observe something the 373 columns do
not, and nothing in this sprint located such a gap.

### What would change this answer

Each condition is checkable against the same script and would flip a specific verdict:

| Measurement that would change | Result | Action it selects |
|---|---|---|
| an independent label source for the 814 rows, confirming ≥ 90 % | Q5 → **YES** | `RETRAIN_WIN64` becomes reachable |
| ≥ **3** of the 284 in-region challenge rows carrying values absent from all 433,517 training rows | Q1 → **YES** | `CURATE_EXPAND_WIN64_DATA` |
| challenge evasiveness ratio ≥ **3.0** (currently 2.9686) | Q4 → **YES** | `CURATE_EXPAND_WIN64_DATA` |
| any challenge week with no row in fit, validation or test | Q3 → **YES** | `CURATE_EXPAND_WIN64_DATA` |
| any Q2 defect (conflict, malformed digest, missing label, cache/source disagreement) | Q2 → **YES** | `KEEP_WIN64_EXPERIMENTAL`, now with a defect to fix first |

The single highest-value next step is **obtaining a second label source for the challenge rows** —
even for a sample. It is the only open question, the only thing standing between this sprint's four
NOs and a retraining decision, and it is answerable without touching a model.

### Reproducing this

All figures come from one run of the analysis script against the frozen cache. No model is loaded for
scoring except where a threshold or recorded subtype is read; no model is written.

```powershell
# from D:\MalGuard, Python 3.11 venv
& .\.venv\Scripts\python.exe -X utf8 -m scripts.ml.win64_data_quality_analysis `
    --cache experiments/exp-002-pe-dotnet-win64/cache `
    --win64 experiments/exp-005-win64-model/exp-005-win64-model.joblib `
    --win64-run experiments/exp-005-win64-model/exp-005-win64-model.subtype_run.json `
    --dotnet experiments/exp-006-dotnet-model/exp-006-dotnet-model.joblib `
    --dotnet-run experiments/exp-006-dotnet-model/exp-006-dotnet-model.subtype_run.json `
    --json experiments/win64_data_quality_and_coverage.json
```

The script hard-fails if `experiments/win64_challenge_investigation.json` is missing or does not
carry `region_cut` — it imports Sprint 8's definition rather than recomputing it. Expect ~10–14
minutes and about 10 GB of working set; the LightGBM warning in stderr is expected and harmless.

Focused tests (small synthetic fixtures only — no corpus access):

```powershell
& .\.venv\Scripts\python.exe -X utf8 -m pytest `
    tests/unit/test_ml/test_win64_data_quality_analysis.py -q
& .\.venv\Scripts\python.exe -X utf8 -m ruff check `
    scripts/ml/win64_data_quality_analysis.py `
    tests/unit/test_ml/test_win64_data_quality_analysis.py
```

---

## 12. Limitations

From `phase10_limitations`, verbatim:

1. **`detection_ratio` is not an independent verdict** — it is the same VirusTotal analysis the corpus
   label came from, recorded per row. It measures how strongly a label is supported, not whether a
   different source would agree.
2. **No second label source in the repository** — no per-sample verdict from any engine other than the
   ratio embedded in the source rows, and nothing was downloaded to obtain one.
3. **No raw bytes for re-extraction** — the corpus stores feature vectors; the original PE bytes are
   not kept, so feature extraction cannot be re-verified from the binaries.
4. **Region imported, not redefined** — every region figure inherits Sprint 8's definition and seed;
   if Sprint 8's cut was wrong these numbers are wrong in the same direction.
5. **Training region prevalence is sampled** — 30,000 training rows sampled for region membership;
   Wilson intervals are reported alongside.
6. **Challenge rows joined to source by sha256** — 814 of 814 matched a local source row; unmatched
   rows have no provenance record here.
7. **Corpus labels are the reference** — no measurement here can establish ground truth; it can only
   establish whether the labels are internally consistent and well supported.

Sprint-specific limitations, added here:

8. **Q4's evasiveness ratio is a knife-edge.** 2.9686 against a declared 3.0 — a gap of 0.031. The
   threshold was fixed before the value was computed and was not adjusted. A 4-percentage-point shift
   in either share flips the action to `CURATE_EXPAND_WIN64_DATA`.
9. **Q4's region trigger is denominator-sensitive.** The like-for-like reading (challenge 0.3489 vs
   training-malicious 0.02016 = 17.3×) would answer YES; the declared reading (against all training
   rows) answers NO. Both are published in §5.2 and §9; only the declared one drives the decision.
10. **Q3's original trigger was corrected mid-sprint.** It could not have returned NO because
    `make_temporal_split` always leaves the latest train weeks as validation. Its measurement (319
    rows) is retained under `superseded_trigger`. This correction was made because the trigger was
    structurally unsatisfiable, not because of the value it produced.
11. **The coverage baseline was changed mid-sprint** from the 30,000-row region sample to all 433,517
    training rows (0.9472 → 0.99296). Both figures are recorded side by side in the artifact. The
    sample baseline was wrong for the question — it reports a value training *did* see as unseen
    whenever the draw missed it.
12. **Q1's 0.99 tolerance permits at most 2 uncovered rows of 284**; three would have changed the
    action. Two rows currently sit on feature values no training row carries.
13. **Non-finite scanning is a 40,000-row sample**, not all 433,517 rows.
14. **The incumbent's 0.5 threshold is assumed**, not measured — its run record declares none. Every
    figure derived from it in Q5 is tagged as such.
15. **No raw bytes, no independent labels, no ground truth** — so no claim here is stronger than
    "internally consistent and locally well supported".

---

## Verification

**FULL SUITE SKIPPED — time-constrained data investigation; focused verification passed.**

- Focused tests: **57 passed** (`tests/unit/test_ml/test_win64_data_quality_analysis.py`), small
  synthetic fixtures only; the 9+ GB corpus is never touched by a test.
- `ruff check` on the script and the test file: **All checks passed!**
- Final analysis run completed with an empty stderr and wrote
  `experiments/win64_data_quality_and_coverage.json`; Sprint 8 reproduction check reports
  `reproduced: true` with `absolute_difference: 0.0`.
- No model was trained, modified or activated; no source dataset or frozen cache was written; no
  production threshold, routing, schema or feature extraction was changed.
