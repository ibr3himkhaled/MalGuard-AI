# PE Sprint 4 Report — Win32 Training Corpus Suitability

**Milestone:** M12.4 **Date:** 2026-10-04 **Scope:** determine whether the full EMBER2024 Win32
**training** corpus is suitable for a future PE training run.

**Decision: C — POSSIBLE, BUT REQUIRES CURATION.** See
[`WIN32_TRAINING_READINESS.md`](WIN32_TRAINING_READINESS.md).

**Nothing was trained.** No model was fitted, no model artifact was produced, no model was
activated. `models/` is byte-identical before and after. All three shipped PE models remain
`is_active: False`. No corpus, test split or challenge file was modified.

Supporting documents: [`WIN32_DATASET_VALIDATION.md`](WIN32_DATASET_VALIDATION.md) (measurements),
[`WIN32_TRAINING_READINESS.md`](WIN32_TRAINING_READINESS.md) (decision and conditions).

Full suite: **1,946 passed, 1 xfailed** (Sprint 3 baseline 1,866 passed / 1 xfailed, plus **80
new** tests in `tests/unit/test_ml/test_win32_sprint4.py`). Sprint 3's baseline was itself
1,776 + 90 new.

---

## The 17 required items

### 1. Official source

`https://huggingface.co/datasets/joyce8/EMBER2024`. The artifact is `Win32_train.zip`.

This is the same repository, at the same pinned revision, as the `.NET` and Win64 corpora already
accepted in M12.2 and re-validated in M12.3. There is no second publisher and no mirror.

### 2. Exact revision

`3d23efef7c0f0b702c5024400cfff4c3744a3832`.

**`main` is byte-identical to the pin — zero drift**, verified file by file rather than assumed
from the branch name: each entry in the Hub tree was compared on `lfs.oid`. A single drifted file
would have shown as a differing object id.

### 3. License

`apache-2.0`, taken from both the Hub dataset card and the README frontmatter, and they agree.
Recorded with both sources and their agreement flag rather than one string, because a single
citation of a licence that later reads differently from the other is not a licence record.

### 4. Expected archive size

**12,321,281,336 B (11.48 GiB)**, published. This was recorded *before* the download by
`scripts/datasets/win32_train_source.py`, and the fetched archive matched it to the byte.

### 5. Expected extracted size

**Published: none.** The publisher does not state it, and this is recorded as `None` rather than
filled with a guess.

A **derived projection** of 49.5 GiB (ratio 4.3102, measured on `Win32_test.zip`) was used for one
purpose only: deciding whether to start. It was never reported as a result. The measured value
came in at **53,744,294,785 B (50.053 GiB), ratio 4.3619** — the projection was **1.2% low**.
That is the whole argument for separating the two provenance classes: a planning number used as a
result would have been a wrong number presented as a measured one.

### 6. Expected split structure

Published: train = **52 weeks, `week_id` 0–51**, 2023-09-24 … 2024-09-21; test = **12 weeks,
`week_id` 52–63**, 2024-09-22 … 2024-12-14. Measured on arrival: 52 files, `week_id` 0–51,
contiguous, 60,000 rows each. Matches.

**There is no published validation split.** The publisher defines exactly two PE splits. Any
validation set must therefore be carved chronologically from train — never shuffled.

### 7. Expected label structure

Published: train 1,560,000; test 360,000.

**These are counts of distinct files, not JSONL rows** — and that was established before the fetch,
from Sprint 3's measurement of the test archive (720,000 physical rows over 359,994 distinct
SHA-256, a 49.999% duplicate share). The same 2× factor was therefore predicted for train:
**3,120,000 physical rows over ~1,560,000 distinct**. Measured: **3,120,000 physical /
1,560,000 distinct / multiplicity exactly 2 for every identity**. The prediction was falsifiable
and it was tested.

Labels are binary: 1,560,000 benign / 1,560,000 malicious, `other_label_rows = 0`, **zero
identities carrying both labels**. Every row also carries `sha256`, `sha1`, `md5`, `week_id`,
`first_submission_date`, `header`, `datadirectories` and `general` — 3,120,000/3,120,000 present
on each, so the fields the curation steps depend on are never missing.

### 8. Published checksums

**Yes, and they are a genuine upstream reference.** The Hugging Face tree API exposes each file's
LFS object id, and for an LFS object that id *is* the file's SHA-256:

```
6cf9dea847960115f65d405d38b6b09d38c87225c8288dafedf00fed2512b1d4
```

`scripts/datasets/fetch_win64.py` (used for the `.NET` and Win64 corpora) discards `lfs.oid`. This
path keeps it. The consequence is that integrity here is **verified**, not baselined — the local
archive hashed to the published value in 95.12 s. Had no upstream reference existed, the local
digest would have been recorded explicitly as a *local integrity baseline*, which detects later
corruption and nothing else, because a file cannot corroborate its own origin.

### 9. Existing source manifest

`datasets/ember2024/pe_win32_test/raw/win32_test_manifest.json` — same revision
(`3d23efe…`), same licence, covering `Win32_test.zip` at 2,593,425,203 B.

**The existing PE corpus holds zero Win32 files.** It contains 52 `.NET` + 52 Win64 train files,
12 + 12 test files and 64 challenge files. The 3,219 Win32 samples in Sprint 3's inventory are rows
*inside* the `.NET` and Win64 files whose PE headers read as Win32 — the filename-is-not-a-label
finding again. So this corpus is new data, not a duplicate of anything already held.

### 10. Download, storage, and where the bytes went

Destination `E:\MalGuard\datasets\ember2024\pe_win32_train\raw`, volume `E:`. Free space was
verified **before** the fetch: 218,513,965,056 B against a peak requirement of 65,428,473,424 B,
with a 20 GiB safety margin demanded and **70.06% of the volume still free after the projected
peak**.

`scripts/datasets/fetch_win32_train.py` **refuses by default** any destination on the repository's
own volume and names both volumes in the refusal. This was verified working *before* any bytes
moved: `D:` refused, `E:` allowed, `--allow-repo-volume` override honoured. The guard is a
function with tests, not a convention.

The plan requires the real safety margin for archive **plus** temp extraction **plus** processed
JSONL **plus** vectorization intermediates, and extraction streams member by member with per-member
CRC verification and a `.partial`-then-rename discipline, so an interrupted run cannot leave a
half-written file that a later step mistakes for a complete one.

**Peak storage is structurally unavoidable.** A zip's central directory sits at the *end* of the
archive, so the archive cannot be deleted before the last member is written. Peak was
66,065,576,121 B (61.5 GiB); steady state is 53,744,294,785 B after the archive was reclaimed.
Nothing large was written to `D:`. The existing `.NET` + Win64 corpus was not duplicated.

A **partial download is never silently replaced.** `resume_download` continues a partial archive
from its current length; a partial file is resumed, not restarted, and not overwritten.

### 11. Subtype classification from PE metadata

Filenames and `file_type` were treated as claims. Every row was classified by the **production**
detector (`malguard.ml.pe_subtypes` via `pe_constants.machine_code`), reading `header.coff.machine`
and data directory 15 (CLR).

All 3,120,000 rows declare `file_type: "Win32"`. **101,502 rows (3.2539%) contradict it.**

| Detected | Rows | Share | Distinct |
|---|---:|---:|---:|
| win32 | 3,018,498 | 96.7467% | 1,509,249 |
| win64 | 53,326 | 1.7092% | 26,663 |
| dotnet | 40,602 | 1.3013% | 20,301 |
| unknown | 4,006 | 0.1284% | 2,003 |
| `<unreadable>` | 3,568 | 0.1144% | 1,784 |

The existing PE corpus was re-scanned end-to-end under the same code so every index comes from one
version: 1,926,315 rows / 192 files in 396.88 s; win64 632,638 distinct, dotnet 328,097, win32
**3,219 distinct with 0 benign**, `<unreadable>` 2,307. Disagreement 17,835 rows (0.926%), mostly
14,641 `Win64 -> dotnet`.

**A correction Sprint 3 needs.** `<unreadable>` and `unknown` are different things and Sprint 3
reported their union under one word. A row is **unreadable** when the detector returns `UNKNOWN`
*and at least one signal it needed was absent* — the evidence was never available, so no
conclusion was possible either way. A row is **unknown** when every needed signal was present and
still matched nothing. Correcting the rule (the first implementation required *both* signals
absent, and was too narrow) moved 1,562 rows in the existing corpus from `unknown` into
`<unreadable>`, which is why that corpus now reports **no** `unknown` bucket: every `UNKNOWN` row
there had an absent signal. Sprint 3's combined population therefore roughly doubled what it called
a malformed-PE group.

### 12. Rows, identities, duplication, class balance

| Quantity | Value |
|---|---:|
| Physical rows | 3,120,000 (52 × 60,000) |
| **Distinct identities** | **1,560,000** |
| Duplicate rows / share | 1,560,000 / **exactly 0.500000** |
| Multiplicity | `{2: 1,560,000}` — every identity exactly twice |
| Invalid or missing SHA-256 | **0** |
| Unparseable lines | **0** |
| Benign / malicious | 1,560,000 / 1,560,000 (0.5000 / 0.5000) |
| Other / non-binary labels | **0** |
| Identities with conflicting labels | **0** |
| Identities spanning multiple files | **0** |

**The class distribution is usable and needs no mitigation** — both classes exceed 738,000 at the
distinct level after subtype filtering. This is the one axis on which the corpus is *better* than
the existing PE sub-corpora.

The finding that matters is multiplicity: a row-level loader double-weights every sample and
reports a training set twice its true size, and does so without error.

### 13. Cross-source and cross-split overlap — §7, the critical check

`scripts/ml/overlap_analysis.py`, intersecting sorted distinct-identity arrays on **SHA-256**.
Identity is the row's own digest, never a filename — filenames already disagree with headers on
101,502 rows here and 17,835 in the existing corpus, so a filename join would both miss real
overlaps and invent them.

| Comparison | Shared | Status |
|---|---:|---|
| win32_train vs **win32_test** (publisher's own split) | **0** | CLEAN |
| win32_train vs **pe_corpus_train** (existing training data) | **0** | CLEAN |
| win32_train vs **pe_corpus_test** (existing test data) | **0** | CLEAN |
| win32_train vs **pe_challenge** (evaluation set) | **0** | CLEAN |
| All 11 pairwise combinations of the 5 identity sets | **0** | CLEAN |

Per-identity **label bitmasks** are intersected alongside digests (bit 0 benign seen, bit 1
malicious seen, value 3 = self-contradictory). Zero self-contradictory identities in any source,
and zero shared identities whose two sources disagree about the class.

**A clean leakage report and a broken leakage check are indistinguishable unless the second is
ruled out — so it was ruled out.** Real identities were planted into a copy of the real
`win32_train` cache, for each of the four sources, at sizes 1 and 1,000:

| Source | Planted | Found | Reversed |
|---|---:|---:|---:|
| win32_test | 1 / 1,000 | 1 / 1,000 | 1 / 1,000 |
| pe_corpus_train | 1 / 1,000 | 1 / 1,000 | 1 / 1,000 |
| pe_corpus_test | 1 / 1,000 | 1 / 1,000 | 1 / 1,000 |
| pe_challenge | 1 / 1,000 | 1 / 1,000 | 1 / 1,000 |

Every planted identity was recovered exactly in both argument orders while the unplanted baseline
stayed at 0. Two real bugs were found and fixed while establishing this: the join collected only
left-hand indices and used them to subscript the right-hand array, which **overruns whenever the
sets differ in length — a crash on exactly the inputs where overlap is real**; and the label-mask
reduction indexed past the end on a 720,000-row split. A randomised cross-check against Python
`set` intersection over 40 trials is now in the suite.

**Near-duplicates were not measured.** That requires byte-similarity search or a feature-space
neighbour index over 3.1 M 373-dimensional vectors, and EMBER2024 publishes features rather than
bytes. Recorded as a gap, not as a zero. What is measurable: distinct MD5 == distinct SHA-256, so
no cheap collisions hide a duplicate.

### 14. Temporal structure

| Property | Value |
|---|---|
| Files | 52, weekly, **contiguous** |
| `week_id` | **0 … 51**, contiguous from zero |
| First / last submission | 2023-09-24 / 2024-09-21 |
| Rows without a submission date | 0 |
| Win32 test weeks | 52 … 63 |
| Challenge weeks | **0 … 63** — spans train *and* test |
| Rows per week | exactly 60,000 (30,000 distinct) every week |

The temporal structure is **meaningful**, so it must not be destroyed: train and test are
separated by a date boundary with no week overlap, which is *why* the SHA-256 intersection in §13
is empty rather than small. Consequences, both mandatory:

- **Carve validation chronologically.** No published validation split exists. A random carve puts
  week 51 beside week 0 and reintroduces the exact leakage the date separation prevents. Measured
  carve sizes: weeks 0–43 / 44–51 gives **1,276,916** train and **232,333** validation distinct
  Win32 samples; weeks 0–39 / 40–51 gives 1,160,464 / 348,785. Per-week, per-subtype figures in
  `win32-train-by-week.json`, produced by `scripts/ml/subtype_by_week.py`. Weeks are uniform in
  *size* (30,000 distinct each) but **not in
  composition** — Win32 ranges 28,198–29,426 distinct per week (mean 29,024, spread 1,228) — so
  a carve sized by scaling
  the average would be wrong, which is why it was measured.
- **The challenge set is not a held-out future slice.** It spans all 64 weeks while train covers
  0–51, so it overlaps the training *period*. Zero digest overlap is the only thing keeping it
  honest, which is why it is verified rather than assumed.

### 15. Feature-extractor compatibility — §9, **COMPATIBLE**

`scripts/ml/feature_compatibility.py`, against the production PE contract with **no local override
in the checker**: schema **1.2.0** (label `pe`), `pe_schema_id 4e90a866324b0758`,
`pe_names_id 112d6d7bb041e796`, **373 features**, float64, extractor `thrember.PEFeatureExtractor`
/ `thrember-0.1.0` — the deterministic 1.2.0 implementation, not rewritten.

**Corpus side** — 1,992 real rows, 166 from each of the 12 Win32 test files:

| Check | Result |
|---|---|
| Every vector exactly 373 wide | **pass** |
| Emitted names outside the contract | **none** |
| Contract names neither present nor zero-filled | **none** |
| Assembled vector follows schema order | **pass** |
| Non-finite cells | **0** |
| Optional-key zero-fill | 178 cells / 6 rows (0.3012%), all optional |
| **Fidelity: feature vs the raw field it claims to read** | **31,842 checks, 0 failures** |
| Re-flattening deterministic | **pass** |

The fidelity check is the one that matters. A flattener producing the right length from the wrong
field passes every shape, order and dtype test and still poisons a model.

**Ordering invariant, corrected.** `flatten_pe_features` emits in *extraction* order while
`FEATURE_NAMES` is alphabetical, so comparing `list(flat)` to `list(FEATURE_NAMES)` **fails on
every row and means nothing**. The invariants that actually hold — and the ones tested — are: no
name outside the contract; no contract name neither present nor explicitly zero-filled; and the
assembled vector follows schema order, which holds only because selection is by name.

**Missing values.** `flatten_pe_features` emits all 158 required keys even for `{}`, substituting
rather than raising — a missing required field is **silently defaulted in 158/158 cases**.
Enforcement lives in `check_feature_schema`, and it bites: a complete 373-vector is accepted; a
vector missing one required key is **rejected** (`missing: ac_chain_max_depth`); a 100-of-373
vector is **rejected** (26.8% coverage). The policy is genuinely enforced at the gate and only lax
at the flattener. `timestamp_is_zero` is a deliberate sentinel (`1.0` when absent) so "no
timestamp" does not collapse into "timestamp zero".

**Error behaviour.** `None`, `int`, `str`, `list`, `bytes` raise `AttributeError`; `{}`, wrong
types nested inside, deep nesting and numeric strings all return a 373-wide vector.

**Extractor side.** EMBER2024 publishes *features*, not binaries — a corpus row is already the
extractor's output, so the extractor **cannot** be tested on corpus data at all. It was run on
**120 host binaries from `C:\Windows\System32`**, explicitly labelled as *not* corpus samples:
120/120 extracted, all 373 wide, **0 padding**, 0 non-finite, deterministic across two runs,
119 win64 + 1 dotnet. Synthetic byte inputs — `non_pe_bytes`, `zero_length`, `mz_only`,
`truncated_valid_pe`, `header_only`, `intentionally_corrupt_middle` — raised nothing; the byte
strings are held in memory, not written to the evidence directory.

### 16. Measured resources — §10, measured not estimated

| Quantity | Measured |
|---|---|
| Download | 12,321,281,336 B in **3,844.66 s** (64.1 min, ≈3.0 MB/s) |
| Integrity hash | 95.12 s |
| Extraction | 52 members, **610.97 s** (10.2 min), ~75–91 MiB/s per member |
| Extracted | **53,744,294,785 B (50.053 GiB)** |
| Peak storage | **66,065,576,121 B (61.5 GiB)**; archive reclaimed 12,321,281,336 B |
| Free after | 152,435,789,824 B |
| Scan — largest corpus | 3,120,000 rows / 52 files / 53,744,294,785 B in **454.88 s** = **6,859 rows/s**, 112.68 MiB/s |
| Scan — PE corpus | 1,926,315 rows / 39,256,527,412 B in 396.88 s = 4,853.7 rows/s, 94.33 MiB/s |
| Scan — Win32 test | 720,000 rows / 11,178,182,420 B of JSONL in 143.88 s = 5,004.3 rows/s, 74.09 MiB/s |
| Distinct samples found | 1,560,000 (win32_train) |
| **Peak RAM** | **319.8 MiB (0.31 GiB)** — sampled externally at 2 Hz over 4,902 samples; every corpus stayed well inside the 15.8 GB machine |
| Flatten+vectorize+fidelity throughput | 2.531 s / 1,992 rows = **787.0 rows/s** (excludes JSON parse; an upper bound, not a pipeline rate) |
| Extractor throughput, byte side | 30.49 s / 120 files = **3.9 files/s** (72,960,232 B ≈ 2.3 MiB/s) |

Every figure above is measured. The scanner streams line by line and never materialises a corpus,
which is why validation of 50 GiB of JSONL fits in RAM at all.

### 17. Decision

**C — POSSIBLE, BUT REQUIRES CURATION.** Full argument and conditions in
[`WIN32_TRAINING_READINESS.md`](WIN32_TRAINING_READINESS.md). Summary:

- **Not A.** Three things go silently wrong if the corpus is used as published: every sample is
  duplicated exactly twice (double-weighting); **50,751 distinct samples are not Win32** despite
  all rows declaring `Win32`; and there is no validation split, so a random carve leaks time.
- **Not B.** None of the three is a data-quality defect requiring judgement. Label conflicts: **0**.
  Invalid digests: **0**. Unparseable lines: **0**. Leakage: **0** against all four other sets,
  with the detector proven able to find overlaps that exist. Schema: **COMPATIBLE**, 31,842
  fidelity checks, 0 failures. **No human judgement is required** — every step is a filter.
- **After those three deterministic steps the corpus is A (READY)** on present evidence:
  1,509,249 distinct Win32 samples, 738,544 benign / 770,705 malicious, both classes far above
  the ≥1,000-sample claimability policy.

**This overturns Sprint 3's Win32 verdict.** Sprint 3 found Win32 not claimable on
**0 benign training samples** and 4 train samples. It now has **738,544**. That change comes
entirely from data acquisition, not from modelling, and it is the largest capability movement in
the recovery phase.

---

## Additional findings, in order of how much they change what happens next

### The challenge set contains 1,447 files that are not PE

Recomputed under the corrected rule, all 6,315 rows distinct, zero conflicting labels, zero with
more than one detected subtype:

| Detected | Rows | Share |
|---|---:|---:|
| win32 | 3,212 | 50.86% |
| `<unreadable>` | 1,447 | **22.91%** |
| dotnet | 842 | 13.33% |
| win64 | 814 | 12.89% |

**Those 1,447 unreadable rows are exactly the non-PE files** — 386 ELF, 805 PDF, 256 APK, every
one with `general.is_pe = 0` and `start_bytes` beginning `\x7fELF`, `%PDF`, `PK\x03`. No PE model
can classify them because they are not PE inputs, so **achievable challenge coverage is capped at
77.09%** regardless of model quality. Sprint 3 read this 22.91% as a model coverage gap to close;
it is a gap in the *evaluation set*, and closing it needs a non-PE classifier. The same 1,447
non-PE files sit inside the existing PE corpus, out of 3,167 unreadable rows there.

### The gap is routing before it is data

Win32 is 50.86% of the challenge and the training data now exists. What does not exist is an
active Win32 PE model to route to. Producing one is a modelling change and was out of scope.

### Six dead names in the universal flattener

`flatten_features` (universal/EMBER2024) emits six names outside its own 231-name contract:
`sec_2_entropy`, `sec_2_size`, `sec_3_entropy`, `sec_3_size`, `vc_2_size`, `vc_3_size`. Harmless
— selection is by name so they are never selected — but real dead output, and a reason any
caller comparing emitted keys to a contract must tolerate extras. **Not changed; recorded.**

### A throughput figure that measured nothing

`feature_compatibility.py` computed throughput from a timer started immediately before it was
read, and guarded the division with `max(elapsed, 1e-9)`. The result was **1,992,000,000,000
rows/s** — large, confident, meaningless. Now measured around the actual work (**787.0 rows/s**),
with the note that it excludes JSON parsing and is therefore an upper bound rather than a
pipeline rate.

## Premise corrections (these bind every number above)

1. **The challenge FNR 0.08456 is M12.1's, not the Sprint 2/3 candidate's.** The candidate is
   **0.37530** on the same 6,315 rows — 4.4× worse. 0.08456 was obtained at a **0.26406 test
   FPR**, i.e. 26.4% of benign PE files quarantined, with a threshold chosen by Youden's J on a
   `.NET`-only validation set and applied to a corpus that is 65% Win64.
2. **At matched false-alarm cost the incumbent beats the candidate.** Anchor `extended`
   (test FPR 0.02028): incumbent **0.29200** < extended **0.37530** < control **0.43357** <
   v1_0_0 **0.46873** < M12.1 **0.49755**. The ranking that makes M12.1 look best is an artifact
   of comparing at different operating points, and it inverts at equal FPR.
3. **The candidate remains non-production.** `models/` untouched; all three PE models remain
   `is_active: False`.

## Protected state — verified unchanged

Digest of every file's relative path, size and mtime, captured before and after:

| Path | Files | Digest match |
|---|---:|---|
| `models/` | 8 | **unchanged** |
| `datasets/ember2024/pe/raw` (`.NET` + Win64 + challenge, 40,446,269,733 B) | 196 | **unchanged** |
| `datasets/ember2024/pe_win32_test/raw` (11,178,184,584 B — 11,178,182,420 of JSONL + a 2,164 B manifest) | 13 | **unchanged** |
| `datasets/ember2024/apk` (8,827,322,029 B) | 70 | **unchanged** |
| `datasets/ember2024/pdf` (1,970,437,902 B) | 70 | **unchanged** |

`git status` clean for `models/` and `db/`. Baseline committed at
`experiments/exp-003-win32-corpus/protected-state-baseline.json`.

The only writes outside the repository were to `E:` (the new corpus and its manifest) and to
gitignored caches under `experiments/exp-003-win32-corpus/cache/`.

## Tests — §13

`tests/unit/test_ml/test_win32_sprint4.py`, **80 tests** across the eight required areas:

| Area | Coverage |
|---|---|
| Win32 dataset adapter | Win32 is a declared PE subtype; subtype-limited download requests **exactly** `Win32_train.zip` + `Win32_test.zip` and never Win64/`.NET`/challenge; adapter is scoped to its own `raw/` |
| Label validation | 0/1 accepted; non-binary **reported, not coerced**; absent distinguished from invalid; invalid SHA-256 counted; unparseable lines counted, not fatal |
| Subtype validation | machine type drives win32/win64; CLR beats machine; `<unreadable>` ≠ `unknown`; missing CLR directory is unreadable *not* win32; CLR alone proves dotnet without a machine code; declared type recorded and compared, never trusted |
| Duplicate detection | multiplicity **measured not assumed**; duplicate share; physical rows > distinct; identities spanning files distinguished from within-file repeats; conflicting labels; distinct MD5 counted independently |
| Cross-source overlap | disjoint → 0; **shared found exactly**; per-identity agreement; self-contradictory identity disagrees with everything; missing cache reported **absent, not empty**; identity from SHA-256 not filename; **merge-join cross-checked against `set` over 40 randomised trials**; scanner-written cache merges with a reference set |
| Temporal metadata | split from filename; challenge not filed as unknown; week IDs from the row; absent week reported separately; range and contiguity; train/test separability for a chronological carve |
| Feature-schema compatibility | contract is 1.2.0; synthetic row flattens exactly; **fidelity map points at fields that exist and values agree**; required keys always emitted; absent timestamp is a sentinel; missing required key rejected by the gate; deterministic re-flatten; truncated row zero-fills only optional keys; no NaN/Inf |
| Resource and path safety | default destination not on the repo volume; **repo volume refused by default with both volumes named**; other volume allowed; override works; space plan refuses an impossible plan and a plan larger than the volume; peak vs total; `free_bytes` resolves through missing ancestors; unresolvable path rejected |

**No Sprint 3 metric is hard-coded.** Fixtures are synthetic (`_ember_row`), and the overlap
fixtures are generated rather than transcribed, so a Sprint 3 correction cannot silently make this
suite disagree with the data.

Three tests were corrected against verified behaviour rather than left failing:

- `TRAIN_FILE` needed a leading ISO week window. A bare `..._train.jsonl` name does not match the
  filename regex, so **every** per-split statistic silently collapsed into `unknown` — a fixture
  bug that would have hidden real behaviour.
- The download test pre-created one archive; the adapter skips an existing file, so the test
  observed one request instead of two and would have passed while missing an archive.
- The CLR test asserted the intuitive-but-wrong answer. Under the corrected rule, a readable
  machine with no CLR directory is **unreadable**, not win32: a missing signal is not a negative
  one.

**Full suite: 1,946 passed, 1 xfailed.** No previously-passing test was changed to accommodate
new behaviour.

## Deliverables

| File | Contents |
|---|---|
| `docs/ml/PE_SPRINT_4_REPORT.md` | this report — the 17 required items |
| `docs/ml/WIN32_DATASET_VALIDATION.md` | full measurements, provenance classes separated |
| `docs/ml/WIN32_TRAINING_READINESS.md` | the decision, the three curation steps with effect, conditions |
| `docs/audit/RECOVERY_ROADMAP.md` | M12.4 section added |
| `scripts/datasets/win32_train_source.py` | §2 pre-download source record |
| `scripts/datasets/fetch_win32_train.py` | §3/§4 volume-guarded fetch, verify, stream-extract |
| `scripts/ml/scan_ember_source.py` | §5–§8 streaming scanner + vectorised analysis |
| `scripts/ml/feature_compatibility.py` | §9 schema/fidelity/determinism/error/missing-value checks |
| `scripts/ml/overlap_analysis.py` | §7 cross-source identity intersection with label-mask agreement |
| `scripts/ml/subtype_by_week.py` | §8 per-week / per-subtype rows→distinct, and the chronological carve |
| `tests/unit/test_ml/test_win32_sprint4.py` | §13, 80 tests across 8 areas |
| `experiments/exp-003-win32-corpus/*.json` | source record, 3 corpus indexes, per-week subtype, feature compat, overlap, protected-state baseline |

## Open, in priority order

1. **Build the Win32 PE model.** The data exists and is validated; the routing gap does not close
   by itself.
2. **Decide the non-PE challenge question.** 22.91% of the challenge set is not PE. Either accept
   the 77.09% ceiling or commission a non-PE classifier — but do not keep scoring against 100%
   and implying the shortfall is a model defect.
3. **Measure near-duplicates** if the corpus is ever combined with the existing PE sub-corpora.
   Not done here, and not inferable from SHA-256.
4. **Route the 50,751 non-Win32 distinct samples** to the Win64/`.NET` models, where M12.2
   measured a need, instead of dropping them.
5. **Fix the six dead names** in the universal flattener, or document them in the contract.
6. **`fetch_win64.py` discards `lfs.oid`.** The `.NET` and Win64 corpora were accepted with a
   local baseline for want of it. Re-verify them against upstream hashes at leisure.

## Reproducing this

Every number above comes from one of these. They must run in this order: the source record before
any bytes move, the fetch before the scan, and the scan before anything that reads its identity
cache. None of them writes to a protected corpus.

```powershell
$env:PYTHONPATH='.'
$V='.\.venv\Scripts\python.exe'; $X='experiments\exp-003-win32-corpus'
# Only the NEW corpus is on E:. The Win32 test and .NET/Win64 corpora stay on the repo volume D:,
# where they already were, and are only read.
$W32='E:\MalGuard\datasets\ember2024\pe_win32_train\raw'
$W32T='D:\MalGuard\datasets\ember2024\pe_win32_test\raw'
$PE='D:\MalGuard\datasets\ember2024\pe\raw'

# 1-2. Source record. Run BEFORE any bytes move; it is the §2 evidence.
& $V -X utf8 -m scripts.datasets.win32_train_source
# 3-4. Fetch to E:, verify against the upstream SHA-256, stream-extract.
& $V -X utf8 -m scripts.datasets.fetch_win32_train --dest $W32
# 5-8. Scanner. --root, --label and --out are all required.
& $V -X utf8 -m scripts.ml.scan_ember_source --root $W32   --label win32_train --out "$X\win32-train-index.json" --hash-npy "$X\cache\win32_train.hashes.npy"
& $V -X utf8 -m scripts.ml.scan_ember_source --root $W32T  --label win32_test   --out "$X\win32-test-index.json"   --hash-npy "$X\cache\win32_test.hashes.npy"
& $V -X utf8 -m scripts.ml.scan_ember_source --root $PE    --label pe_corpus   --out "$X\pe-corpus-index.json"    --hash-npy "$X\cache\pe_corpus.hashes.npy"
# §7. Cross-source overlap. Defaults point at the three caches above.
& $V -X utf8 -m scripts.ml.overlap_analysis
# §8. Per-week, per-subtype distinct counts for the chronological carve.
& $V -X utf8 -m scripts.ml.subtype_by_week --root $W32 --out "$X\win32-train-by-week.json"
# §9. Feature compatibility against the production contract (373 features, no override).
& $V -X utf8 -m scripts.ml.feature_compatibility
# §13. Suite.
& $V -X utf8 -m pytest tests/unit/test_ml/test_win32_sprint4.py
```

Run the three scanner passes **serially**, not in parallel -- see the operational constraints
below.

The three committed artifacts were re-derived from the committed code and compared field by field
against the committed copies. `win32-train-by-week.json`, `overlap_analysis.json` and
`feature_compatibility.json` are **identical** once wall-clock keys are excluded, so the numbers in
this report are reproducible from the code as committed rather than from a run that no longer
exists.

Two operational constraints, both learned by hitting them:

- **Run large-corpus passes serially.** Three concurrent passes over the same 50 GiB thrashed the
  15.8 GB page cache and stretched a 7.6-minute scan to 40.
- **`np.sort` on a `(N, 32)` uint8 digest array sorts bytes *within* rows**, destroying row order.
  Identity caches are ordered through a void-32 view
  (`np.unique(rows.view(np.dtype((np.void, 32))).reshape(-1))`).

## Claims this sprint does **not** make

- **That a Win32 model would perform well.** The corpus is a necessary and sufficient input
  condition, not a performance claim. No Win32 model exists, so no Win32 metric exists.
- **That this corpus fixes the challenge coverage problem.** It makes the data available; it does
  not build the model, and 22.91% of the challenge is not reachable by any PE model.
- **That near-duplicates are absent.** Unmeasured. The MD5==SHA-256 equality rules out cheap
  collisions and nothing else.
- **That the corpus is defect-free.** 101,502 rows disagree with their own declared subtype and
  every sample is duplicated; both are recorded as measurements, not smoothed over.
- **That the existing corpora needed this data.** Sprint 3's verdict about Win32 was correct on
  the data that existed; it is now obsolete, which is a different statement from Sprint 3 having
  been wrong.