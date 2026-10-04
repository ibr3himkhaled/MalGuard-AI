# Win32 Training Corpus — Dataset Validation

**Subject:** `Win32_train.zip` from `joyce8/EMBER2024`, revision `3d23efe…`
**Purpose:** decide whether the corpus is suitable for a future PE training run
**Status:** validated. **No model was trained and no model artifact exists.**
**Companion documents:** `PE_SPRINT_4_REPORT.md` (the 17 required items),
`WIN32_TRAINING_READINESS.md` (the decision and what it would take to act on it)

---

## 1. Provenance, recorded before a byte was moved

`scripts/datasets/win32_train_source.py` writes this record *before* the fetch, so that a
discovery made after 11.5 GiB has already arrived cannot quietly become the expectation.

| Fact | Value | Basis |
|---|---|---|
| Official source | `https://huggingface.co/datasets/joyce8/EMBER2024` | published |
| Pinned revision | `3d23efef7c0f0b702c5024400cfff4c3744a3832` | verified |
| Revision drift | **none** — `main` is byte-identical to the pin, file by file | verified via `lfs.oid` |
| License | `apache-2.0` | published; Hub card and README frontmatter agree |
| Archive size | **12,321,281,336 B** (11.48 GiB) | published |
| Upstream SHA-256 | `6cf9dea847960115f65d405d38b6b09d38c87225c8288dafedf00fed2512b1d4` | **published** (Hub LFS object id) |
| Published extracted size | **none** | published (absent) |
| Published split structure | train = weeks 0–51 (2023-09-24 … 2024-09-21); test = weeks 52–63 (2024-09-22 … 2024-12-14); **no validation split** | published |
| Published row counts | train 1,560,000; test 360,000 | published |
| Pre-existing manifest | `datasets/ember2024/pe_win32_test/raw/win32_test_manifest.json`, same revision, same license, covers `Win32_test.zip` only | verified |

Two of these deserve emphasis.

**The upstream digest is published, so integrity is genuinely verified.** The Hub's tree
API exposes each file's LFS object id, and for an LFS object that id *is* the file's SHA-256.
The local archive hashed to the published value exactly (§3 below). This is stronger than the
usual "record a local baseline and call it a day": a local digest can only detect later
corruption, whereas a matching upstream digest establishes that these are the bytes the
publisher shipped. `scripts/datasets/fetch_win64.py` discards `lfs.oid`; this path keeps it.

**The published row counts are counts of *distinct files*, not JSONL rows.** The README states
the Win32 test split holds 360,000. Sprint 3 measured that archive directly: **720,000 physical
rows over 359,994 distinct SHA-256 values**, a 49.999% duplicate share. The same 2× factor was
therefore *predicted* for train — about 3,120,000 physical rows over about 1,560,000 distinct —
before the archive was fetched. §2 below confirms it. The prediction was falsifiable and it was
tested rather than assumed.

## 2. What was fetched, and where

| Step | Value |
|---|---|
| Destination | `E:\MalGuard\datasets\ember2024\pe_win32_train\raw` (volume `E:`) |
| Free space before | 218,513,965,056 B (203.5 GiB) |
| Peak requirement (archive + projected extraction) | 65,428,473,424 B (60.9 GiB) |
| Safety margin demanded | 21,474,836,480 B (20 GiB) |
| Margin remaining after the projected peak | 153,085,491,632 B — **70.06%** of the volume still free |
| Download | 12,321,281,336 B in **3,844.66 s** (64.1 min, ≈3.0 MB/s) |
| Integrity hash | 95.12 s → **verified against upstream** |
| Extraction | **52 members**, 610.97 s (10.2 min), streaming, per-member CRC verified |
| Extracted size | **53,744,294,785 B (50.053 GiB)**, ratio **4.3619×** the archive |
| Archive after extraction | deleted, 12,321,281,336 B reclaimed |
| Free space after | 152,435,789,824 B |

Nothing large was written to `D:`. `scripts/datasets/fetch_win32_train.py` **refuses by
default** any destination on the repository's own volume and names both volumes in the refusal;
`--allow-repo-volume` overrides it, and the guard is exercised by tests rather than by policy.

The extraction projection used for planning (ratio 4.3102, measured on `Win32_test.zip`) was
**1.2% low** against the 4.3619 actually measured. That is why it was only ever used to decide
whether to start, never reported as a result.

**Peak storage is unavoidable.** A zip's central directory sits at the *end* of the archive, so
the archive cannot be deleted until the last member has been written. 61.5 GiB on `E:` is the
floor for this operation, and 70% of the volume remained free afterwards.

## 3. The corpus is not Win32-only, and its own label says otherwise

Filenames and the `file_type` field were treated as claims, not facts. Every row was classified
by the same production detector the rest of the system uses (`malguard.ml.pe_subtypes` via
`pe_constants.machine_code`), reading `header.coff.machine` and data directory 15 (CLR).

| Detected subtype | Rows | Share | Distinct | Benign (distinct) | Malicious (distinct) |
|---|---:|---:|---:|---:|---:|
| **win32** | 3,018,498 | 96.7467% | **1,509,249** | **738,544** | **770,705** |
| win64 | 53,326 | 1.7092% | 26,663 | 26,621 | 42 |
| dotnet | 40,602 | 1.3013% | 20,301 | 13,006 | 7,295 |
| unknown | 4,006 | 0.1284% | 2,003 | 1,316 | 687 |
| `<unreadable>` | 3,568 | 0.1144% | 1,784 | 513 | 1,271 |

All 3,120,000 rows declare `file_type: "Win32"`. **101,502 rows (3.2539%) contradict it**:
53,326 read as win64, 40,602 as dotnet, 4,006 as unknown, 3,568 as unreadable. At the distinct
level that is **50,751 samples** — larger than the entire Win32 population Sprint 3 could find
anywhere in the existing corpus (3,219 distinct). A Win32 model trained on this archive as
published would silently absorb 50,751 non-Win32 samples.

### `<unreadable>` is not `unknown`, and conflating them doubles the error

The distinction is principled, not cosmetic. A row is **unreadable** when the detector returns
`UNKNOWN` *and at least one signal it needed was absent* — the evidence was never available, so
no conclusion was possible either way. A row is **unknown** when every needed signal was present
and still did not match any known shape: the evidence was there and it said nothing.

This matters because the first implementation required *both* signals to be absent and was too
narrow. Correcting it moved 1,562 rows in the existing PE corpus from `unknown` into
`<unreadable>`, which is why the existing corpus now reports **no** `unknown` bucket at all:
every `UNKNOWN` row there had an absent signal. Sprint 3 reported the combined population under
the single word "unknown", roughly doubling what it called a malformed-PE population.

### The existing PE corpus, re-measured under the corrected rule

`scripts/ml/scan_ember_source.py` was re-run end-to-end so every index comes from one code
version. 1,926,315 rows / 192 files / 39,256,527,412 B in 396.88 s (4,853.7 rows/s,
94.33 MiB/s).

| Detected | Rows | Distinct | Benign (distinct) | Malicious (distinct) |
|---|---:|---:|---:|---:|
| win64 | 1,264,462 | 632,638 | 314,991 | 317,647 |
| dotnet | 655,460 | 328,097 | 164,881 | 163,216 |
| win32 | 3,226 | 3,219 | **0** | 3,219 |
| `<unreadable>` | 3,167 | 2,307 | 74 | 2,233 |

**1,447 of the 3,167 unreadable rows are not PE files at all**: 386 ELF, 805 PDF, 256 APK, all
with `general.is_pe = 0` and `start_bytes` beginning `\x7fELF`, `%PDF` and `PK\x03`. They sit
inside the PE corpus and are presented as PE samples. The remaining 1,720 are Win64- or
Dot_Net-named files whose headers could not be read.

Declared-versus-detected disagreement in the PE corpus is **17,835 rows (0.926%)**, dominated by
14,641 `Win64 -> dotnet`.

### What the challenge set actually contains

Recomputed under the corrected rule, all 6,315 rows distinct, **zero** with conflicting labels
and zero spanning more than one detected subtype:

| Detected | Rows | Share | Distinct |
|---|---:|---:|---:|
| win32 | 3,212 | 50.86% | 3,212 |
| `<unreadable>` | 1,447 | 22.91% | 1,447 |
| dotnet | 842 | 13.33% | 842 |
| win64 | 814 | 12.89% | 814 |

**The 1,447 unreadable challenge rows are exactly the non-PE files** — 386 ELF, 805 PDF,
256 APK, every one of them with `general.is_pe = 0`. No PE model, however good, can classify
them, because they are not PE. That caps any achievable challenge coverage at **77.09%**
regardless of model quality. Sprint 3 attributed this 22.91% to "unknown" and treated it as a
coverage gap to be closed; it is not a gap in the model, it is a gap in the *evaluation set*.

## 4. Rows, identities, duplication, and class balance

| Quantity | Value |
|---|---|
| Physical rows | **3,120,000** (52 files × 60,000) |
| Distinct identities (SHA-256) | **1,560,000** |
| Distinct identities (MD5) | 1,560,000 |
| Duplicate rows | 1,560,000 |
| Duplicate share | **exactly 0.500000** |
| Multiplicity histogram | `{2: 1,560,000}` — every identity appears exactly twice |
| Max multiplicity | 2 |
| Rows with invalid/missing SHA-256 | **0** |
| Unparseable lines | **0** |
| Benign rows | 1,560,000 (50.0000%) |
| Malicious rows | 1,560,000 (50.0000%) |
| Identities with conflicting labels | **0** |
| Identities spanning multiple files | **0** |

The prediction in §1 was exact: 52 × 60,000 = 3,120,000 physical, half that distinct.

Two facts follow that matter more than the totals. **Every sample is present exactly twice.**
Training on rows rather than identities would double-weight every sample and halve the
apparent sample count. And the class balance is not merely adequate but *suspiciously* perfect —
1,560,000 / 1,560,000 — which is what a deliberate 50/50 construction looks like, and which
means a class-imbalance mitigation step would have nothing to do here.

## 5. Leakage: zero, and demonstrated to be capable of finding non-zero

`scripts/ml/overlap_analysis.py` intersects sorted distinct-identity arrays on SHA-256. Identity
is the row's own digest, never a filename — filenames already disagree with headers on 101,502
rows of this corpus and 17,835 of the existing one.

| Comparison | Shared identities | Status |
|---|---:|---|
| win32_train vs **win32_test** (publisher's own split) | **0** | CLEAN |
| win32_train vs **pe_corpus_train** (existing training data) | **0** | CLEAN |
| win32_train vs **pe_corpus_test** (existing test data) | **0** | CLEAN |
| win32_train vs **pe_challenge** (evaluation set) | **0** | CLEAN |
| All 11 pairwise combinations of the 5 identity sets | **0** | CLEAN |

Zero self-contradictory identities in any source.

**A clean leakage report and a broken leakage check are indistinguishable unless the second is
ruled out, so it was ruled out.** The merge-join was given real identities planted into a copy
of the real `win32_train` cache, for every one of the four sources, at sizes 1 and 1,000:

| Source | Planted | Found | Found (reversed direction) |
|---|---:|---:|---:|
| win32_test | 1 / 1,000 | 1 / 1,000 | 1 / 1,000 |
| pe_corpus_train | 1 / 1,000 | 1 / 1,000 | 1 / 1,000 |
| pe_corpus_test | 1 / 1,000 | 1 / 1,000 | 1 / 1,000 |
| pe_challenge | 1 / 1,000 | 1 / 1,000 | 1 / 1,000 |

Every planted identity was recovered exactly, in both argument orders, while the unplanted
baseline stayed at 0. A randomised cross-check against Python `set` intersection over 40 trials
is also in the test suite. The zeros are a measurement.

**Nothing was contaminated.** No corpus, test split or challenge file was modified, moved or
deleted in producing this result.

Near-duplicates were **not** measured. Detecting them requires either byte-similarity search or
a feature-space neighbour index, and EMBER2024 publishes features rather than bytes, so a
content-level near-duplicate search would have to run over 3.1 M 373-dimensional vectors. That is
a real gap and it is recorded as one rather than implied to be zero. What *can* be said is that
the MD5 count equals the SHA-256 count exactly, so no two distinct SHA-256 identities share MD5 —
the cheap collisions are absent.

## 6. Temporal structure

| Property | Value |
|---|---|
| Files | 52, weekly, **contiguous** |
| `week_id` range | **0 … 51**, contiguous from zero |
| First submission | epoch 1695513610 = 2023-09-24 |
| Last submission | epoch 1726963123 = 2024-09-21 |
| Rows without a submission date | 0 |
| Win32 **test** weeks | 52 … 63 (2024-09-22 … 2024-12-14) |
| Challenge weeks | 0 … 63 — spans train *and* test |

The temporal structure is meaningful and clean: training and test are separated by a date
boundary with no week overlap, which is why the SHA-256 intersection in §5 is empty rather than
merely small.

Two consequences for any future run:

1. **The publisher publishes no validation split.** Any validation set must be carved
   **chronologically** from the tail of train (for example weeks 40–51), never by shuffling.
   A random carve would place samples from week 51 beside samples from week 0, which is exactly
   the leakage the date-separated split exists to prevent. The scanner reports
   `week_id_min`/`week_id_max` and contiguity per split so this carve is checkable rather than
   remembered. Exact per-week, per-subtype figures are in
   `experiments/exp-003-win32-corpus/win32-train-by-week.json`; measured carve sizes are in
   `WIN32_TRAINING_READINESS.md` §3.
2. **The challenge set spans all 64 weeks while train and test do not.** The challenge is not a
   held-out future slice; it is a mixture of periods, all of which are inside the training
   window. Zero SHA-256 overlap with train is therefore the *only* thing keeping the challenge
   honest, and it is verified rather than assumed.

**Each week is exactly uniform in size** — 60,000 rows, 30,000 distinct, 30,000 benign /
30,000 malicious — but **not in composition**. Detected Win32 per week ranges from **28,198 to
29,426 distinct** (mean 29,024, spread 1,228), with visible spikes in week 15 (3,370 dotnet
rows) and week 51 (1,276 unknown rows). Any carve sized by scaling the corpus average would
therefore be wrong, which is why it was measured.

## 7. Feature-schema compatibility: COMPATIBLE

`scripts/ml/feature_compatibility.py`. The contract is the production PE schema — no local
override in the checker.

| Contract property | Value |
|---|---|
| PE schema | **1.2.0**, label `pe` |
| `pe_schema_id` / `pe_names_id` | `4e90a866324b0758` / `112d6d7bb041e796` |
| Feature count / dtype | **373** / float64 |
| Extractor | `thrember.PEFeatureExtractor`, `thrember-0.1.0` (the deterministic 1.2.0 implementation) |
| Required / optional keys | 158 / 215 |

**Corpus side** — 1,992 real rows, 166 from each of the 12 Win32 test files:

| Check | Result |
|---|---|
| Every vector exactly 373 wide | **pass** |
| Any emitted name outside the contract | **none** |
| Any contract name neither present nor zero-filled | **none** |
| Assembled vector follows schema order | **pass** |
| Non-finite (NaN/Inf) cells | **0** |
| Optional-key zero-fill | 178 cells across 6 rows (**0.3012%**), all optional |
| Fidelity: feature value vs the raw EMBER field it claims to read | **31,842 checks, 0 failures** |
| Re-flattening a row is deterministic | **pass** |
| Flatten+vectorize+fidelity throughput | 2.531 s for 1,992 rows = **787.0 rows/s** |

The 6 padded rows have truncated PE headers: 52 optional keys (`dd_0_size` … `dd_15_virtual`,
the `dos_e_*` block, `overlay_*`) are absent and zero-filled, which is the documented policy and
not an error.

A fidelity check matters more than the shape check. A flattener that produced the right length
from the wrong field would pass every width, order and dtype test and still poison a model.
Comparing each feature against the raw row it claims to read — 31,842 comparisons — is what
distinguishes a correct adapter from a plausible one.

**Ordering.** `flatten_pe_features` emits in *extraction* order while `FEATURE_NAMES` is
alphabetical, so comparing `list(flat)` to `list(FEATURE_NAMES)` fails on **every** row and
means nothing. The invariants that actually hold, and are the ones tested, are: no name outside
the contract; no contract name neither present nor explicitly zero-filled; and the assembled
vector follows schema order, which is guaranteed only because selection is by name.

**Missing-value and error behaviour.** `flatten_pe_features` emits all 158 required keys even for
`{}`, substituting a value rather than raising — so a missing required field is *silently
defaulted*, not surfaced, in 158/158 cases. Enforcement lives in `check_feature_schema`, and it
does bite: a complete 373-vector is accepted; a vector missing one required key is **rejected**
("missing: ac_chain_max_depth"); a 100-of-373 vector is **rejected** (26.8% coverage). The
missing-value policy is therefore genuinely enforced at the schema gate and only lax at the
flattener. Non-numeric input (`None`, `int`, `str`, `list`, `bytes`) raises `AttributeError`;
`{}`, wrong types nested inside, deep nesting and numeric strings all return a 373-wide vector.

**Extractor side.** EMBER2024 publishes *features*, not binaries — a corpus row is already the
extractor's output. The extractor therefore cannot be exercised on corpus data at all. It was
run instead on **120 host binaries from `C:\Windows\System32`**, explicitly labelled as *not*
corpus samples: 120/120 extracted, all 373 wide, 0 padding, 0 non-finite, deterministic across
two runs, 119 win64 + 1 dotnet, 30.49 s = **3.9 files/s** (72,960,232 B, ≈2.3 MiB/s). Synthetic
byte inputs — `non_pe_bytes`, `zero_length`, `mz_only`, `truncated_valid_pe`, `header_only`,
`intentionally_corrupt_middle` — were also fed to the extractor and none raised. The byte strings
are constructed in memory; nothing is written to the evidence directory to hold them.

**Verdict: COMPATIBLE.** Corpus rows flatten to the 1.2.0 contract exactly; the only absent
values are optional keys on rows with truncated headers, which zero-fill by the documented policy.

## 8. One dead-output finding

The universal EMBER2024 flattener emits **six names outside its own 231-name contract**:
`sec_2_entropy`, `sec_2_size`, `sec_3_entropy`, `sec_3_size`, `vc_2_size`, `vc_3_size`. They are
harmless — selection is by name, so they are never selected — but they are real dead output and
they mean a caller that compares emitted keys to a contract must tolerate them. This was not
changed; it is a record, not a repair.

## 9. Reproduction

`PE_SPRINT_4_REPORT.md` § *Reproducing this* holds the canonical, ordered command list. In short:

```powershell
python -m scripts.datasets.win32_train_source          # §1, before any download
python -m scripts.datasets.fetch_win32_train           # §2, defaults to E:, refuses D:
python -m scripts.ml.scan_ember_source --root <dir> --label <name> --out <index.json> --hash-npy <cache.npy>
python -m scripts.ml.overlap_analysis                   # §5
python -m scripts.ml.subtype_by_week --root <dir> --out <by-week.json>   # §6 carve sizes
python -m scripts.ml.feature_compatibility              # §7
```

`scan_ember_source` requires `--root`, `--label` and `--out`; run its three passes **serially**, not
concurrently.

Artifacts: `win32-train-source-record.json`, `win32-train-index.json`,
`win32-test-index.json`, `pe-corpus-index.json`, `win32-train-by-week.json`,
`feature_compatibility.json`, `overlap_analysis.json`, `protected-state-baseline.json`, and the
extracted manifest at `E:\MalGuard\datasets\ember2024\pe_win32_train\raw\win32_train_manifest.json`.
The `.npy` identity caches under `experiments/exp-003-win32-corpus/cache/` are gitignored —
they are ~130 MB of regenerable intermediate, and the indexes that depend on them are committed.