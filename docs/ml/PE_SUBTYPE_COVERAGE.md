# PE Subtype Coverage — What Is Actually Trainable, Measured, and Claimable

**Sprint 3 · corpus `e412ee4ac6809f43` · schema `4e90a866324b0758` (1.2.0), 373 features**

Reproduce with:

```
python -m scripts.ml.subtype_inventory \
    --cache experiments/exp-002-pe-dotnet-win64/cache \
    --json experiments/exp-002-pe-dotnet-win64/subtype-inventory.json
```

---

## 1. Scope and claim policy

Four subtypes are in scope: `.NET`, Win64, Win32, and malformed/unclassified. For each the
inventory reports physical rows, distinct samples, class distribution, and presence in every
split.

**Claim policy: a subtype may be claimed only with ≥ 1,000 distinct training samples.**

The threshold is a stated rule, not a judgement made after seeing the results. Its value is
checkability: a reader who disagrees with 1,000 can re-run the inventory and apply their own
number, and the verdict for every subtype here is far enough from the boundary that the choice
does not change the outcome. `.NET` and Win64 pass by two orders of magnitude; Win32 and
`unknown` fail by two.

**This document does not claim universal PE ML support.** Two of the four subtypes cannot be
claimed. That is the finding, not a caveat attached to it.

## 2. Subtype comes from extracted PE metadata, never from a filename

Detection uses the production `detect_pe_subtype` on two features already in the 373-column
contract: `dd_15_size` (the CLR Runtime Header size) and `machine` (the COFF machine code).
CLR presence is checked first, because an AnyCPU .NET assembly carries `AMD64` — machine type
alone would file it under Win64.

This was not a stylistic choice. Filenames and features **disagree on 19,680 rows (1.02%)** of
the corpus:

| filename token | → detected | rows | |
|---|---|---|---|
| `dotnet` | `dotnet` | 639,978 | |
| `win64` | `win64` | 1,265,210 | |
| `dotnet` | `unknown` | 8 | disagrees |
| `dotnet` | `win32` | 14 | disagrees |
| `win64` | **`dotnet`** | **14,640** | **disagrees** |
| `win64` | `unknown` | 150 | disagrees |
| `unknown` | `dotnet` | 842 | disagrees |
| `unknown` | `win32` | 3,212 | disagrees |
| `unknown` | `win64` | 814 | disagrees |
| `unknown` | `unknown` | 1,447 | |

Three consequences:

* **14,640 rows in Win64-named files are .NET binaries.** A substantial corpus-level mislabel in
  the publisher's own file naming. A filename-derived subtype split would have put 14,640 .NET
  samples into Win64 and reported a Win64 benign share that does not exist.
* **Every challenge file's filename carries the token `unknown`** — including 3,212 Win32 and 814
  Win64 samples. A filename-derived challenge breakdown would have reported a single 6,315-row
  `unknown` slice and no subtype analysis at all.
* The 8 `dotnet → unknown` and 14 `dotnet → win32` rows are genuine extraction failures inside
  files that claim to be managed code.

## 3. Physical rows are not evidence

| | physical rows | distinct samples | ratio |
|---|---|---|---|
| whole corpus | 1,926,315 | 966,261 | 1.99× |
| `dotnet` | 655,460 | 328,097 | 2.00× |
| `win64` | 1,266,024 | 633,419 | 2.00× |
| `win32` | 3,226 | 3,219 | 1.002× |
| `unknown` | 1,605 | 1,526 | 1.05× |

The `.NET` and Win64 corpora are duplicated almost exactly 2:1 — 327,255 and 632,605 distinct
samples respectively come from a group that appears more than once. Two copies of one binary are
one observation, so the training split's nominal 660,000 rows represent **fewer independent
samples than that**, and every figure in this document uses distinct samples. Quoting
"1.9 million training rows" would overstate the evidence by a factor of two.

The subtype inventory therefore reports both counts and, for each subtype, how many of its
distinct samples were drawn from a duplicated group.

## 4. Inventory

Splits are temporal: earlier weeks train, later weeks test. 2023-09-24 → 2024-12-08, 64 weeks.
Split sizes 660,000 / 120,000 / 179,946 / 6,315 after de-duplication.

| subtype | rows | distinct | benign | malicious | benign % | weeks | train | valid | test | challenge | claimable |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `dotnet` | 328,097 | 328,097 | 164,881 | 163,216 | 0.5025 | 64 | 226,441 | 40,378 | 60,436 | 842 | **yes** |
| `win64` | 633,419 | 633,419 | 315,010 | 318,409 | 0.4973 | 64 | 433,517 | 79,590 | 119,498 | 814 | **yes** |
| `win32` | 3,219 | 3,219 | **0** | 3,219 | **0.0000** | 64 | **4** | **0** | 3 | 3,212 | **NO** |
| `unknown` | 1,526 | 1,526 | 55 | 1,471 | 0.0360 | 64 | **38** | 32 | 9 | 1,447 | **NO** |

`.NET` and Win64 are claimable: hundreds of thousands of distinct training samples, balanced
classes (benign shares 0.5025 and 0.4973), and every split populated. Win32 and `unknown` are
not, for reasons that are structural rather than marginal.

### 4.1 Why `win32` cannot be claimed from this corpus

**4 distinct training samples, and zero benign ones anywhere in the corpus.**

A classifier fitted on that learns "everything Win32 is malicious." Not "poorly" — it learns the
only rule the data supports, and that rule is wrong for every real benign 32-bit binary. There is
no threshold, feature or regularisation that repairs a training set with one class.

The 3 test rows are equally unusable: all malicious. And Win32's challenge FNR (0.31849 for the
Sprint 2 candidate) is *better* than its test FNR (0.66667) — which means the 3 test rows are
unrepresentative and there is no measurement of Win32 capability in this corpus at all.

### 4.2 Why `unknown` cannot be claimed

38 distinct training samples, 55 benign across the entire corpus, and the challenge slice is
1,447 rows — **22.91% of the evaluation set**.

This is a different problem from Win32 and the distinction matters. Win32 is a coherent,
recognisable population with no data. `unknown` is *malformed or unclassifiable PE* — a residual
category holding together anything the detector could not classify, which is not a class any model
can learn. Adding more of it would not help; the 55 benign rows are the real constraint.

### 4.3 Challenge-set composition

| subtype | rows | share |
|---|---|---|
| `win32` | 3,212 | **50.86%** |
| `unknown` | 1,447 | **22.91%** |
| `dotnet` | 842 | 13.33% |
| `win64` | 814 | 12.89% |
| **total** | **6,315** | |

**73.77% of the challenge set is backed by 42 distinct training samples** (4 Win32 + 38 unknown).
The subtypes with 660,000 training rows between them account for 26.2% of the rows being
evaluated. That inversion is the structural reason the Sprint 2 candidate's challenge FNR is
0.37530 while its test FNR is 0.02187.

## 5. The Win32 investigation

### 5.1 The corpus exists at the source

`Win32_train.zip` and `Win32_test.zip` are published at the same Hub repository the `.NET` and
Win64 corpora came from:

| | source |
|---|---|
| repo | `joyce8/EMBER2024` (Apache-2.0, read from the Hub card, not assumed) |
| revision | `3d23efef7c0f0b702c5024400cfff4c3744a3832` — the same pinned revision as `.NET` and Win64 |
| `Win32_train.zip` | 12,321,281,336 B (12.3 GB) |
| `Win32_test.zip` | 2,593,425,203 B (2.6 GB) |

So the honest answer to "is a labelled Win32 corpus obtainable?" is **yes**. The reason Win32
remains unsupported is not its absence.

### 5.2 Why `Win32_train.zip` was not fetched

Three reasons, in order of weight:

1. **Disk arithmetic, from a measured ratio rather than an estimate.** `Win32_test.zip` is
   2.42 GiB and extracted to **10.41 GiB — a ratio of 4.310×, measured, not assumed.**
   `Win32_train.zip` is 11.48 GiB, which projects to **49–51 GiB extracted and a ~61–63 GiB peak**
   (the range spans the two other measured ratios in this repository, 4.280× and 4.479×).

   `D:` — the volume holding the `.NET` and Win64 corpora that live results are built on, and
   where the caches and `experiments/` live — has **24.2 GiB free**, and that figure is *after*
   this sprint's own 10.41 GiB Win32 test extraction. Fetching the train split there would require
   deleting corpora that existing results depend on.

   `E:` has 203.5 GiB free and would hold it comfortably. Whether corpus data, caches and
   experiments may be split across volumes is a repository-owner decision, not a fetch script's —
   so it is raised here rather than acted on.
2. **The in-corpus Win32 data is unusable regardless.** 7 Win32 samples exist in the PE corpus
   (4 train + 3 test) and **all are malicious**. Downloading 11.48 GiB would not change the fact
   that the *current corpus* cannot train a Win32 classifier; a training run would have to be
   paired with the new corpus anyway, which is a separate decision.
3. **Evaluation came first.** Whether the current models work on Win32 *at all* was unmeasured, and
   §5.3 shows it is measurable from the 2.42 GiB test split alone.

### 5.3 What was fetched, and what it establishes

`Win32_test.zip` was fetched, pinned and extracted; the archive was removed after extraction, so
no 2.42 GiB of zip is retained.

The test split is stored **outside** the training corpus directory, at
`datasets/ember2024/pe_win32_test/raw/` rather than `datasets/ember2024/pe/raw/`. This is not a
naming convention — it is the mechanism. Both corpus-discovery paths glob *within* the directory
they are handed: `EMBER2024Adapter.jsonl_sources` walks `self._raw_dir`, and
`preparation.discover_sources` globs `raw_dir`. Neither can see a sibling directory, so the split
cannot be prepared into a training bundle by pointing the pipeline at the training corpus and
expecting it to find this. (Both paths *would* classify it correctly if pointed at deliberately —
`subtype_from_name` understands the `Win32` token and `classify_source` reads the `_test` suffix —
which is the desired behaviour for an evaluation run and the reason the exclusion is positional
rather than nominal.)

The archive was deleted after extraction (10.41 GiB of JSONL replaces 2.42 GiB of zip),
per-file SHA-256 digests are recorded, and the manifest states its purpose as evaluation-only.

<!--WIN32_VALIDATION-->

Six of seven checks pass. The seventh is the finding.

**720,000 rows · 359,994 distinct SHA-256 · 360,000 benign / 360,000 malicious · 12 weekly files
covering 2024-09-22 → 2024-12-14 (`week_id` 52–63), 60,000 rows each.**

| check | result |
|---|---|
| has both classes | **pass** |
| ≥1,000 benign rows for an FPR | **pass** — 360,000 benign |
| duplicate rate matches the `.NET`/Win64 corpora | **pass** — 49.999% (1.99×, same structural 2:1) |
| every file is a named test week | **pass** — all 12 |
| submissions fall inside declared windows | **pass** — all 12, ±1 day for ISO week boundaries |
| subtype derivable from most rows | **pass** — 99.616% (717,236 classified, 2,764 unreadable) |
| **declared `file_type` agrees with the PE header** | **FAIL — 24,130 rows (3.35%)** |

#### The publisher's `file_type` field is wrong for 3.35% of rows

Every row declares `Win32`. Re-deriving the subtype from each row's own PE header, using the
production detector, does not agree:

| declared → detected | rows | share | what they actually are |
|---|---|---|---|
| `Win32` → `win64` | 14,448 | 2.007% | 64-bit images — mostly ARM64, plus R4000, PowerPC, LoongArch64, RISC-V |
| `Win32` → `unknown` | 5,738 | 0.797% | machine codes outside the known 32/64-bit set, or absent |
| `Win32` → `dotnet` | 3,944 | 0.548% | **managed assemblies** — AnyCPU, so machine width alone would file them Win64 |

A corpus named `Win32` that contains 3,944 .NET assemblies and 14,448 64-bit images is not a
minority edge case; it is 1 in 30 rows. **This is the filename-is-not-a-label finding confirmed
again at the level of an entire published corpus**, from a different publisher, with a
machine-readable field rather than a filename.

#### What the corpus is actually good for

| detected subtype | rows | distinct | benign | malicious | benign % | usable for an FPR? |
|---|---|---|---|---|---|---|
| **`win32`** | **693,106** | **346,553** | **343,076** | **350,030** | **0.4950** | **yes** |
| `win64` | 14,448 | 7,224 | 14,426 | 22 | 0.9985 | yes |
| `unknown` | 5,738 | 2,869 | 1,404 | 4,334 | 0.2447 | yes |
| `dotnet` | 3,944 | 1,966 | 834 | 3,110 | 0.2115 | no — 834 benign |
| `<unreadable>` | 2,764 | — | — | — | — | header omits a field the detector needs |

**The feature-derived Win32 slice is 346,553 distinct samples with a 0.4950 benign share** —
against the PE corpus's 3,219 distinct Win32 samples with **zero benign**. That is a 108× increase
in distinct samples and the difference between an unmeasurable subtype and a measurable one.

So the answer to "is a labelled Win32 corpus obtainable?" is not just yes — **Win32 capability
becomes measurable from a 2.42 GiB download that is already on disk**, with no commitment to the
11.48 GiB train split. Every remaining Win32 question is an evaluation question, not a training one.

Two caveats on that slice. It is **evaluation data**, so scoring it can measure a model but cannot
train one; the claim policy counts distinct *training* samples, and this split has none. And its
balance (0.4950) is a property of this split's construction, not of Win32 files in the wild.

A side observation worth recording: the `win64` rows inside this Win32-named corpus are **99.85%
benign** (14,426 of 14,448), while the `unknown` rows are 75.5% malicious. Whatever filtering
the publisher applied to assemble the archive, it did not align with PE headers.

### 5.4 The decision

**Win32 is unsupported for ML prediction.** Not "not yet evaluated" — unsupported, and explicitly
so in the capability records in `PE_SAFE_ROUTING.md`.

The reason recorded is the accurate one: **the corpus exists at a validated source with an
Apache-2.0 licence and the same `label` / `sha256` / `week_id` row shape as the already-accepted
`.NET` and Win64 corpora; it was not downloaded because `D:` lacked the ~61 GiB its extraction
would require, and training on it was not attempted because that is a larger decision than this
sprint's remit.**

Recording it as "does not exist" would have been false. Recording it as "available and
integrated" would have been false. Both errors were available and both were declined.

What did change is that the gap is now **measurable rather than hypothetical**: the 346,553-distinct
Win32 slice sits on disk, balanced and labelled, so the next person to touch this needs a scoring
run rather than a data-acquisition project.

## 6. What may and may not be claimed

| claim | verdict | evidence |
|---|---|---|
| ML support for `.NET` PE | **supported** | 226,441 distinct training samples; balanced; evaluated per subtype in `PE_CHALLENGE_ANALYSIS.md` |
| ML support for Win64 PE | **supported** | 433,517 distinct training samples; balanced; evaluated per subtype |
| ML support for Win32 PE | **NOT supported** | 4 distinct training samples, 0 benign in corpus; a 346,553-distinct evaluation slice now exists at a validated source but has no training data |
| ML support for malformed / unclassifiable PE | **NOT supported** | 38 distinct training samples, 55 benign corpus-wide; the constraint is the absence of benign examples, and they cannot be selected for directly because `unknown` is by construction the set this feature contract cannot classify |
| Universal PE ML support | **NOT claimed** | two of four subtypes unclaimable; the two shipped models record no PE subtype evidence at all |

## 7. Limitations

* The inventory is **corpus-scoped**. It describes the `.NET` + Win64 PE corpus, not PE files in
  the wild. A subtype absent from a public corpus is not a subtype that does not occur.
* Subtype detection uses exactly two features. A binary with a CLR header is `.NET`; otherwise the
  machine code decides. This is the production rule, used so the inventory cannot drift from the
  gate that would actually refuse a prediction — but it means `unknown` is "not classifiable by
  this rule", not "malformed" in a general sense.
* `MIN_TRAINING_SAMPLES = 1000` is a policy choice. It is stated so it can be disagreed with, and
  no subtype's verdict changes under any plausible alternative value.
* `win32` and `unknown` test coverage is 3 and 9 rows. Per-subtype *test* metrics for those two
  are not measurements, and are reported as such wherever they appear.