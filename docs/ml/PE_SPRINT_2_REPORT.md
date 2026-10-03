# PE Sprint 2 Report — `.NET` + Win64

**Milestone:** M12.2. **Status:** complete.
**No production model was modified or activated.** All candidates live under
`experiments/`. The three shipped artifacts are byte-identical to before this work.

**Read this first.** Three findings dominate everything else:

1. **The challenge set is not the set of hard .NET samples.** 73.77% of it is
   Win32 and malformed PEs for which the corpus contains **4 and 70 distinct
   training samples**. A single challenge FNR is mostly a measurement of
   untrained subtypes.
2. **The production incumbent misses 88.9% of Win64 evasive samples**, and nothing
   in the request path was checking. This is pre-existing, not introduced here.
3. **The new model is significantly better than the incumbent and still not
   deployable as a drop-in**, because it has 2.8× the false-positive rate at its
   selected operating point and its own challenge FNR is 13× its test FNR.

---

## 1. Deterministic feature generation — premise corrected

The brief's premise was that feature generation uses runtime-randomised `hash()`.
**It does not.** The shipped path has used `stable_string_key` (SHA-256 prefix →
`[0, 65536)`) since before the baseline commit `4fe92f0`. Using `hash()` was true
of *historical training* code only.

Changing correct code and calling it a repair would have been worse than doing
nothing, so determinism was verified rather than "fixed". Three layers, all green
(`tests/unit/test_ml/test_pe_determinism.py`, 41 tests):

| Layer | Result |
| --- | --- |
| 15 golden enum vectors | digest `d95f8611aeb532ec65f81c11f219438d7601a7e2e70a3f0d05fa0cbb7e944d4d` |
| 5 subprocesses, `PYTHONHASHSEED ∈ {0,1,12345,99999,random}` | **one** identical digest |
| Static AST scan | no `hash`, `getenv`, `environ`, `time`, `monotonic`, `perf_counter`, `random` |

A negative control confirms the probe can fail: legacy `hash() % 65536` yields four
distinct digests across seeds.

**What was actually broken was determinism's neighbour — meaning.**
`machine` and `subsystem` were deterministic, reproducible, and meaningless: they
carried opaque hash values where canonical PE/COFF codes belong. `PE_SCHEMA_VERSION`
goes **1.1.0 → 1.2.0**, schema_id `4e90a866324b0758`. Two feature *values* change;
no names, no ordering. Unknown enum names map to a reserved band
`[65536, 131072)` = `SHA-256(repr(name))[:2] + 65536`, collision-free by
construction against canonical codes. `repr` and not `str`, so `None`, `1` and
`"None"` do not collide.

1.1.0 was **not** silently mutated; the version is the record of the change.

## 2. An inherited off-by-one, documented rather than renamed

`thrember`'s `datadirectories[0]` is a metadata dict (`has_relocs`,
`has_dynamic_relocs`), not a data directory. Feature `dd_N_*` therefore reads PE
data directory **N−1**, and `dd_15_size` is the CLR/COM_DESCRIPTOR header — which
is what makes .NET detection possible at all.

The 96 inherited column names were **not** renamed: they are a published contract,
and renaming would break every stored artifact. The offset is documented and pinned
by a test so it cannot drift unnoticed.

## 3. Win64 corpus — provenance and physical facts

Inspected before processing, per instruction.

| Property | Value |
| --- | --- |
| Source | `https://huggingface.co/datasets/joyce8/EMBER2024` |
| Pinned revision | `3d23efef7c0f0b702c5024400cfff4c3744a3832` |
| License | **Apache-2.0** (verified from the dataset card at that revision, not assumed) |
| Subtype | `Win64` |
| Files | 64 (52 train, 12 test) |
| Compressed | 5,853,142,901 B train + 1,176,459,716 B test = **7.03 GB** |
| Per-file SHA-256 | recorded in `datasets/ember2024/pe/raw/win64_manifest.json` |

The brief's "8.2 GB corpus" is `.NET` + Win64 combined; Win64 alone is 7.03 GB
compressed. Measured extraction ratio on `.NET`: 1.16 GB zip → 5.32 GB JSONL
(4.59×). **The existing `.NET` dataset is preserved unchanged.**

## 4. Corpus audit — the corpus was not assumed clean

`scripts/ml/audit_corpus.py`, artifact `experiments/corpus-audit.json`. Reads
sidecars in place and never opens the multi-GB matrix.

| Split | Subtype | Rows | Distinct | Removed | Benign share | Weeks |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| train | dotnet | 520,000 | 260,000 | 260,000 | 0.5000 | 52 |
| train | win64 | 1,040,000 | 520,000 | 520,000 | 0.5000 | 52 |
| test | dotnet | 120,000 | 59,953 | 60,047 | 0.5000 | 12 |
| test | win64 | 240,000 | 119,993 | 120,007 | 0.5000 | 12 |
| challenge | unknown | 6,315 | 6,315 | 0 | 0.0000 | 64 |

**1,926,315 physical → 966,261 distinct. 49.84% removed.**

Findings that change how the rest must be read:

- **Multiplicity-1 distinct samples = 6,315 = exactly the challenge count.** Every
  train/test sample appears ≥2×; challenge rows are never duplicated. Row counts
  overstate evidence by 2×.
- **Cross-split identity overlap is 0 *before* de-duplication.** EMBER2024's own
  splits are sample-disjoint, so de-duplication was not masking a leak. **This
  corrects M12.1**, which recorded the overlap as zero *only because de-dup ran
  first* — a much weaker statement.
- **Benign share is exactly 0.5000 in every single file.** Per-file 50/50
  construction. It does not match deployment priors, so these false-alarm numbers
  describe the corpus, not the world.
- **The challenge set spans all 64 weeks**, including every training week. It is
  not temporally separated and must never be pooled with a temporal split.
- Zero label-conflict groups, zero invalid rows, zero missing identities, zero
  non-finite cells, zero required-key violations. `zero_filled_total` 127,376,
  max 52 per row.

## 5. Split protocol

Temporal, and temporal by default.

| Property | Value |
| --- | --- |
| Split fingerprint | `e38d1046d06bda0b6c513ef9aa97001e` |
| Dataset digest | `cec8892c7ad0076963d17515e8b34c45353e8f0f48584185e5acb32e3e4aa8dd` |
| Seed | `20261004` |
| Sizes | train 660,000 / validation 120,000 / test 179,946 / challenge 6,315 |
| Strategy | temporal, **week** granularity; `validation_fraction` is a fraction of weeks |

`assert_temporal_ordering` enforces it: train's last week is 2024-09-15, test's
first is 2024-09-22, zero shared weeks.

**Test discipline.** TEST informed no feature choice, no hyperparameter, no
threshold, no arm choice. Selection was validation ROC AUC and nothing else.
`assert_test_untouched` and the `SelectionLedger` record this; `ablation.json`
states `selection_was_on: "validation ROC AUC only"`.

One limitation, stated: the split fingerprint covers the bundle including its own
`description`/`derivation`, so it cannot validate an independently reconstructed
split. Reconstruction is instead checked by sizes + week sets + distinct-sample
counts, which do match exactly.

## 6. Ablation — three arms, one variable each

Full detail in `PE_ABLATION_STUDY.md`. Summary:

| Arm | Cols | Isolates | Val AUC | Test AUC | Test MCC | Test FPR | Test FNR | Challenge FNR |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `v1_0_0` | 231 | the v1.0.0 floor | 0.99715 | 0.99690 | 0.95064 | 0.02388 | 0.02548 | 0.42328 |
| `control` | 231 | extractor repairs, no new features | 0.99717 | 0.99696 | 0.94979 | 0.02557 | 0.02464 | 0.39715 |
| `extended` | 373 | +142 new features | 0.99770 | 0.99775 | 0.95786 | 0.02028 | 0.02187 | 0.37530 |

Single split fingerprint, single dataset digest, single seed across all three —
recorded as invariants and asserted.

**Paired, 400 stratified bootstrap replicates:**

| Comparison | ΔAUC | 95% CI | Also significant |
| --- | ---: | :---: | --- |
| `control` − `v1_0_0` | +0.00006 | [+0.00002, +0.00011] | MCC **−0.00086**, FPR **+0.00169** |
| `extended` − `control` | +0.00078 | [+0.00070, +0.00087] | MCC +0.00807, FPR −0.00529 |
| `extended` − `v1_0_0` | +0.00085 | — | MCC +0.00721, challenge FNR −0.04798 |

The extractor repairs are **practically nil for discrimination** — +0.00006 AUC,
with three of seven metrics moving the wrong way. This corrects M12.1's reading
that `timestamp` (rank-1 by gain share) was important: in `v1_0_0` that column is
a wrong-field read and constant `0.0`, and populating it correctly moves AUC by
six ten-thousandths.

## 7. Training procedure

One command, `scripts/ml/train_pe_experiment.py`, with explicit dataset identity,
manifest digest, schema id, seed, output dir and training config. It refuses to
write under the production model directory and never auto-activates. The run
recorded `production_dir_hit: false`, `model_activated: false`.

Three bugs found and fixed along the way:

- **`prepare()` crashed on a stale cache under Windows.** The validation matrix
  was memory-mapped, then reopened for writing while still open → `OSError:
  [Errno 22]`. Restructured so sidecar validation completes before any array is
  opened. Pinned by `test_a_stale_cache_rebuilds_rather_than_failing`.
- **`build_model` ignored `n_jobs`.** Defaults were applied outside `params`, so
  thread count was not overridable. Moved inside.
- **`--subtypes` could silently drop a challenge file.** It now refuses to run if
  it would.

## 8. Evaluation by subtype — and the aggregate that must not be quoted alone

Overall PE test, `.NET` subset, Win64 subset and the challenge set are reported
separately, always with sample counts and distinct-sample counts.

`.NET` is the harder subtype for every arm. The candidate's Win64 test FPR is
0.01509; its `.NET` test FPR is 0.03068 — **twice the false-alarm rate on the
subtype production actually targets.** `.NET` has no coverage inside
EMBER2024's `Win64_*` files and vice versa, so this is a real distributional gap.

| Model | `.NET` AUC | `.NET` FPR | Win64 AUC | Win64 FPR |
| --- | ---: | ---: | ---: | ---: |
| `extended` | 0.99667 | 0.03068 | 0.99814 | 0.01509 |
| incumbent | 0.99160 | 0.01903 | 0.99687 | 0.00123 |

## 9. The challenge set: composition, coverage, and a correction

The EMBER2024 challenge files carry **no subtype token** in their filenames, so
preparation labels every row `unknown` and the set slices into one meaningless
bucket. Detecting subtype from the **features** — the same production
`detect_pe_subtype` the routing gate uses — gives:

| Subtype | Rows | Share | Distinct training samples |
| --- | ---: | ---: | ---: |
| **win32** | 3,212 | **50.86%** | **4** |
| **unknown** | 1,447 | **22.91%** | **70** |
| dotnet | 842 | 13.33% | 266,819 |
| win64 | 814 | 12.89% | 513,107 |

Challenge FNR per model per subtype (Wilson 95%; the block is all-malicious, so
AUC, MCC and FPR are undefined and are not reported):

| Model | Overall | win32 | unknown | dotnet | win64 |
| --- | ---: | ---: | ---: | ---: | ---: |
| `v1_0_0` | 0.42328 | 0.31382 | 0.77816 | 0.16508 | 0.49140 |
| `control` | 0.39715 | 0.53300 | **0.18659** | **0.13183** | 0.50983 |
| `extended` | **0.37530** | 0.31849 | 0.59572 | 0.13539 | **0.45577** |
| incumbent | 0.44386 | 0.34029 | 0.52315 | 0.27197 | **0.88943** |

**The headline correction.** M12.1's `.NET`-only model scored challenge FNR
**0.08456** on these same 6,315 rows. The `.NET`+Win64 candidate scores
**0.37530** — **4.4× worse**. Adding 513,107 distinct Win64 samples to 266,819
.NET samples made performance on the evasive set substantially worse, because the
evasive set is mostly not either.

Two further findings, both only visible once the set is sliced:

- **The extractor repairs matter here.** `unknown` FNR 0.77816 → 0.18659.
  Repairing five wrong-field reads changes how the model treats *malformed* PEs,
  which benign-vs-malicious discrimination never exercises. This is the strongest
  evidence in the sprint that the repairs are real.
- **The 142 new features regress `unknown` badly** — 0.18659 → 0.59572 — while
  improving win32 and win64. The aggregate improvement conceals a 0.41 FNR
  regression on 1,447 samples.

Restricted to the two subtypes actually trained on, `extended` misses **0.29288** —
still **13.4×** its own test Win64 FNR of 0.02105. Coverage explains part of the
gap and not all of it.

## 10. Routing safety

Full detail in `PE_SUBTYPE_SUPPORT.md`. The rule:

> A PE model may only be asked about a PE subtype it was trained **and** evaluated
> on. Every other case returns an honest "I do not know", never a number.

Detection is **CLR-first**, then machine width — because an AnyCPU managed
assembly and a native AMD64 executable are both `IMAGE_FILE_MACHINE_AMD64`, and a
machine-first detector files the first as Win64. The gate would be "working", but
for the wrong reason, and the operator's log would say `win64` for a .NET file.

A **missing** signal is not a **negative** one: if `dd_15_size` is absent the
detector returns UNKNOWN rather than falling through to machine width, because
optional features are zero-filled before vectorisation and a zeroed CLR header is
indistinguishable from a native image.

**An empty declaration means "supports nothing"**, not "everything". A PE model
with no `supported_pe_subtypes` cannot be registered. The universal contract is
exempt via `target_analyzer != "pe"` — a decision about the declared contract,
not a technical absence of signals, and a test asserts the universal contract
*does* carry `machine` and `dd_15_size` so the exemption can never be mistaken for
"the signals are missing".

Supported: `dotnet`, `win64` — and **only** for the exp-002 candidate.
Refused: `win32` (4 distinct training samples), `unknown` (70), and anything
undeclared.

**Live exposure, reported not fixed.** All three shipped models declare
`target_analyzer: "universal"` and are exempt from the gate. A Win64 PE upload is
scored by the active production model today with no per-subtype check, and that
model misses **88.9%** of Win64 evasive samples.

A real bug this work found: `ModelRegistry.register` wrote `supported_pe_subtypes`
to the sidecar but did not pass it to the in-memory `ModelRecord` it cached. Since
`load()` returns the cached record, a freshly registered PE model had an empty
declaration for its whole lifetime *in the registering process* — refusing every PE
upload — and worked correctly in the next one. It passed a naive round-trip test
because that test built a second registry and re-read from disk.

## 11. Reproducibility

Full detail in `PE_REPRODUCIBILITY.md`. The brief's premise was that artifacts are
not bit-reproducible at fixed seed. That is true of the **file** and false of the
**model**.

Root cause: the payload embeds
`trained_at: datetime.now(timezone.utc).isoformat()`. Nothing is non-deterministic
about the learning; the *provenance record* is, by design. Two digests are now
recorded:

| Digest | Coverage | Reproducible? |
| --- | --- | --- |
| `artifact.sha256` | file on disk, wall clock included | no, by design |
| `artifact.model_sha256` | payload with `trained_at` removed | **yes** |

`trained_at` is **kept** — it is real provenance, and the fix is to hash around it,
not erase it. `run_name` is also deliberately retained: it is an identity claim, not
model content, so a re-run must hold it fixed and vary only `output_root`.

Estimator probe, three conditions (same process twice; fresh process per
`PYTHONHASHSEED ∈ {0,1}`; fresh process single-threaded), comparing pickle digest,
parameter digest and a **vendor tree digest**:

> **XGBoost 3.3.0, LightGBM 4.7.0 and scikit-learn 1.9.0 logistic regression are
> all bit-reproducible.** `cause: null`. `rungs_that_did_not_run: []`.

A negative control confirms the probe can fail: perturbing one input row moves the
XGBoost tree digest.

**Two probe bugs are recorded because both would have produced confident false
statements.** Walking XGBoost's `Booster` finds **zero** numpy attributes — the
trees are in C++ — so the probe was comparing a six-element logistic head and
calling it "trees identical"; the fix routes through `save_raw()` and
`model_to_string()`. And `None == None` made a rung where *nothing* computed
report agreement; `summarise_rung` now distinguishes ran-and-agreed,
ran-and-disagreed, and **did not run**. The first run's single-threaded XGBoost
and LightGBM numbers are garbage and are cited nowhere.

Not claimed: cross-**machine** bit-identity (BLAS/libm summation order), and
cross-**version** (a LightGBM upgrade changes every digest).

## 12. Comparison against the production incumbent

The incumbent's own published metrics were **not** reused. Its sidecar records
test-set model selection, so its headline figures are optimistic by construction:

> "TEST-SET MODEL SELECTION: the winning model was chosen by max(auc_roc) on the
> test set itself (train_universal.py). The published test_auc_roc is therefore
> the maximum of three optimistic estimates and is biased upward."

Everything below is recomputed from scratch. Two preconditions were proven first:
1,926,315 row identities element-wise identical across both corpora, and the
incumbent's 231 declared `feature_names` equal the current universal
`FEATURE_NAMES` exactly.

No threshold is recorded anywhere in the artifact, so `0.5` (the library default)
is assumed and flagged as an assumption.

| Model | Test AUC | MCC | F1 | Precision | Recall | FPR | FNR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| incumbent | 0.99454 | 0.87601 | 0.93111 | **0.99191** | 0.87733 | **0.00716** | 0.12267 |
| `extended` | **0.99775** | **0.95786** | **0.97892** | 0.97970 | **0.97813** | 0.02028 | **0.02187** |

Paired, 400 replicates: AUC **+0.00320** [+0.00302, +0.00340]; MCC +0.08184; FNR
−0.10080; **FPR +0.01312 [+0.01227, +0.01389] — significantly *worse*.**

### 12.1 The incumbent's FPR advantage is a threshold artefact

At its own threshold the incumbent's FPR is 3.5× lower. That does not survive
equalisation. Re-thresholding every model to the **same test FPR of 0.02028**:

| Model | Matched threshold | **Matched FNR** |
| --- | ---: | ---: |
| incumbent | 0.18987 | 0.05492 |
| `v1_0_0` | 0.58713 | 0.02907 |
| `control` | 0.62085 | 0.03076 |
| `extended` | 0.50374 | **0.02187** |

At equal false-alarm cost `extended` misses **2.5× less malware**. The incumbent
shipped at an untuned `0.5`; the candidates used Youden's J on validation, which
maximises `TPR − FPR` and does not penalise false positives. Comparing an untuned
threshold against a tuned one measures the tuning, not the model.

Descriptive only: no threshold recorded, no artifact produced.

### 12.2 Verdict

**The candidate is significantly better than production under the same protocol,
on the same rows, through the same code, with the incumbent's published figures
discarded.** That is a defensible claim.

It is **not** a claim that the candidate should be activated. Three things block
that:

1. **Youden's J is the wrong objective if false alarms cost anything.** It halved
   the test FPR gain relative to `control` while still leaving the candidate 2.8×
   worse than the incumbent's operating point. Threshold selection needs to
   optimise the actual cost ratio, not balanced accuracy.
2. **Challenge FNR 0.29288 on supported subtypes** is 13.4× its own test FNR. AV
   evasion is the open problem.
3. **The `unknown` regression from the 142 features** (0.18659 → 0.59572) is
   unexplained and large.

---

## Limitations carried forward

1. **Win32 cannot be supported from this corpus.** 4 distinct training samples.
   A separate Win32-labelled source is required; EMBER2024's PE side has none.
2. **Benign share is exactly 0.5000 per file.** False-alarm rates describe the
   corpus, not deployment.
3. **The challenge set is not temporally separated** — it spans all 64 weeks
   including every training week.
4. **Wilson intervals assume independent rows.** Malware-family correlation makes
   true intervals wider.
5. **The sidecar `schema_id` on production models** (`d0382dd831d6348a`, 16-hex)
   differs from the current universal digest (`9e8169dd826762ec`, 64-hex) under a
   different scheme. The feature lists were verified identical, so scoring is
   valid, but this is a cross-era provenance inconsistency worth recording.
6. **`NONDETERMINISTIC_PAYLOAD_KEYS` is hand-maintained.** A new wall-clock field
   will silently break digest reproducibility until a second run disagrees. No
   test fails on a new timestamp-shaped key.
7. **`thrember` is not on PyPI** and survives only in `.venv`. Its
   `PEFeatureExtractor.dim = 2568` is not the 231-feature contract; training must
   read raw JSONL.
8. **G11/CI remains open** from a prior phase and was explicitly out of scope here.

## Recommended next steps

1. **Acquire a Win32-labelled source.** It is the single largest gap: 50.86% of
   the challenge set, 4 training samples.
2. **Re-threshold on a real cost ratio,** not Youden's J. The candidate's
   discrimination is settled; its operating point is a product decision.
3. **Investigate the `unknown` regression** (0.18659 → 0.59572) from the 142
   features. Malformed-PE handling may need an explicit arm.
4. **Build an evasion-aware training signal,** not just more features. The gap
   between test FNR and challenge FNR is a coverage problem, not a capacity one.
5. **Re-audit the production `universal` exemption** with the 0.88943 Win64
   challenge FNR in hand. The exemption is deliberate; the number is not
   comfortable.
6. **Add a temporal holdout to the challenge set** so it can be used for selection
   without leaking.