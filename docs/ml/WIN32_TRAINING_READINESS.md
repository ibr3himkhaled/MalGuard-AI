# Win32 Training Readiness

**Question:** is the full EMBER2024 Win32 **training** corpus suitable for a future PE training run?
**Answer: C — POSSIBLE, BUT REQUIRES CURATION.** After three mandatory, deterministic,
fully-specified curation steps the corpus is **A (READY)** on the evidence available today.
**No model was trained. No model artifact exists. Training was not authorised and was not performed.**

Evidence: `WIN32_DATASET_VALIDATION.md` (measurements), `PE_SPRINT_4_REPORT.md` (the 17 items).

---

## 1. The decision

**C. Possible, but requires curation.**

Not **A (READY)** because the corpus cannot be trained on as published without doing three
specific things wrong, each of which would fail silently rather than raise:

1. **Every sample is present exactly twice.** 3,120,000 physical rows over 1,560,000 distinct
   SHA-256 values, multiplicity exactly 2 for every one of them. A row-level loader would
   double-weight every sample and report a training set twice its true size.
2. **50,751 distinct samples are not Win32.** All 3,120,000 rows declare `file_type: "Win32"`;
   101,502 rows (3.2539%) are detected as win64 (53,326), dotnet (40,602), unknown (4,006) or
   unreadable (3,568). Importing on the publisher's label would feed 50,751 non-Win32 samples
   into a Win32 model — a population larger than the entire known Win32 set in the existing
   corpus (3,219 distinct), and larger than Sprint 3 could find anywhere.
3. **There is no published validation split.** A validation set must be carved chronologically
   from the tail of train. A random carve would place week 51 beside week 0 and reintroduce
   exactly the temporal leakage the publisher's date-separated split exists to prevent.

Not **B (NOT READY)** because none of those three is a data-quality defect requiring judgement,
labelling, or a judgement call about an ambiguous row. Each is a deterministic filter whose
effect is already measured. There is no label conflict anywhere in the corpus — **zero**
identities carry both a benign and a malicious label — no invalid digest, no unparseable line,
no leakage into any existing split or the challenge set, and no schema incompatibility. Nothing
here blocks a run; something here must be corrected first.

This is the distinction from a C that would be blocked: **no human judgement is required.**
Every step below is a filter, not a decision.

## 2. Why this matters: Sprint 3's Win32 verdict is overturned

Sprint 3 concluded that Win32 was **not claimable**, against a stated ≥1,000-sample policy:

| | Sprint 3 finding (existing PE corpus only) | This corpus |
|---|---:|---:|
| Distinct Win32 samples | 3,219 | **1,509,249** |
| …of which benign | **0** | **738,544** |
| …of which in the train split | 4 | 1,509,249 |

Sprint 3's "Win32 is unsupported" was a statement about *the data that existed*, and it was
correct on that data. It is now false. Win32 moves from **0 benign training samples** to
**738,544 distinct benign Win32 samples** — 738× the claimability threshold — with the
malicious side at 770,705. This is the single largest capability change in the recovery phase,
and it arrives entirely from data acquisition rather than from modelling.

The challenge decomposition Sprint 3 reported still stands: **50.86% of the challenge set
(3,212 rows) is Win32**, backed then by 42 distinct training samples and now, on this evidence,
backed by a corpus three orders of magnitude larger. The *coverage* problem Sprint 3 identified
is now solvable. The problem it did not identify is stated in §4.

## 3. The three curation steps, with measured effect

Each is deterministic, uses only fields already verified present on all 3,120,000 rows
(`sha256`, `label`, `week_id`, `header.coff.machine`, `datadirectories`), and needs no model.
Steps 1 and 2 are measured by `scripts/ml/scan_ember_source.py`; Step 3's window sizes are measured
by `scripts/ml/subtype_by_week.py`, which refuses to divide rows by the multiplicity unless the
scan has established that multiplicity.

### Step 1 — Deduplicate to identities (mandatory)

Drop to one row per distinct SHA-256.

| | Value |
|---|---:|
| Rows in | 3,120,000 |
| Distinct identities out | **1,560,000** |
| Identities removed | 1,560,000 (exactly one duplicate each) |
| Identities with conflicting labels | **0** — dropping is unambiguous |
| Distinct MD5 | 1,560,000 — equals the SHA-256 count, so no MD5 collisions hide a duplicate |

*Rule:* keep the first occurrence by `first_submission_date`, then `sha256` for determinism.
There is no choice to make, because no identity disagrees with itself.

### Step 2 — Subtype-filter by PE metadata (mandatory)

Keep rows whose **detected** subtype is `win32`; do not trust `file_type`.

| Bucket | Rows | Distinct | Disposition |
|---|---:|---:|---|
| win32 | 3,018,498 | **1,509,249** | keep |
| win64 | 53,326 | 26,663 | route to the Win64 subtype, or drop |
| dotnet | 40,602 | 20,301 | route to the `.NET` subtype, or drop |
| unknown | 4,006 | 2,003 | drop (evidence present, unrecognised) |
| `<unreadable>` | 3,568 | 1,784 | drop (a required signal was absent) |

**50,751 distinct samples are removed by this step.** The routing alternative is attractive and
legitimate — 26,663 win64 and 20,301 dotnet samples are exactly what M12.2's models are short
of — but it is a *separate* decision about a *different* model and is not taken here.

Note that `unknown` and `<unreadable>` are not interchangeable: `unknown` means the evidence was
present and unrecognised; `<unreadable>` means the evidence was never there. Sprint 3 reported
their union as "unknown", which overstated the genuinely-unknown population. Within this corpus
the distinction is small (2,003 vs 1,784 distinct) but the rule is the point.

### Step 3 — Carve validation chronologically (mandatory)

The publisher defines exactly two splits and no validation set. Weeks are 0–51 (contiguous),
test is weeks 52–63, and each week holds exactly 30,000 distinct samples — so a carve is a
count, not a guess.

| Cut | Train weeks | Validation weeks | Distinct Win32 train | Distinct Win32 valid | Non-Win32 in valid |
|---|---|---|---:|---:|---:|
| A | 0–39 | 40–51 | **1,160,464** | **348,785** | 11,215 |
| B | 0–43 | 44–51 | **1,276,916** | **232,333** | 7,667 |
| C | 0–47 | 48–51 | **1,393,709** | **115,540** | 4,460 |

A 12-week validation window (cut A) mirrors the publisher's own 12-week test window and keeps
~77% of the corpus for training. Cut B is the better default: 232,333 validation samples is
ample for threshold selection and a confidence interval, and it retains 1,276,916 for training.

These are **measured, not derived by proportion** — `experiments/exp-003-win32-corpus/win32-train-by-week.json`,
per week, per subtype. Per-week distinct is `rows / 2`, which is exact rather than an estimate
because the corpus scan established `identities_spanning_multiple_files == 0` and a multiplicity
histogram of exactly `{2: 1,560,000}`: every identity occurs twice inside one week and never
across two. The per-week figures sum to the corpus totals exactly (win32 1,509,249; win64 26,663;
dotnet 20,301; unknown 2,003; unreadable 1,784), which is an independent confirmation of both
passes.

The subtype mix is **not** uniform week to week — win32 ranges from **28,198 to 29,426 distinct
per week** (mean 29,024, spread 1,228) — so a carve computed by scaling the corpus average would
be wrong, which is why it was measured. Week 15 carries 3,370 dotnet rows against a typical
~900, and week 51 carries 1,276 unknown rows against a typical ~30. A *contiguous tail* window
is therefore also the more stable choice, since the corpus's own outliers are scattered rather
than bunched at the end.

*Hard rule:* `week_id` decides membership. Any shuffle, stratification or random split re-introduces
temporal leakage and voids the estimate.

### What the curated corpus looks like

| Property | Value |
|---|---:|
| Distinct samples | **1,509,249** |
| Benign (distinct) | 738,544 (48.93%) |
| Malicious (distinct) | 770,705 (51.07%) |
| Label conflicts | **0** |
| Multiplicity | 1 |
| Schema | PE 1.2.0, 373 features, float64 — **COMPATIBLE**, 31,842 fidelity checks, 0 failures |
| Leakage into win32_test / pe train / pe test / pe_challenge | **0 / 0 / 0 / 0**, verified by planted-positive control |

Class balance needs no mitigation: both classes exceed 738,000. This is the one axis where the
corpus is *better* than the existing PE sub-corpora.

## 4. What this corpus does not fix

Stating the ceiling matters as much as stating the capability.

**The challenge set contains 1,447 files that are not PE at all.** 386 ELF, 805 PDF, 256 APK —
22.91% of the 6,315-row challenge set, every one with `general.is_pe = 0` and `start_bytes`
beginning `\x7fELF`, `%PDF` or `PK\x03`. No PE model can classify them because they are not PE
inputs. **Achievable challenge coverage is capped at 77.09%** no matter how good the model
becomes. Sprint 3 read this 22.91% as a model coverage gap to close; it is a gap in the
evaluation set, and closing it requires a non-PE classifier, not a better PE one.

**The Win32 gap is a routing gap before it is a data gap.** Win32 is 50.86% of the challenge, and
this corpus makes the training data available. What does *not* yet exist is an active Win32 PE
model to route to. Producing one is a modelling change and was out of scope here.

**Nothing here says a Win32 model would beat the incumbent.** The corpus is a necessary and
sufficient input condition, not a performance claim. No Win32 model exists, so no Win32 metric
exists.

## 5. Premise corrections that travel with this decision

Stated once, and they bind every number quoted above:

1. **The challenge FNR of 0.08456 is not the Sprint 2/3 candidate's.** That is **M12.1's** figure,
   and it was obtained at a **0.26406 test FPR** — 26.4% of benign PE files quarantined — using a
   threshold selected by Youden's J on a `.NET`-only validation set and then applied to a corpus
   that is 65% Win64. The Sprint 2/3 candidate's challenge FNR is **0.37530**, 4.4× worse.
2. **At matched false-alarm cost the incumbent beats the candidate.** At equal-FPR (anchor:
   `extended` test FPR 0.02028): incumbent **0.29200** < extended **0.37530** < control
   **0.43357** < v1_0_0 **0.46873** < M12.1 **0.49755**. The ranking that makes M12.1 look best
   is an artifact of comparing at different operating points.
3. **The candidate remains non-production.** `models/` is unchanged by this sprint and all three
   shipped models remain `is_active: False`.

## 6. Conditions attached to any future run

Not blockers. Each is a precondition whose absence would make a reported number uninterpretable.

1. Deduplicate to identities (Step 1) and record the distinct count in the dataset card. If a
   run reports 3,120,000 Win32 samples, it double-counted.
2. Filter by **detected** subtype (Step 2) and record the 50,751 routed/dropped. If a run reports
   "Win32", check it did not inherit `file_type`.
3. Carve validation chronologically (Step 3) and record the week boundary.
4. Re-run `scripts/ml/overlap_analysis.py` against the curated corpus before training, not after.
   Zero overlap today is a property of *this* corpus at *this* revision; a curated subset is a
   different artifact and the property must be re-established on the artifact actually used.
5. Score at a stated operating point and state the test FPR alongside every FNR.
6. Treat the 1,447 non-PE challenge rows as permanently out of reach for a PE model, and report
   coverage against the 77.09% that is reachable.

## 7. Effort and cost of the remaining work

| Item | Measured basis |
|---|---|
| Corpus already on disk | 53,744,294,785 B, integrity verified against upstream SHA-256 |
| Further download required | **0 B** |
| Curation pass | one streaming scan at 6,859 rows/s / 112.68 MiB/s → ≈7.6 min over 53.7 GB |
| Peak RAM for validation | **319.8 MiB** measured over the 50 GiB corpus — comfortably inside 15.8 GB |
| Feature extraction, corpus side | 787 rows/s flatten+vectorize → 3.1 M rows ≈ 67 min; no model needed |
| Extractor throughput, byte side | 3.9 files/s (≈2.3 MiB/s) on host binaries |
| Disk needed for a curated materialisation | ≈17 GiB distinct-row JSONL + vectorization intermediates |
| Human judgement required | **none** |

The remaining work to a trained model is the modelling itself, plus the three mechanical filters.
None of it is blocked on this corpus.

## 8. What this sprint did not do

- **No training.** No model artifact was produced, no model was fitted, no model was activated.
- **No model files touched.** `models/` is byte-identical before and after, verified by listing
  digest; all three shipped models remain `is_active: False`.
- **No corpus modified.** The `.NET`/Win64 PE corpus (40,446,269,733 B, 196 files), the Win32 test
  corpus (11,178,184,584 B, 13 files), the APK corpus and the PDF corpus are all unchanged, each
  confirmed by digest before and after.
- **No challenge data touched**, and no challenge or test split was read into any fit.
- **No near-duplicate measurement.** Recorded as a gap in §5 of the validation document, not as a
  zero.
- **No deployment, CI, Docker or frontend work.**