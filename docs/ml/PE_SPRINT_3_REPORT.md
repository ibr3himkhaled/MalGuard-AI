# PE Sprint 3 Report — Subtype Truth, Capability Metadata, and Safe Routing

**Scope:** make the PE ML layer's support claims true, and subtype-aware.
**Authority withheld by the brief:** activation of any model; modification of any production
model; any claim of universal PE support.
**Companion documents:** [`PE_SUBTYPE_COVERAGE.md`](PE_SUBTYPE_COVERAGE.md) ·
[`PE_SAFE_ROUTING.md`](PE_SAFE_ROUTING.md) · [`PE_CHALLENGE_ANALYSIS.md`](PE_CHALLENGE_ANALYSIS.md)

---

## 1. The subtype inventory — features, never filenames

Four subtypes: `.NET`, Win64, Win32, malformed/unclassified. Subtype is derived from extracted PE
metadata (`dd_15_size` for CLR presence, `machine` for width) using the production detector.

| subtype | rows | distinct | benign | malicious | benign % | train | valid | test | challenge | claimable |
|---|---|---|---|---|---|---|---|---|---|---|
| `dotnet` | 328,097 | 328,097 | 164,881 | 163,216 | 0.5025 | 226,441 | 40,378 | 60,436 | 842 | **yes** |
| `win64` | 633,419 | 633,419 | 315,010 | 318,409 | 0.4973 | 433,517 | 79,590 | 119,498 | 814 | **yes** |
| `win32` | 3,219 | 3,219 | **0** | 3,219 | 0.0000 | **4** | **0** | 3 | 3,212 | **NO** |
| `unknown` | 1,526 | 1,526 | 55 | 1,471 | 0.0360 | **38** | 32 | 9 | 1,447 | **NO** |

Claim policy: ≥ 1,000 distinct training samples. Stated so it can be disagreed with; no verdict
changes under any plausible alternative.

**Filenames were not used, and that mattered.** Filename tokens and extracted features disagree
on **19,680 rows (1.02%)**: 14,640 rows in Win64-named files are .NET binaries, and *every*
challenge file carries the token `unknown` — including 3,212 Win32 and 814 Win64 samples. A
filename-derived breakdown would have reported one 6,315-row `unknown` slice and no subtype
analysis at all.

**Rows are not evidence.** The `.NET` and Win64 corpora are duplicated almost exactly 2:1
(1,926,315 physical → 966,261 distinct). Every figure here uses distinct samples.

Full detail in `PE_SUBTYPE_COVERAGE.md`.

## 2. Is a labelled Win32 corpus obtainable? Yes — and that is not the blocker

**Sprint 2 recorded "EMBER2024's PE side has no `Win32_*` files." That is wrong, and this sprint
corrects it.** `Win32_train.zip` (11.48 GiB) and `Win32_test.zip` (2.42 GiB) are published at
`joyce8/EMBER2024`, Apache-2.0, at the same pinned revision (`3d23efe…`) as the `.NET` and Win64
corpora already accepted.

### 2.1 What was fetched, and why only that

`Win32_test.zip` only (2.42 GiB). `Win32_train.zip` (11.48 GiB) was **not** fetched:

* **Disk arithmetic, from a measured ratio.** `Win32_test.zip` extracted to 10.41 GiB — a
  **4.310× ratio, measured rather than estimated** — so the train split projects to **49–51 GiB
  extracted, ~61–63 GiB peak**. `D:`, which holds the `.NET` and Win64 corpora that live results
  depend on, has **24.2 GiB free** *after* this sprint's own 10.41 GiB extraction. `E:` has
  203.5 GiB and would hold it; splitting corpus data, caches and experiments across volumes is a
  repository-owner decision, so it is raised rather than acted on.
* **The in-corpus Win32 data is unusable regardless.** The 7 Win32 samples in the PE corpus
  (4 train + 3 test) are **all malicious, zero benign**. A model trained on them learns "all Win32
  is malicious". Downloading 12 GB does not fix a one-class training set; a training run would have
  to be paired with the new corpus, which is a larger decision.
* **Evaluation came first** — and it turns out to be sufficient. See §2.2.

The test split is stored **outside** the training corpus directory
(`datasets/ember2024/pe_win32_test/raw/`), so the training glob cannot reach it. The archive was
deleted after extraction, per-file SHA-256 recorded, licence read from the Hub card rather than
assumed, revision pinned.

### 2.2 The corpus is not Win32-only, and its own label says otherwise

Six of seven validation checks pass (both classes, 360,000 benign rows for an FPR, 49.999%
duplication matching the `.NET`/Win64 corpora's structural 2:1, all 12 files named test weeks,
submissions inside declared windows, 99.616% subtype-derivable). The seventh **fails**, and it is
the finding: **every row declares `file_type: "Win32"`, and the PE header disagrees on 24,130 rows
(3.35%)** — 14,448 64-bit images, 5,738 unclassifiable, and **3,944 `.NET` assemblies** (AnyCPU, so
machine width alone files them Win64). This is the filename-is-not-a-label finding confirmed at the
level of an entire published corpus, from a different publisher, via a machine-readable field.

**What the corpus is actually good for** — cutting the slice by extracted metadata instead:

| detected subtype | rows | distinct | benign | benign % | usable for an FPR? |
|---|---|---|---|---|---|
| **`win32`** | **693,106** | **346,553** | **343,076** | **0.4950** | **yes** |
| `win64` | 14,448 | 7,224 | 14,426 | 0.9985 | yes |
| `unknown` | 5,738 | 2,869 | 1,404 | 0.2447 | yes |
| `dotnet` | 3,944 | 1,966 | 834 | 0.2115 | no — 834 benign |
| `<unreadable>` | 2,764 | — | — | — | header omits a field the detector needs |

**346,553 distinct Win32 samples with a 0.4950 benign share**, against the PE corpus's 3,219
distinct with **zero benign** — a 108× increase and the difference between an unmeasurable subtype
and a measurable one. **Win32 capability becomes measurable from a download that is already on
disk**, with no commitment to the train split. The two caveats are that this is evaluation-only
(the claim policy counts *training* samples, and there are none here) and that its balance is a
property of the archive's construction, not of Win32 files in the wild.

### 2.3 The decision

**Win32 is unsupported for ML prediction**, recorded explicitly in the capability metadata, and
the reason recorded is the accurate one: *exists at a validated Apache-2.0 source; not downloaded
because the environment lacked the ~61 GiB it would require on the relevant volume; not trained on
because that is a larger decision than this sprint's remit.* Recording it as "does not exist" would
have been false. Recording it as "available and integrated" would have been false. Both errors
were available and both were declined.

What changed is that the gap is now **measurable rather than hypothetical**. The 346,553-distinct
Win32 slice sits on disk, balanced and labelled, so the next person to touch this needs a scoring
run and not a data-acquisition project.

## 3. Production capability metadata — audited, and left honest

All three shipped sidecars record `target_analyzer: "universal"`, which reads as a capability
claim. Their own `split_description` says what happened: *"pooled 6-format test split, 1,212,000
rows; per-format reproduction covers pdf and apk only."* PE was present in a pooled number and
never reproduced per format.

**`target_analyzer` is a contract binding, not a capability claim.** The two are now separate
fields with separate evidence states in `malguard/ml/capability.py`.

| | all three shipped models |
|---|---|
| `supported_format` (contract) | `universal` |
| `supported_subtypes` / state | — / `unknown` |
| `training_datasets` / state | — / `unknown` |
| `evaluation_subtypes` / state | — / `unknown` |
| `can_score(any subtype)` | **False** |
| evidence class / seed / trained_at / test_row_count | `D` / `null` / `null` / `null` |

`from_sidecar()` never infers a value. **No `supported_pe_subtypes` key was added to any
sidecar** — a helpful edit filling in `["dotnet","win64"]` from the corpus those models were
*probably* trained on would produce a file indistinguishable from one built from measurement. A
test fails if a future edit gives one of these artifacts a claim it has not earned.

Five new fields for future models: `supported_format`, `supported_subtypes`,
`training_datasets`, `evaluation_subtypes`, `evaluation_provenance` — with
`evaluation_subtypes` recorded **separately from** what is claimed, so a model claiming Win32 and
evaluated on .NET/Win64 is a legible intermediate state rather than a contradiction.

## 4. Subtype-aware routing — experimental, non-production, static-safe

`malguard/ml/pe_routing.py`. A pure function over (feature mapping, capability records). No I/O,
no registry mutation, no model load. `MLEngine` is unmodified.

Four outcomes, with the last three kept distinct on purpose:

| outcome | when | ML | static findings |
|---|---|---|---|
| `PREDICT` | a model is validated for the detected subtype | predicts | unaffected |
| `UNSUPPORTED_SUBTYPE` | real subtype, no validated model — Win32 | abstains, names the gap as coverage | unaffected |
| `INCONCLUSIVE_SUBTYPE` | subtype undeterminable — malformed PE | abstains, names the input as unreadable | unaffected |
| `NO_PE_CAPABILITY` | no PE capability record exists — **today's production state** | abstains | unaffected |

`unsupported_subtype` ≠ `inconclusive_subtype`: one says "we need Win32 data", the other says "we
could not read this file". `UNKNOWN` short-circuits before any model is considered, so a model
listing `unknown` still cannot answer for an unclassifiable file.

**ML capability and static capability stay separate.** `BaseAnalyzer.analyze` is static-only by
construction (`ml_result=None`, `is_malicious=None`), the router has no path to it, and
`RoutingDecision.to_dict()` has no `verdict` or `score` field. Abstention's worst outcome is a
missing ML score — never a missed detection, never a clean bill of health.

**One production fix, one-directional.** `detect_pe_subtype` returned `WIN64`/`WIN32` for a file
whose `dd_15_size` was present but **null**, filing a managed assembly as native. That contradicts
the module's own stated principle — *"a missing signal is not a negative one"* — so it now routes
to `UNKNOWN`. Strictly more conservative; the engine zero-fills optional features, so real
inference never supplies a null.

## 5. Challenge decomposition — and a correction to the brief's premise

The brief asked where "the candidate's 0.08456 overall challenge FNR" comes from. That figure is
**M12.1's, not the Sprint 2 candidate's.** On the same 6,315 rows the candidate is 0.37530 —
**4.4× worse**. Both are reported; neither is quoted without its FPR attached.

**M12.1's 0.08456 was verified, not assumed.** It declares schema 1.1.0, which no longer exists.
`reconstruct_prior_schema.py` rebuilds the fitted matrix and proves the rebuild by reproducing
M12.1's own recorded confusion matrix **exactly (tp 5,781 / fn 534)**. Four strategies were scored
to get there; the winner shows M12.1's 231 base columns came from the **v1.0.0 extractor except the
five columns the 1.1.0 repairs fixed**, and its `machine`/`subsystem` carry the *legacy digest*
encoding. An artifact declaring 1.1.0 and fitted on a mix of 1.0.0 and repaired values is exactly
the provenance drift that makes historical metrics irreproducible.

### 5.1 The number is an operating point, not a model property

| model | own test FPR | own chal FNR | **chal FNR @ equal FPR 0.02028** |
|---|---|---|---|
| `incumbent` | 0.00716 | 0.44386 | **0.29200** |
| `extended` | 0.02028 | 0.37530 | **0.37530** |
| `control` | 0.02557 | 0.39715 | **0.43357** |
| `v1_0_0` | 0.02388 | 0.42328 | **0.46873** |
| `m12_1_dotnet_only` | **0.26406** | **0.08456** | **0.49755** |

**The ranking inverts.** M12.1 goes from best to worst; the production incumbent from worst to
best. M12.1 reaches 0.08456 by quarantining **26.4% of benign PE files**, with a threshold chosen
by Youden's J on a **.NET-only** validation set and applied to a corpus that is 65% Win64.

Per-subtype, for `extended`:

| subtype | chal n | FNR | FN | share of misses | chal/test FNR | train samples |
|---|---|---|---|---|---|---|
| `win32` | 3,212 | 0.31849 | 1,023 | **43.17%** | 0.48× | **4** |
| `unknown` | 1,447 | 0.59572 | 862 | **36.37%** | n/a | **38** |
| `win64` | 814 | 0.45577 | 371 | 15.65% | **21.72×** | 433,517 |
| `dotnet` | 842 | 0.13539 | 114 | 4.81% | 5.75× | 226,441 |

**FPR is undefined on the challenge set and every slice of it** — no benign rows. Never `0.0`.

## 6. The causal analysis, and the outcome it selects

**79.54% of the candidate's challenge false negatives — 1,885 of 2,370 — fall on `win32` and
`unknown`.** Those slices hold 4,659 of the 6,315 challenge rows (73.77%) and are backed by **42
distinct training samples.** The subtypes with 660,000 training rows account for 26.2% of the rows
being evaluated.

Two findings that are *not* one action:

* **`win32` — a coverage gap.** 4 training samples, 0 benign. Its challenge FNR (0.31849) is
  *better* than its test FNR (0.66667 on 3 rows), so the 3 test rows are unrepresentative and
  Win32 capability is **entirely unmeasured**. Data would fix this.
* **`win64` — a distribution shift.** Degrades **21.72×** from test to challenge *despite 433,517
  training samples*. More of the same distribution is what already failed. Data would not fix it.

So "add more data" splits into two unrelated actions, and the larger miss contributor is not the
one more data obviously fixes.

### 6.1 Outcome selected: **B — strengthen abstention**, with A deferred as a documented next step

Not guessed — this is what the analysis above selects:

* **A (integrate Win32) is warranted but not here.** The corpus exists and is Apache-2.0 at a
  pinned revision; the blocker is a ~61 GiB peak against 24.2 GiB free on `D:`. The test split is
  validated and on disk, so a future sprint can measure Win32 capability before committing to the
  train split — and §2.2 shows that measurement is all the remaining Win32 questions require.
* **B is what the evidence demands now.** 36.37% of misses are `unknown`, a population with
  **55 benign rows corpus-wide** — a model fitted on that cannot rank it, and the constraint is
  the *absence of benign examples*, not the absence of rows. More benign malformed samples would
  genuinely help; they have to be found first, and `unknown` is by construction the set of files
  the current contract cannot classify, so they cannot be selected for directly. Separately, the
  incumbent's **0.88943 Win64 challenge FNR is an abstention failure, not an accuracy failure**:
  it answers confidently on a subtype with no evidence behind it.
* **C (Win64 distribution shift) is real and unaddressed**, and is recorded as open.

No further training job was started. The causal analysis is what selected this, not a preference.

## 7. Threshold analysis — validation-only, evaluated once

`scripts/ml/threshold_analysis.py`. Two phases as separate functions: every threshold chosen on
**validation only** (120,000 rows); then each **frozen** threshold evaluated once on test
(179,946) and challenge (6,315). No threshold was added, dropped or re-tuned after a held-out
result was read.

Ten operating points from five objectives — the untuned 0.5 default, Youden's J, three cost
ratios (`cost_fn:cost_fp` = 1:1, 10:1, 50:1, expressed as "one missed detection justifies N false
quarantines"), three FPR ceilings, and two recall floors.

| operating point | threshold | test FPR | test FNR | challenge FNR | chal FNR: `dotnet` / `win64` / `win32` / `unknown` |
|---|---|---|---|---|---|
| `library_default` (untuned) | 0.50000 | 0.02041 | 0.02164 | 0.37371 | 0.13539 / 0.45577 / 0.31818 / 0.58950 |
| `youden` | 0.50361 | 0.02028 | 0.02187 | 0.37530 | 0.13539 / 0.45577 / 0.31849 / 0.59572 |
| `cost_ratio:1` | 0.50361 | 0.02028 | 0.02187 | 0.37530 | identical to `youden` |
| `max_fpr:0.02` | 0.50361 | 0.02028 | 0.02187 | 0.37530 | identical to `youden` |
| `max_fpr:0.05` | 0.12087 | 0.04786 | 0.00892 | 0.16358 | 0.07363 / 0.27641 / 0.18898 / 0.09606 |
| `min_recall:0.99` | 0.15485 | 0.04296 | 0.01001 | 0.18907 | 0.08314 / 0.29975 / 0.20797 / 0.14651 |
| `min_recall:0.995` | 0.04417 | 0.07439 | 0.00547 | 0.10008 | 0.05463 / 0.19779 / 0.11924 / 0.02903 |
| `cost_ratio:10` | 0.06304 | 0.06443 | 0.00640 | **0.11528** | 0.06651 / 0.22604 / 0.12983 / 0.04907 |
| `max_fpr:0.01` | 0.79371 | 0.00978 | 0.03868 | 0.57165 | 0.22090 / 0.59705 / 0.52553 / 0.86386 |
| `cost_ratio:50` | 0.00708 | 0.15695 | 0.00191 | **0.02676** | 0.02375 / 0.10811 / 0.01806 / 0.00207 |

Three objectives — `youden`, `cost_ratio:1` and `max_fpr:0.02` — converge on the *same* threshold,
0.50361. That is not a coincidence and not a redundancy to be trimmed: Youden's J is
recall − FPR, `max_fpr:0.02` is the tightest FPR ceiling, and at 1:1 costs the two constraints
bind in the same place. It is a useful sign that the anchor threshold is not an artefact of one
objective's quirks.

The finding that matters: **the entire "M12.1 achieves 0.08456" phenomenon is reproducible by
lowering a threshold.** At `cost_ratio:10` the candidate reaches challenge FNR **0.11528** at test
FPR 0.06443. At `cost_ratio:50` it reaches **0.02676** at test FPR 0.15695 — 3.2× better than
M12.1's 0.08456, at 59% of M12.1's false-alarm rate. Every subtype follows:

| subtype | FNR at `youden` | FNR at `cost_ratio:50` |
|---|---|---|
| `dotnet` | 0.13539 | 0.02375 |
| `win64` | 0.45577 | 0.10811 |
| `win32` | 0.31849 | 0.01806 |
| `unknown` | 0.59572 | 0.00207 |

**This is why the operating point cannot be chosen from a metric.** The `unknown` slice's FNR
moves from 0.59572 to 0.00207 — a factor of 287 — on the *same scores*, purely by moving a cut. A
model's challenge FNR is a statement about a model *and a threshold*, and quoting one without the
other is quoting half a result. §8's equal-FPR table is the same discipline applied across models
instead of across thresholds.

**No winner is declared.** Which operating point to ship depends on a cost ratio for a missed
detection versus a false quarantine, and the repository records none. The script reports the
trade-off and stops.

## 8. Production comparison, dimension by dimension

| dimension | `extended` (Sprint 2) | incumbent (`xgboost_v1.0`) | comparable? |
|---|---|---|---|
| test AUC | 0.99775 | 0.99454 | yes, same rows |
| test MCC | 0.95786 | 0.87601 | yes, same rows |
| test FPR @ own thr | 0.02028 | 0.00716 | yes — **but thresholds differ in kind** |
| test FNR @ own thr | 0.02187 | 0.12267 | yes |
| chal FNR @ own thr | 0.37530 | 0.44386 | yes |
| **chal FNR @ equal test FPR** | 0.37530 | **0.29200** | **incumbent better by 526 rows** |
| Win64 challenge FNR | 0.45577 | **0.88943** | yes |
| Win32 challenge FNR | 0.31849 | 0.34029 | yes, but neither is trained on Win32 |
| malformed challenge FNR | 0.59572 | 0.52315 | yes, neither has usable coverage |
| **subtype coverage claimed** | .NET + Win64 | **none recorded** | **incumbent records no evidence at all** |
| seed / trained_at / test_row_count | pinned | `null` / `null` / `null` | **no** |
| features | 373, schema 1.2.0 | 231, schema 1.1.0-era | **no** |
| training corpus | `.NET` + Win64, digested | **unnamed in the sidecar** | **no** |

**Stated plainly: the incumbent was not evaluated under conditions identical to the candidate's,
and four of the eleven dimensions above are not comparable at all.** Its equal-FPR challenge
advantage is measured on identical rows and is arithmetically sound; it compares a model whose
provenance is unrecorded against one whose provenance is pinned. It is evidence that the
candidate's challenge weakness is not fixed by the candidate — not evidence that the incumbent is
better to deploy.

## 9. Tests

Two new files, 90 collected tests, over the invariants rather than the metrics:

`test_pe_sprint3.py` (56) — a contract is not a capability; absent means "nothing"; historical
metadata is honest (parametrized over all shipped sidecars); claimed-but-unevaluated is reportable;
every routing outcome; six malformed shapes; the router is pure and carries no verdict; static
analysis survives ML abstention; every refusal explains itself; no-PE-capability is distinct from
not-this-subtype.

`test_pe_sprint3_analysis.py` (34) — selection takes validation arrays only and reports no
held-out metric before evaluation; a frozen threshold survives changed data; each objective is
honoured on validation (Youden's J checked against brute force); absent denominators are reported
absent, never `0.0`; grouping is feature-derived and row-order-preserving.

**No test asserts a particular AUC, FNR or MCC** — those come from real corpora, and re-asserting
them would produce a test that fails when the data changes and passes when it does not.

**Full suite: 1,866 passed, 1 xfailed** in 18:03 — the Sprint 2 baseline of 1,776 passed plus
exactly these 90. The `xfail` is unchanged and pre-existing. `models/` is byte-identical, `git diff
-- models/` is empty, and no test outside the two new files was edited.

Three bugs were found and fixed while writing these:

* `subtype_inventory._describe` was documented to take a boolean mask but was passed an index
  array, so `physical_rows` reported the **sum of row indices** — 309,674,954,739 rows for a
  1.9M-row corpus. `distinct_samples` was always correct; only the row count was nonsense.
* `validate_win32_test` read `machine` as a number when EMBER stores the PE constant's *name*
  (`"IMAGE_FILE_MACHINE_I386"`), so all 720,000 rows first classified as `unknown` — a false
  disagreement that would have been reported as a data defect.
* `validate_win32_test` then counted rows whose PE header *omits* a field as `unknown` detections,
  merging "the detector ran and recognised nothing" with "the detector had nothing to read" — the
  same conflation `detect_pe_subtype` was fixed for in §4. Unreadable rows are now counted
  separately and excluded from both the subtype tallies and the disagreement counts.

**And four errors of my own, caught by machine-checking every quoted figure against the source
JSON before committing.** Worth recording, because all four were the same failure — a number
taken from the wrong row of a wide table and pasted into a narrow one:

* `physical_rows` for the whole corpus read **309,674,954,739** — the sum of row indices (§9 above).
* "**79.54% of false negatives — 4,659 rows**" conflated two different quantities. 4,659 is the
  count of *challenge rows* in those slices; the false-negative count is **1,885 of 2,370**. The
  figure that matters for the argument was right; the row count beside it was answering a
  different question.
* Two `threshold_analysis` cells carried **per-subtype** values (0.31818, 0.31849 — both `win32`
  slice FNRs) where **overall challenge FNR** belonged (0.37371, 0.37530), and one cell quoted
  **validation** metrics as test metrics.
* A sensitivity table column headed "test FNR" held the counterfactual FNRs actually substituted
  (0.02375, 0.02088, 0.66656) — close enough to the test FNRs to look right, and different enough
  to be wrong.

A results table with a plausible number in it is worse than an empty one, because it will be cited.
The verification pass is worth repeating whenever a doc quotes a figure from a wide artifact.

## 10. Deliverables, and what remains

**Written:** `PE_SPRINT_3_REPORT.md` (this file), `PE_SUBTYPE_COVERAGE.md`, `PE_SAFE_ROUTING.md`,
`PE_CHALLENGE_ANALYSIS.md`. **Updated:** `RECOVERY_ROADMAP.md` (M12.3).

**New code:** `malguard/ml/capability.py`, `malguard/ml/pe_routing.py`,
`scripts/ml/subtype_inventory.py`, `scripts/ml/challenge_attribution.py`,
`scripts/ml/reconstruct_prior_schema.py`, `scripts/ml/threshold_analysis.py`,
`scripts/ml/validate_win32_test.py`, `scripts/datasets/fetch_win32_test.py`.

**Corrected a Sprint 2 statement:** "EMBER2024's PE side has no `Win32_*` files" — false.

### Open, in priority order

1. **Win64 degrades 21.72× out of distribution** with 433,517 training samples. The largest
   measured gap and the one more data will not fix. Needs characterisation, not collection.
2. **Malformed PE owns 36.37% of misses on 55 benign rows corpus-wide.** The constraint is the
   absence of benign examples — but they must be found first, and `unknown` is by construction the
   set of files the current contract cannot classify.
3. **Win32 capability is unmeasured — and is now cheap to measure.** A feature-derived slice of
   346,553 distinct Win32 samples at a 0.4950 benign share is validated and on disk (§2.2). This
   is a scoring run, not a data-acquisition project, and it should precede any decision about the
   11.48 GiB train split.
4. **No cost ratio is recorded anywhere**, so no operating point can be chosen. A product input.
5. **`INCONCLUSIVE_SUBTYPE` is decided but not yet reachable in production** — the router is a
   measurement tool until a PE model with a real capability record exists.
6. **The three production models carry no PE subtype record and are exempt from the engine gate.**
   Abstaining on Win64 would cost 724 detections per 814 challenge rows today. Recorded, not
   actioned — activation is outside this brief's authority.

### Claims this sprint does **not** make

* No universal PE ML support. Two of four subtypes are unclaimable.
* No production model was activated, modified, or retrained. `models/*.json` is unchanged.
* No production routing behaviour changed.
* No performance figure here is a deployment recommendation.