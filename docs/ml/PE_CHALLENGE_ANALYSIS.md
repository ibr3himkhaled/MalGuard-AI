# PE Challenge-Set Analysis — False Negatives by Subtype

**Sprint 3 · schema `4e90a866324b0758` (1.2.0), 373 features · challenge set n = 6,315**
Reproduce with:

```
python -m scripts.ml.challenge_attribution \
    --cache experiments/exp-002-pe-dotnet-win64/cache \
    --json experiments/exp-002-pe-dotnet-win64/challenge-attribution.json
```

---

## 1. A correction to the premise

This work was commissioned to explain "where the candidate's 0.08456 overall challenge FNR
comes from." That figure is real, but it is not the Sprint 2 candidate's, and treating it as the
candidate's would have inverted every conclusion drawn from it.

| model | role | challenge FNR at its own threshold | test FPR at that threshold |
|---|---|---|---|
| `m12_1_dotnet_only` | Sprint 1, `.NET`-only training corpus | **0.08456** | **0.26406** |
| `extended` | Sprint 2 candidate, `.NET` + Win64 | **0.37530** | 0.02028 |
| `control` | Sprint 2 ablation, 231-feature contract | 0.39715 | 0.02557 |
| `v1_0_0` | Sprint 2 ablation, v1.0.0 extractor | 0.42328 | 0.02388 |
| `incumbent` | production `xgboost_v1.0` | 0.44386 | 0.00716 |

On the same 6,315 rows the Sprint 2 candidate is **4.4× worse** than M12.1. Both numbers are
reported throughout, and neither is quoted without its false-positive rate attached.

### 1.1 M12.1's 0.08456 was verified, not assumed

M12.1 declares schema **1.1.0**, which no longer exists in this repository, so scoring it would
have meant feeding it a feature vector it was never fitted on — which produces plausible-looking
numbers rather than an error. `scripts/ml/reconstruct_prior_schema.py` rebuilds the fitted matrix
and **proves the rebuild correct by reproducing M12.1's own independently recorded challenge
confusion matrix: tp 5,781 / fn 534 over 6,315 rows, exactly.**

Four rebuild strategies were scored to get there, and the failures are informative:

| strategy | challenge FNR | verdict |
|---|---|---|
| `hybrid` — 231 shared columns from the v1.0.0-extracted cache | 0.08424 | −2 FN |
| `hybrid_histstd_pe` — `hist_std` from the 1.2.0 cache | 0.08424 | identical → `hist_std` ruled out |
| `hybrid_reencoded_enums` — `machine`/`subsystem` re-encoded | 0.10340 | +119 FN |
| `reencode` — both enums re-encoded via `stable_string_key` | 0.07158 | −82 FN |
| **`hybrid_repaired_extractor`** — shared columns from the legacy cache, the five defect-affected columns from the repaired extractor | **0.08456** | **verified** |

The verified strategy says something the sidecar does not: **M12.1's 231 base columns came from
the v1.0.0 extractor, except for the five columns the 1.1.0 repairs fixed** (`timestamp`,
`size_of_headers`, `size_of_image`, `vc_0_size`, `vc_1_size`). Its `machine` and `subsystem`
carry the *legacy digest* encoding, not 1.1.0's `stable_string_key` — re-encoding them moves the
result 82 false negatives away. An artifact that declares 1.1.0 and was actually fitted on a mix
of 1.0.0 and repaired values is exactly the kind of provenance drift that makes historical
metrics irreproducible, and it is now recorded rather than guessed at.

## 2. A challenge FNR at a model's own threshold is not a comparison

A threshold can always be lowered to lower an FNR. M12.1 is the demonstration: it reaches 0.08456
by quarantining **26.4% of benign PE files**. Quarantine is an operational cost, and a number that
ignores it is not a result.

Every model was therefore re-thresholded so its **test** FPR equals the anchor's (`extended`,
0.02028), using the test split's score distribution, and only then read on the challenge rows.

| model | own thr | own test FPR | own chal FNR | matched thr | **chal FNR @ equal FPR** |
|---|---|---|---|---|---|
| `incumbent` | 0.50000 | 0.00716 | 0.44386 | 0.18987 | **0.29200** |
| `extended` | 0.50361 | 0.02028 | 0.37530 | 0.50374 | **0.37530** |
| `control` | 0.51751 | 0.02557 | 0.39715 | 0.62085 | **0.43357** |
| `v1_0_0` | 0.52254 | 0.02388 | 0.42328 | 0.58713 | **0.46873** |
| `m12_1_dotnet_only` | 0.54536 | 0.26406 | **0.08456** | 0.99554 | **0.49755** |

**The ranking inverts.** M12.1 goes from best (0.08456) to worst (0.49755); the production
incumbent goes from worst (0.44386) to best (0.29200). No threshold anywhere in this analysis was
selected on a challenge row — the matched thresholds come from test-split score quantiles, and
the challenge rows are read only afterwards.

Two honest consequences:

* **M12.1's 0.08456 is an operating-point artefact, not a better model.** Its threshold was chosen
  by Youden's J on a **`.NET`-only** validation set and then applied to a corpus that is 65% Win64
  by row count. The low FNR is the threshold's doing.
* **On the challenge set at equal false-alarm cost, the production incumbent beats the Sprint 2
  candidate** (0.29200 vs 0.37530 — a difference of 526 rows of 6,315). This contradicts Sprint 2's
  framing, which established the reverse on the test split. Both are reported; neither is
  suppressed. The caveat is in §6.

## 3. Per-subtype decomposition

Subtypes come from extracted PE metadata via the production `detect_pe_subtype`, applied to every
row. The challenge filenames carry no subtype token, so a filename-derived split would have been
fiction. **FPR is undefined on the challenge set and on every slice of it — it contains no benign
rows.** It is never reported as `0.0`, because `0.0` would be indistinguishable from "this model
never raised a false alarm", which is a claim about precision on a population that does not exist
here.

### 3.1 `extended` — the Sprint 2 candidate

| subtype | chal n | distinct | mal | recall | FNR | FN | share of misses | chal/test FNR | train samples | FNR @ equal FPR |
|---|---|---|---|---|---|---|---|---|---|---|
| `win32` | 3,212 | 3,212 | 3,212 | 0.68151 | 0.31849 | 1,023 | **43.17%** | 0.48× | **4** | 0.31849 |
| `unknown` | 1,447 | 1,447 | 1,447 | 0.40428 | 0.59572 | 862 | **36.37%** | n/a | **38** | 0.59572 |
| `win64` | 814 | 814 | 814 | 0.54423 | 0.45577 | 371 | 15.65% | **21.72×** | 433,517 | 0.45577 |
| `dotnet` | 842 | 842 | 842 | 0.86461 | 0.13539 | 114 | 4.81% | 5.75× | 226,441 | 0.13539 |
| **all** | **6,315** | **6,315** | **6,315** | 0.62470 | **0.37530** | **2,370** | 100% | | | |

### 3.2 The production incumbent

| subtype | chal n | mal | recall | FNR | FN | share of misses | chal/test FNR | train samples | FNR @ equal FPR |
|---|---|---|---|---|---|---|---|---|---|
| `win32` | 3,212 | 3,212 | 0.65971 | 0.34029 | 1,093 | 38.99% | 0.51× | 4 | 0.21762 |
| `unknown` | 1,447 | 1,447 | 0.47685 | 0.52315 | 757 | 27.01% | n/a | 38 | 0.29164 |
| `win64` | 814 | 814 | **0.11057** | **0.88943** | 724 | 25.83% | 6.67× | 433,517 | 0.69902 |
| `dotnet` | 842 | 842 | 0.72803 | 0.27197 | 229 | 8.17% | 2.68× | 226,441 | 0.18290 |

**The active production model misses 88.9% of Win64 challenge samples.** That is the number a
`target_analyzer: "universal"` sidecar conceals, and it is the clearest single argument for the
capability metadata in `PE_SAFE_ROUTING.md`.

### 3.3 `m12_1_dotnet_only`, at its own threshold

| subtype | chal n | recall | FNR | FN | share of misses | chal/test FNR | FNR @ equal FPR |
|---|---|---|---|---|---|---|---|
| `win32` | 3,212 | 0.93493 | 0.06507 | 209 | 39.14% | 0.10× | 0.25187 |
| `unknown` | 1,447 | 0.94126 | 0.05874 | 85 | 15.92% | n/a | 0.92882 |
| `win64` | 814 | 0.83415 | 0.16585 | 135 | 25.28% | 8.41× | 0.76904 |
| `dotnet` | 842 | 0.87530 | 0.12470 | 105 | 19.66% | 6.13× | 0.43112 |

Note the `unknown` row: 0.05874 at its own threshold, **0.92882 at equal FPR**. A threshold pushed
high enough to hit 94% recall on `.NET`-shaped data simply stops ranking malformed files, and the
malformed population has no other model.

### 3.4 The remaining arms

| subtype | `v1_0_0` FNR | `control` FNR | `extended` FNR | extended FNR @ equal FPR |
|---|---|---|---|---|
| `dotnet` | 0.16508 | 0.13183 | 0.13539 | 0.13539 |
| `win64` | 0.49140 | 0.50983 | 0.45577 | 0.45577 |
| `win32` | 0.31382 | 0.53300 | 0.31849 | 0.31849 |
| `unknown` | 0.77816 | 0.18659 | 0.59572 | 0.59572 |

`control` is the only arm good at `unknown` (0.18659). With 38 training samples for that subtype
across the whole corpus, this is not a property of the contract's size; it is variance on a
negligible sample.

## 4. Where the misses actually come from

**79.54% of the candidate's challenge false negatives — 1,885 of 2,370 — fall on `win32` and
`unknown`. Those two slices hold 4,659 of the 6,315 challenge rows and are backed by 42 distinct
training samples.**

Three numbers, and they answer different questions:

| | value | meaning |
|---|---|---|
| false negatives in those slices | **1,885 of 2,370 (79.54%)** | where the model's errors land |
| challenge rows in those slices | **4,659 of 6,315 (73.77%)** | how much of the evaluation set they are |
| distinct training samples behind them | **42** (4 Win32 + 38 unknown) | what the model had to learn them from |

That is the finding. It is not "the model is not accurate enough"; it is that the corpus is
structurally unable to support the claim being made:

* **`win32`: 4 distinct training samples, 0 benign.** A classifier fitted on these learns
  "everything is Win32 is malicious." There is no amount of threshold tuning that fixes a model
  trained on a single class.
* **`unknown` (malformed / unclassifiable): 38 distinct training samples, 55 benign.** Real
  coverage, but 0.002% of the training set, against a challenge slice that is 22.91% of the
  evaluation rows.

The two are worth separating, because they have opposite diagnoses. `win32` is a **coverage gap**
— a recognisable subtype with essentially no data, and one whose FNR (0.31849) is *better* than
its own test FNR (0.66667 on 3 rows), which means the 3 test rows are unrepresentative and we have
no measurement of Win32 capability at all. `unknown` is a **population the features do not
separate** — 55 benign rows is too few to learn anything from, and "malformed PE" is not a
coherent class.

### 4.1 The degradation column separates coverage from distribution shift

The `chal/test FNR` ratio answers "does this subtype degrade out of distribution?":

| subtype | `v1_0_0` | `control` | `extended` | reading |
|---|---|---|---|---|
| `dotnet` | 6.80× | 5.96× | 5.75× | moderate shift |
| `win64` | 18.86× | 19.69× | **21.72×** | **severe shift despite 433,517 training samples** |
| `win32` | 0.47× | 0.80× | 0.48× | below 1 on 3–4 test rows; no signal |

**Win64 degrades 21.7× while being the best-covered subtype in the corpus.** That rules out
"collect more Win64" as the remedy: more of the same distribution is what already failed. This
is why the two gaps above are not one action, and why "add Win32 data" alone does not address the
majority of the problem.

## 5. Sensitivity — a descriptive bound, not a target

Pooled challenge FNR if one subtype's challenge FNR were replaced by its own in-distribution
FNR, holding all other rows fixed. Reductions do not sum, because each counterfactual moves one
subtype alone. The counterfactual FNR is measured on that subtype's test rows and is not identical
to the test FNR at the anchor threshold — `win32`'s rests on 3 rows.

| subtype | rows | counterfactual FNR | chal FNR | pooled would be | abs. drop | rel. drop |
|---|---|---|---|---|---|---|
| `dotnet` | 842 | 0.02375 | 0.13539 | 0.36041 | 0.01489 | 3.97% |
| `win64` | 814 | 0.02088 | 0.45577 | 0.31924 | 0.05606 | 14.94% |
| `win32` | 3,212 | 0.66656 | 0.31849 | 0.55234 | −0.17704 | **−47.17%** |
| `unknown` | 1,447 | — | 0.59572 | — | — | no positives in test → no bound |

The `win32` row is negative: replacing Win32's challenge FNR with its test FNR would make the
pooled figure *worse*, because its challenge FNR is already better than its test FNR on 3 rows.
There is nothing to recover there — the number is noise. Only `win64` shows a real, addressable
degradation (−14.94% pooled), and §4.1 says it is a distribution shift rather than a coverage
shortfall.

This is a **descriptive bound, not a target.** It says where the *in-distribution* gap is
largest, not where the errors are. `win32` owns the most false negatives (1,023) and contributes
a *negative* bound, because its test rows are all malicious and its 3-row test FNR is noise;
`unknown` is second (862) and contributes nothing, because its test rows are all benign and no
in-distribution FNR exists to substitute. Only `win64` — third by error count at 371 — has a real
degradation to recover.

## 6. Limitations

* **The incumbent was not evaluated under a comparable protocol.** It is a 231-feature artifact
  with `random_seed: null`, `trained_at: null`, `worst_evidence_class: "D"`, and a training corpus
  the sidecar does not name. Its equal-FPR challenge advantage over the candidate (0.29200 vs
  0.37530) is measured on identical rows and is arithmetically sound, but it compares a model whose
  provenance is unrecorded against one whose provenance is pinned. It is evidence that the
  candidate's challenge weakness is not fixed by the candidate, not evidence that the incumbent is
  preferable to deploy.
* **The incumbent's threshold is an assumed 0.5.** Its artifact records no threshold, so 0.5 is
  documented as an assumption rather than a measurement. This affects only its *own-threshold*
  column; the equal-FPR column re-derives the threshold from data and is assumption-free.
* **No paired significance test was run on the equal-FPR differences.** The gap is 526 rows of
  6,315; with correlated predictions from two models on the same rows, an unpaired comparison
  would overstate the evidence, so none is offered.
* **The challenge set has no benign rows**, so it cannot measure precision, FPR, or MCC for any
  model. It measures recall and nothing else.
* **`win32` test coverage is 3 rows and `unknown` test coverage is 9 rows.** Per-subtype test
  FNRs for those two subtypes are not measurements.