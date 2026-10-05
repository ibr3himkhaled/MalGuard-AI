# Win64 AV-Evasive Challenge Investigation

**Milestone:** CORE M12.8 (PE Sprint 8) **Date:** 2026-10-05
**Subject:** why `win64_candidate` scores **0.01807** false-negative rate on its held-out Win64
test weeks and **0.43243** on the 814-row AV-evasive Win64 challenge subset.

**Status: investigation complete. No model was retrained, activated, replaced or re-thresholded.
No production routing, UI, schema or feature-extraction behaviour was touched.**

Machine-readable companion: `experiments/win64_challenge_investigation.json`.
Analysis code: `scripts/ml/win64_challenge_investigation.py`.

---

## 1. The question, and the answer in one paragraph

`win64_candidate` was evaluated on two populations that differ in more than their labels. Its own
held-out test split contains the kind of Win64 malware the EMBER2024 corpus collected. The AV-evasive
challenge subset contains a different kind. The measurements below localise the failure precisely:
**the failures sit in a region of feature space that the training corpus labels benign**, and a
matched control shows the *same* region is present in the test split at ~1.6 % prevalence, where the
model fails it at ~0.33 instead of ~0.018. So the model is not behaving anomalously anywhere — it is
behaving exactly as trained, on a population that its training data describes as a different thing.

What the investigation **cannot** settle is whether those 352 rows are malicious. Every comparison
available here uses the corpus's own labels, so "malicious the model should have caught" and "not
malicious" produce identical numbers. That is why the recommendation is `KEEP_WIN64_EXPERIMENTAL`
and not a data or retraining programme. The missing evidence is named in §11.

---

## 2. Artifacts, hashes, and the constraint boundary

Every file this investigation reads is hashed as it is read. Nothing was modified. All are opened
read-only; the cache is a `numpy.memmap`.

| Artifact | Path | SHA-256 |
|---|---|---|
| Corpus cache | `experiments/exp-002-pe-dotnet-win64/cache` (key `e412ee4ac6809f43`) | schema `4e90a866324b0758` v1.2.0 |
| Win64 training bundle | `experiments/exp-005-win64-model/exp-005-win64-model.joblib` | `1b5802c6054885214dc0e39e9cee2ac1e64673d8eeddf6786443ed33396ec628` |
| Win64 run record | `.../exp-005-win64-model.subtype_run.json` | recorded in the JSON artifact |
| .NET training bundle | `experiments/exp-006-dotnet-model/exp-006-dotnet-model.joblib` | recorded in the JSON artifact |
| Registry Win64 copy | `experiments/win64_candidate_v0.1.0.joblib` | `88a90dfef5b98d69d914d7c628b94324446a3c15ddb669b818efe3a07b3c83ea` |
| Registry .NET copy | `experiments/dotnet_candidate_v0.1.0.joblib` | `691e686b0790b067d5c861af8075cf9b0e9ea557d3fbac7766d47d3c33d88a2c` |
| Registry Win32 copy | `experiments/win32_candidate_v0.1.0.joblib` | `07e4d024b71a016b1b6202b8f44fd8f3d1fde221b3d8e8a253f4818a4be26a7d` |
| Incumbent | `models/xgboost_v1.0.joblib` (231 features) | recorded in the JSON artifact |

The full inventory with sizes and hashes is `phase1_artifacts` in the JSON artifact.

**The working tree was clean at `781850c` before this work.** Sprint 8 adds exactly three files and
modifies nothing that existed:

- `scripts/ml/win64_challenge_investigation.py` (new)
- `tests/unit/test_ml/test_win64_challenge_investigation.py` (new)
- `experiments/win64_challenge_investigation.json` (new)
- `docs/ml/WIN64_CHALLENGE_INVESTIGATION.md` (new, this file)

Explicitly not done, per the brief: no retraining, no threshold fitting, no activation, no change to
routing, UI, schema or feature extraction, no new datasets, no regenerated model artifacts, no
deletion or overwrite of any dataset, cache, model or report.

---

## 3. Baseline reproduction

Reproduced **exactly** from the frozen artifacts at their recorded thresholds. Nothing was tuned; the
recorded operating points are used verbatim.

| Population | n | ROC AUC | MCC | FPR | **FNR** |
|---|---:|---:|---:|---:|---:|
| Win64 own test | 119,498 | 0.99827 | +0.96564 | 0.01629 | **0.01807** |
| **Win64 challenge** | **814** | — | — | — | **0.43243** |
| .NET own test | 60,436 | 0.99722 | +0.95261 | 0.02391 | 0.02348 |
| .NET challenge | 842 | — | — | — | 0.14014 |
| Win32 challenge (M12.5 reference) | 3,212 | — | — | — | 0.33344 |

Win64 challenge confusion matrix, rows = actual: `[[462, 352], [0, 0]]` — 352 false negatives,
zero false positives, because every challenge row is labelled malicious.

Row-identity digests confirm these are the same populations M12.7 evaluated, rebuilt independently
from the cache rather than read from the run record: Win64 test `ade36941da2fb6ca…`, Win64 challenge
`c0c18c6a822a4c47…`, .NET test `a2c1f34e7a7d0fdf…`, .NET challenge `ef1e8ba0ed0272ff…`.

**The gap is 23.9×** (0.43243 / 0.01807). Everything below is an attempt to explain that number.

### Populations

Corpus 1,926,315 rows → 966,261 after deduplication. Multiplicity histogram `{1: 6315, 2: 959892,
4: 54}` — and the 6,315 singletons are exactly the challenge set. Every challenge row is a distinct
sample that appears once.

| Subtype | train | test | challenge |
|---|---:|---:|---:|
| Win64 | 433,517 | 119,498 | 814 |
| .NET | 226,441 | 60,436 | 842 |

Challenge set composition by detected subtype: `win32` 3,212, `unknown` 1,447, `dotnet` 842,
`win64` 814. The 1,447 `unknown` rows are exactly the non-PE rows (`dos_e_magic == 0.0`).

---

## 4. The failures are confidently wrong, not threshold-adjacent

All 352 false negatives are enumerated in `phase3_false_negatives.records`, identified by a SHA-256
digest over corpus sample identity plus population labels. **No feature vectors, no raw bytes and no
file paths are stored** — the records carry score, true and predicted label, subtype, split, and the
score's ratio to the threshold, and nothing else. The source dataset was not altered.

| Score quantile | p01 | p25 | p50 | p75 | p99 |
|---|---:|---:|---:|---:|---:|
| False-negative score | 0.0002 | 0.0082 | **0.0709** | 0.2175 | 0.4345 |

The median failure scores **0.0709 against a threshold of 0.4438 — 16 % of it.** Only 21 of 352 sit
within 0.05 of the threshold; 75 within 0.20. This is not a set of samples sitting just under a
decision boundary. Most of them are scored as confidently benign as ordinary benign software.

---

## 5. Distribution shift: the failures are unusual, and in a specific way

Measured on all 373 features: standardised mean difference (SMD) and quantile-binned PSI, failures
versus test-malicious. **19 features exceed |SMD| > 1.** Ranked, not exhaustive — 373 statistics
would be noise.

| Feature | SMD | PSI | test-malicious median | FN median |
|---|---:|---:|---:|---:|
| `str_https://` | 2.976 | 0.749 | 0 | **1** |
| `str_delete` | 2.005 | 0.746 | 2 | **7** |
| `str_download` | 1.920 | 0.275 | 0 | 0 |
| `cc_DLL` | 1.478 | n/a | 0 | 0 |
| `str_process` | 1.397 | 0.359 | 7 | **13** |
| `ac_latest_signing_time` | 1.383 | n/a | 0 | 0 |
| `ac_chain_max_depth` | 1.339 | n/a | 0 | 0 |
| `dd_6_size` | 1.289 | 2.110 | 12 | **2,408** |
| `ac_has_signature` | 1.275 | n/a | 0 | 0 |
| `str_file` | 1.211 | 0.894 | 6 | **39** |
| `num_exports` | 1.185 | n/a | 0 | **1** |

The failures are **larger, unsigned, cleanly-parsing, non-obfuscated applications** with far more
string references than ordinary malware. Median `overlay_size` 0; every `bent_*` field 0; median
`dd_1_virtual` 77,710; `checksum` 60,390. `num_pe_warnings` is *lower* (0.67 versus 2.63) — these
parse cleanly, which is the opposite of what a packer produces.

**Constant columns are the sharpest signal.** A column with no spread inside the failures is a column
the failures could not have used to distinguish themselves from anything:

| Population | constant columns (of 373) |
|---|---:|
| test malicious | 11 |
| test benign | 15 |
| **challenge false negatives** | **41** |
| whole challenge | 28 |

41 against 11 is the population being markedly more degenerate, not the model ignoring features.

### Two artefacts of the measurement, reported so they are not mistaken for findings

- **`dos_e_magic` SMD −5297 is arithmetic, not signal.** The column has two values: 23117.0 (1,924,710
  rows) and 0.0 (1,605 rows — 1,447 of them challenge, 9 test). Dividing a full-scale difference by a
  near-zero pooled spread manufactures a huge number. It is excluded from the ranking.
- **Negative values are semantically correct.** Only `ac_signing_time_diff` goes negative corpus-wide
  (59,728 rows; 14 in the Win64 challenge) — a signature timestamp before certificate validity. Not a
  data fault.

---

## 6. Win64 versus .NET, measured identically against each subtype's own training rows

Each subtype is compared to *its own* training reference, so the numbers are not confounded by the two
models having different feature distributions.

| Quantity | Win64 | .NET |
|---|---:|---:|
| challenge FNR | **0.43243** | 0.14014 |
| neighbour-malicious share: challenge FN | 0.2456 | 0.2740 |
| neighbour-malicious share: challenge TP | 0.5986 | 0.9004 |
| neighbour-malicious share: test malicious | 0.8155 | 0.9355 |
| region prevalence: test malicious | 0.0249 | 0.0262 |
| region prevalence: challenge TP | 0.1818 | 0.0566 |
| region prevalence: challenge FN | 0.5682 | 0.5932 |
| **region prevalence: whole challenge** | **0.3489** | **0.1318** |
| FNR given inside the region | 0.7042 | 0.6306 |
| FNR given outside the region | 0.2868 | 0.0657 |
| probe AUC: challenge vs training-malicious | 0.9679 | 0.9631 |

**The failure populations look alike** (share 0.2456 vs 0.2740; nearest-centroid-benign 0.798 vs 0.805;
region prevalence inside failures 0.568 vs 0.593). **The asymmetry is in composition, not in the
failures**: the region holds 34.9 % of the Win64 challenge set but only 13.2 % of the .NET one, and
even among rows the model *caught*, Win64's caught rows sit in the region at 18.2 % versus .NET's
6.7 %. Win64 simply has more of this subpopulation.

These are two different challenge files, so this compares populations rather than controlling for one.
No causal claim is made about why the two subsets were assembled differently.

---

## 7. Training coverage: the hypothesis that fails

### 7.1 Value-level coverage — refuted, with one honest exception

114 of 373 fields qualify as discrete (integer, ≤200 distinct training values). Continuous columns
are deliberately excluded: a distinct-value test over a float column is vacuous.

- **1 unseen (field, value) pair across all 114 fields:** `machine = 43620` (ARM64).
- It accounts for **1 of the 352** false negatives — Win64 train and test carry only `machine` 512 and
  34404; the challenge set carries 813 rows at 34404 and this one ARM64 row.
- Minimum false-negative row coverage across all fields: **0.99716**.

The gap is not caused by unseen feature values. It is recorded as a genuine gap rather than rounded to
"none", because one row is a real gap; it is simply not 352 rows.

### 7.2 Distance analysis — refutes "these are far from anything we trained on"

1-nearest-neighbour distance to the training reference, `K = 15`, 120,000 reference rows:

| Population | median 1-NN distance |
|---|---:|
| challenge false negatives | 2.092 |
| challenge true positives | 2.030 |
| test malicious | 2.349 |

**The failures are not further from the training data than the successes are.** They are very slightly
closer. Whatever is wrong here, "unfamiliar region of feature space" is not the description.

### 7.3 The matched-subpopulation control — the decisive measurement

Define a region on the training reference alone: neighbour-malicious share ≤ **0.2000**, the 90th
percentile of the Win64 **test-benign** distribution. Then apply it unchanged to both populations.
The cut is derived from benign rows, never from the challenge set, so the headline finding is not a
tautology.

| Population in that region | n | share of population | **FNR there** |
|---|---:|---:|---:|
| Win64 test malicious | 1,487 | 2.49 % | **0.33356** |
| Win64 challenge | 284 | 34.89 % | **0.70423** |

This is the control that separates "these rows are hard" from "this set is hard". **The failure region
exists in the test split too** — 1,487 test-malicious rows sit in it, and the model misses a third of
them. The test set's headline 0.01807 is an average over a population where this region is 2.5 % of
the malicious rows. In the challenge set it is 34.9 %.

So the arithmetic decomposes cleanly:

```
0.43243  =  0.3489 x 0.70423   (in region)  +  0.6511 x 0.2868   (outside)
0.01807  =  0.0249 x 0.33356   (in region)  +  0.9751 x ~0.0109   (outside)
```

**Both terms differ, and the prevalence term dominates.** This is a mixture problem wearing a
threshold problem's clothing.

### 7.4 A second, independently trained model misses the same rows

`models/xgboost_v1.0.joblib` — a different algorithm, a 231-feature subset declared in its own
sidecar, trained at a different time — scores the same 814 rows:

| | |
|---|---:|
| Win64 candidate false negatives | 352 |
| incumbent false negatives | 724 |
| **both missed** | **348** |
| candidate only | 4 |
| incumbent only | 376 |
| Jaccard (observed) | **0.4780** |
| Jaccard expected if the two sets were independent | 0.4104 |
| Jaccard, simulated null (2,000 draws at the observed sizes) | mean 0.4103, p95 0.4252 |
| observed above null p95 | **yes** |
| exact hypergeometric upper-tail p | **2.3 × 10⁻¹⁸** |

The direction matters here and is easy to get backwards. Two large subsets of a small population
overlap heavily by arithmetic alone — with 352 and 724 failures drawn from 814 rows, chance already
predicts a Jaccard of 0.41. So the question is not whether 0.478 "looks high" but whether it is higher
than independence predicts. It is: 0.4780 against a null p95 of 0.4252, with an exact tail probability
of 2.3 × 10⁻¹⁸. **348 of the candidate's 352 failures are also failures for a model that shares no
algorithm, no feature subset and no training run with it. The failures are a property of the rows
relative to this training corpus, not of one model's particular boundary.**

(The simulated null mean, 0.4103, matches the analytic expectation, 0.4104 — the null is doing what it
claims.)

*Caveat, stated because it matters:* the incumbent's run record declares **no threshold**, so 0.5 is
**assumed**. Its challenge FNR of 0.88943 is a measurement at an assumed operating point, not at a
recorded one. Every row scored with it is tagged `ASSUMED` in the JSON artifact.

### 7.5 Temporal clustering — rejected

| | |
|---|---:|
| Weeks represented in the challenge set | 63 |
| Weeks shared with training | 43 |
| Weeks only in training | 0 |
| Weeks only in the challenge set | 20 |
| per-week FNR mean / median | 0.3940 / 0.4118 |
| observed sd across weeks | 0.1988 |
| sd expected if independent | 0.1378 |
| weeks at zero failure / at total failure | 7 / 0 |

The challenge weeks overlap the training weeks rather than following them, and the spread is close to
what independent scattering of the same total would give. No week drives the gap.

---

## 8. Prediction confidence: the threshold hypothesis, refuted

Recorded threshold 0.4438249267177033. **Not fitted, searched or proposed anywhere in this
investigation.** The sensitivity table exists to kill one specific hypothesis, and the FPR column is
what does the killing.

| threshold | test FNR | test FPR | challenge FNR |
|---:|---:|---:|---:|
| 0.0500 | 0.00521 | 0.06814 | 0.19656 |
| 0.1500 | 0.00899 | 0.03899 | 0.29238 |
| 0.2500 | 0.01212 | 0.02745 | 0.34152 |
| **0.4438** *(recorded)* | **0.01807** | **0.01629** | **0.43243** |
| 0.6000 | 0.02507 | 0.01148 | 0.50000 |
| 0.8000 | 0.03871 | 0.00621 | 0.63022 |

**Challenge FNR is 16–38× test FNR at every threshold in the sweep.** The two populations are not
reconcilable by moving the operating point — the score distributions barely overlap between the
challenge failures and the test-malicious successes.

Matching test FNR on the challenge set would require threshold **0.000541**, which costs a test FPR of
**0.46884** — 29× the recorded 0.01629, on a held-out population of 199,563 benign rows. That figure
is reported as the price of the proposal, not as a proposal.

---

## 9. Extraction and routing integrity: clean

| Check | Result |
|---|---|
| All 6,315 challenge rows re-detected individually through production `detect_pe_subtype` | `{win32: 3212, unknown: 1447, win64: 814, dotnet: 842}` — **exactly matches** the vectorised detector |
| challenge `machine` values | `{0, 332, 34404, 43620}` |
| challenge `dd_15_size` (CLR header) values | `{0, 72, 80}` |
| Artifact `feature_names` vs corpus | **byte-identical**, 373 features |
| Schema id, corpus vs artifact | `4e90a866324b0758` both |
| NaN / Inf in cache | 0 / 0 |
| Cross-split identity overlap (all five pairs) | **0** |
| Duplicate identities inside the challenge set | 0 (6,315 rows, 6,315 distinct) |
| Challenge labels | `[1]` |
| Artifact `activated` flag | `false` |

The rows were scored through the same feature matrix the corpus holds, under the same schema, by the
model that recorded its own contract. **Nothing in the pipeline mishandled them.**

One thing this check *cannot* do: the corpus stores feature vectors, not raw bytes, so no
re-extraction from the original PE is possible at all. That limit is real and is carried into §11.

---

## 10. Ranked findings

Each finding carries its measurement, its affected count, what it does **not** say, and the
experiment that would confirm or refute it. No "probably".

### 1. STRONGLY SUPPORTED — The failures occupy a region the training corpus labels benign

**Evidence.** Neighbour-malicious share: failures **0.2456**, test-malicious 0.8155, test-benign
0.0571. Nearest-centroid-benign: failures **0.7983**. Region prevalence (share ≤ 0.2000): test
malicious 2.49 %, challenge 34.89 %. FNR inside the region 0.70423 against 0.01807 overall. A second
independently trained model — different algorithm, 231-feature subset, different training run — misses
**348 of the same 352 rows**: Jaccard 0.4780 against 0.4104 expected under independence, hypergeometric
upper-tail p = 2.3 × 10⁻¹⁸.

**Measurement.** k-NN, `K = 15`, 120,000 reference rows drawn from the Win64 training rows, seeded
`20261005`. The region cut is the 90th percentile of the test-**benign** share — derived without
reference to the challenge set.

**Affected.** 352 failures, of 284 in-region.

**Does not say.** That the rows are benign. It says the corpus's own labels place them on the benign
side — a statement about the corpus, not about the world.

**Confirming experiment.** Obtain an independent label for a sample of the 352 rows (sandbox
execution, VirusTotal multi-engine consensus, or any source outside this corpus). Malicious → the
region is a genuine coverage gap. Not malicious → the corpus's Win64 boundary is correct and these
rows were correctly declined.

**Refuting experiment.** Already effectively run: if the failures were not in a corpus-labelled benign
region, their neighbour-malicious share would resemble the test-malicious 0.8155 rather than 0.2456.

### 2. STRONGLY SUPPORTED — The challenge rows are a subpopulation this corpus does not contain

**Evidence.** Honest held-out probe — 60/40 split of training-malicious versus challenge rows, both
directions scored by a model trained on neither side — gives **AUC 0.9679** (Win64) and 0.9631 (.NET).
0.5 would mean indistinguishable from ordinary malicious training traffic. 19 features at |SMD| > 1;
41 constant columns in the failures against 11 in test-malicious.

**Measurement.** Probe seeded `20261005`; shift statistics on all 373 features.

**Affected.** All 814 challenge rows.

**Does not say.** That ordinary malware was mis-scored. A probe AUC of 0.97 says these rows are
readily distinguishable from the corpus's own malicious traffic.

**Confirming experiment.** Characterise the subpopulation against a source outside this corpus. If it
is specific to AV-evasive samples generally, it is a coverage gap. If it is specific to how EMBER2024
was assembled, it is a corpus-construction artefact.

**Refuting experiment.** An AUC near 0.5 on the same probe would refute it directly.

### 3. NOT SUPPORTED — Insufficient training coverage in the sense of unseen feature values

**Evidence.** 1 unseen (field, value) pair across 114 discrete fields — `machine = 43620`, ARM64.
Minimum false-negative row coverage 0.99716. **1-NN distance to training: failures 2.092, successes
2.030, test-malicious 2.349.** The failures are *not* further from the training data than the
successes.

**Measurement.** Direct. Continuous columns excluded as vacuous for a distinct-value test.

**Affected.** 1 row — a genuine gap, recorded as one, but not 352.

**Does not say.** That coverage is sufficient. Value coverage is necessary and nowhere near
sufficient: every value is well represented, and the region those values occupy is still labelled
benign — which is finding 1.

**Confirming / refuting.** None required; direct measurement. Refuted for this hypothesis by the
distance analysis independently of the value analysis.

### 4. NOT SUPPORTED — Extraction or routing defect

**Evidence.** All six integrity checks in §9 pass: row-by-row subtype agreement, byte-identical
feature contract, matching schema id, 0 NaN, 0 Inf, 0 cross-split identity overlap.

**Affected.** 0.

**Does not say.** That the feature vectors were extracted *correctly* from the original binaries —
the corpus does not store raw bytes, so that check is impossible rather than passed.

**Refuting experiment.** Already run; every check is a comparison against something independent.

### 5. NOT SUPPORTED — Threshold or base-rate artefact

**Evidence.** §8. Challenge FNR exceeds test FNR by 16–38× at every threshold from 0.05 to 0.80.
Equalising would need threshold 0.000541 at a test FPR of 0.46884.

**Affected.** 0.

**Does not say.** That the recorded threshold is optimal — that was never the question, and no
threshold was fitted or proposed.

**Refuting experiment.** Already run; the FPR column of the sensitivity table is the refutation.

### 6. NOT SUPPORTED — The Win64/.NET asymmetry is a property of the failures

**Evidence.** §6. The two failure populations are near-identical (share 0.2456 vs 0.2740;
nearest-centroid-benign 0.798 vs 0.805; in-region 0.568 vs 0.593). The asymmetry is in composition:
region prevalence across the whole challenge set is 0.3489 (Win64) against 0.1318 (.NET), and 0.1818
vs 0.0566 even among rows that were caught.

**Affected.** 352 — the conclusion is about composition, not about the failures.

**Does not say.** Why the two challenge files were assembled with different composition.

**Confirming experiment.** Match the two challenge subsets on region prevalence and re-measure. If the
FNRs converge, composition is the whole story — which is what the current numbers already indicate.

---

## 11. Recommended action: `KEEP_WIN64_EXPERIMENTAL`

`win64_candidate` stays registered, inactive, and unreachable from the production active-model
resolution path. No change is made to it.

**Why not `RETRAIN_WIN64`.** The same corpus, schema and protocol produced this model. The training
rows already cover every discrete feature value the failures use, and the failures are not further
from the training data than the successes. Re-fitting would reproduce the same boundary on the same
evidence.

**Why not `ADD_WIN64_FEATURES`.** Weakly supported at best. The failures are not unmeasured — they are
measured, and measured as benign. A new feature would have to observe something the current 373
columns do not, and no such gap was identified.

**Why not `CURATE/EXPAND_WIN64_DATA`.** This is the **only alternative with real evidence behind it** —
the challenge rows are measurably a subpopulation the training corpus does not contain (probe AUC
0.9679, region prevalence 34.9 % against 2.5 %). It is named here as evidence-backed and explicitly
**not** as the next action: it is a multi-week data project whose premise is entangled with the
labelling question below. Commissioning it before resolving that question risks spending weeks
curating rows that are correctly labelled benign.

**Why not `INVESTIGATE_EXTRACTION`.** Unsupported. Every integrity check passed.

### The evidence that is still missing

1. **An independent label for the challenge rows.** Every measurement here compares the failures
   against the training corpus's own labels, so it cannot separate "malicious the model should have
   caught" from "not malicious". This is the binding constraint, and it is not obtainable from
   inside this corpus.
2. **Challenge rows from a source other than this corpus**, which would show whether the
   subpopulation is a property of AV-evasive malware generally or of how EMBER2024 was assembled.
3. **The raw bytes behind the challenge feature vectors.** The corpus stores feature vectors only, so
   no re-extraction check is possible at all.

**Stated plainly: this investigation identifies where the failure is and what it is not. It does not
identify why in terms of ground truth, because the ground truth for these rows is not available here.
The recommended action follows from that limit, not from a belief that the model is fine.**

---

## 12. Reproducing this

```powershell
.\.venv\Scripts\python.exe -X utf8 -m scripts.ml.win64_challenge_investigation `
  --cache  experiments/exp-002-pe-dotnet-win64/cache `
  --win64  experiments/exp-005-win64-model/exp-005-win64-model.joblib `
  --win64-run experiments/exp-005-win64-model/exp-005-win64-model.subtype_run.json `
  --dotnet experiments/exp-006-dotnet-model/exp-006-dotnet-model.joblib `
  --dotnet-run experiments/exp-006-dotnet-model/exp-006-dotnet-model.subtype_run.json `
  --json   experiments/win64_challenge_investigation.json
```

Deterministic: seed `20261005`; `K = 15`; 120,000 k-NN reference rows per subtype; region cut 0.2000
from the 90th percentile of test-benign neighbour-malicious share. k-NN distances use the
inner-product expansion `‖a−b‖² = |a|² + |b|² − 2a·b` in blocks of 2048 — the materialised
`(rows, reference, features)` tensor is ~42 GiB and OOMs.

**Tests.** `tests/unit/test_ml/test_win64_challenge_investigation.py` — 24 focused tests over the
analysis code on synthetic fixtures with known geometry, plus consistency checks against the frozen
artifacts where present. They exist because the characteristic failure mode of this analysis is a
*wrong number that looks right*: scores, row indices, neighbour shares and identity digests are all
sliced against masks of different lengths, and an off-by-mask error there does not crash — it
attributes a score to the wrong sample or reports "every challenge row is in the region" because the
array was pre-sliced to the failures. Two such bugs were written and caught during this
investigation.

| Layer | Result |
|---|---|
| Focused suite (`test_win64_challenge_investigation.py`) | 24 passed |
| Ruff, both new files | clean |
| Full regression suite | see §Verification below |

---

## Verification

- Working tree contains only the four intended new files; nothing pre-existing modified.
- `models/xgboost_v1.0.{json,joblib}` — byte-identical; the incumbent was loaded read-only for the
  cross-model comparison.
- `experiments/exp-002-pe-dotnet-win64/cache` — opened read-only as a `memmap`; not rebuilt.
- `win64_candidate` and `dotnet_candidate` — still `is_active: false`; not routed to; no threshold
  changed.
- Feature schema `4e90a866324b0758` v1.2.0, 373 features — unchanged. No extractor was modified.
- No model was trained. No threshold was fitted. No dataset, cache, model or report was deleted or
  overwritten.

**Nothing was pushed.** HEAD was `781850c` at the start of this work.