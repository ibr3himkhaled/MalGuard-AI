# PE Ablation Study — `.NET` + Win64, EMBER2024

**Status:** complete. **No winner is declared and no model is activated.**
**Run:** `exp-002-pe-dotnet-win64`, seed `20261004`.
**Artifacts:** `experiments/exp-002-pe-dotnet-win64/ablation.json`,
`experiments/paired-*.json`, `experiments/equal-fpr-challenge-ci.json`,
`experiments/corpus-audit.json`.

---

## 1. What was separated, and what it isolates

Three arms, differing in exactly one controlled dimension each. The first two
share a column count, so "more features" and "a fixed extractor" cannot be
confused:

| Arm | Columns | Extractor | Isolates |
| --- | ---: | --- | --- |
| `v1_0_0` | 231 | shipped v1.0.0 semantics | the floor: what the v1.0.0 contract actually was |
| `control` | 231 | PE schema 1.2.0 | **extractor repairs + enum re-encoding, no new features** |
| `extended` | 373 | PE schema 1.2.0 | **+142 new features** |

Both 1.2.0 arms go through the same `flatten_pe_features` code path and differ
only in which columns are gathered afterwards. That is what makes `control` a
clean control rather than a second thing that happens to differ.

Eight of the 231 contract columns can differ between `v1_0_0` and `control`:

| Kind | Count | Columns |
| --- | ---: | --- |
| Wrong-field read, constant `0.0` in v1.0.0 | 5 | `timestamp`, `size_of_headers`, `size_of_image`, `vc_0_size`, `vc_1_size` |
| Re-encoded enum | 2 | `machine`, `subsystem` |
| Different float formulation | 1 | `hist_std` (`np.std` vs Python two-pass; 11 of 900 rows, max relative difference 7.3e-16 ≈ 3 ULP) |

`hist_std` is **deliberately not fixed**. It is a 3-ULP disagreement between two
correct formulations, not a bug, and "fixing" it would mean pinning a library
detail into the product.

## 2. Protocol invariants

These held for all three arms and are the reason the table below means anything:

| Invariant | Value |
| --- | --- |
| Split fingerprint | `e38d1046d06bda0b6c513ef9aa97001e` (one value, not three) |
| Dataset digest | `cec8892c7ad0076963d17515e8b34c45353e8f0f48584185e5acb32e3e4aa8dd` |
| Seed | `20261004` (one value) |
| Rows | train 660,000 / validation 120,000 / test **179,946** / challenge 6,315 |
| Split strategy | temporal, week granularity; validation = 15% of **weeks** |
| Distinct test samples | 179,946 of 179,946 — no duplication survives into evaluation |
| Test used for | nothing. Selection was validation ROC AUC only. |

`run_ablation` and `ablation_verdict` are written so they **cannot** emit a
winner. `ablation.json` records `winner_declared: false`,
`selection_was_on: "validation ROC AUC only"`, and
`paired_test_on_test_auc: null`. The missing paired test is supplied below.

## 3. The ablation table

All arms scored on the identical 179,946 rows through the identical code path.

| Arm | Feats | Val AUC | Test AUC | Test MCC | Test F1 | Test FPR | Test FNR | Challenge FNR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `v1_0_0` | 231 | 0.99715 | 0.99690 | 0.95064 | 0.97531 | 0.02388 | 0.02548 | 0.42328 |
| `control` | 231 | 0.99717 | 0.99696 | 0.94979 | 0.97491 | 0.02557 | 0.02464 | 0.39715 |
| `extended` | 373 | 0.99770 | **0.99775** | **0.95786** | **0.97892** | **0.02028** | **0.02187** | **0.37530** |

## 4. Paired significance

A point estimate of a difference is not a result. Both arms saw the same rows, so
the test is **paired**: 400 stratified percentile-bootstrap replicates (positives
and negatives resampled independently), seed `20261004`. Pairing is what makes
the interval narrow — the bootstrap SE of a single AUC is 0.000067–0.000124 here,
against roughly 0.0005 for the unpaired case, because the between-row variance
cancels.

### 4.1 Extractor repairs: `control` − `v1_0_0`

| Metric | Δ | 95% CI | Excludes 0 |
| --- | ---: | :---: | :---: |
| ROC AUC | +0.00006 | [+0.00002, +0.00011] | yes |
| MCC | −0.00086 | [−0.00154, −0.00015] | yes (worse) |
| F1 | −0.00040 | [−0.00074, −0.00004] | yes (worse) |
| Precision | −0.00163 | [−0.00211, −0.00116] | yes (worse) |
| Recall | +0.00083 | [+0.00029, +0.00147] | yes |
| FPR | +0.00169 | [+0.00121, +0.00219] | yes (worse) |
| FNR | −0.00083 | [−0.00147, −0.00029] | yes |

**Reading:** statistically resolvable, practically nothing. +0.00006 AUC is six
ten-thousandths. Three of the seven metrics move the *wrong* way. The repairs buy
no discrimination between benign and malicious on this corpus.

This **corrects an earlier reading of M12.1**, where `timestamp` was reported as
rank-1 by gain share. In `v1_0_0` that column is a wrong-field read and is
constant `0.0`, so it cannot be split on at all — yet populating it correctly
moves AUC by +0.00006. Compile-time timestamp carries no benign-versus-malicious
signal in this corpus. The apparent importance in M12.1 was an artefact of
reading a gain share off a model fitted with the repair already applied.

### 4.2 The 142 new features: `extended` − `control`

| Metric | Δ | 95% CI | Excludes 0 |
| --- | ---: | :---: | :---: |
| ROC AUC | +0.00078 | [+0.00070, +0.00087] | yes |
| MCC | +0.00807 | [+0.00699, +0.00915] | yes |
| F1 | +0.00401 | [+0.00347, +0.00454] | yes |
| Precision | +0.00523 | [+0.00449, +0.00599] | yes |
| Recall | +0.00278 | [+0.00194, +0.00356] | yes |
| FPR | −0.00529 | [−0.00607, −0.00452] | yes |
| FNR | −0.00278 | [−0.00356, −0.00194] | yes |

**Reading:** real, and smaller than the framing "142 new features" invites. AUC
moves by 0.08 points. Where the features actually pay is **operating point**: FPR
falls by half a point (−0.00529) and FNR falls, while precision *and* recall both
rise. That combination means the 373-column model is not merely shifting along the
ROC curve — it dominates the 231-column model over most of it.

### 4.3 Both together: `extended` − `v1_0_0`

Test AUC **+0.00085**, test MCC **+0.00721**, challenge FNR **−0.04798**.
Roughly 94% of the total AUC movement comes from the new features and 6% from the
repairs — consistent with §4.1 and §4.2 above.

## 5. Per-subtype results — and why the aggregate is not the answer

The test set is 33.3% `.NET` and 66.6% Win64 by row. The aggregate is therefore a
blend of two populations with different difficulty, and it is wrong to quote it
alone.

| Arm | `.NET` AUC | `.NET` FPR | `.NET` FNR | Win64 AUC | Win64 FPR | Win64 FNR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `v1_0_0` | 0.99617 | 0.03145 | 0.02410 | 0.99723 | 0.02010 | 0.02617 |
| `control` | 0.99623 | 0.03702 | 0.02193 | 0.99730 | 0.01985 | 0.02600 |
| `extended` | 0.99667 | 0.03068 | 0.02350 | 0.99814 | 0.01509 | 0.02105 |

**`.NET` is the harder subtype for every arm.** Win64 is 0.99814 AUC at FPR
0.01509; `.NET` is 0.99667 at FPR 0.03068 — **twice the false-alarm rate** on the
subtype that production actually targets. `.NET` has *no* training coverage inside
EMBER2024's own `Win64_*` files and vice versa, so this is a genuine
distributional gap, not a labelling artefact.

## 6. The challenge set is not one population, and it is mostly unsupported

The EMBER2024 challenge files are named `<week>_challenge_malicious.jsonl` with
**no subtype token**, so preparation labels all 6,315 rows `unknown` and the
challenge set slices into one meaningless bucket. Detection from the features
instead (`detect_pe_subtype`, the same function the routing gate uses) gives the
real composition:

| Detected subtype | Challenge rows | Share | Distinct training samples behind them |
| --- | ---: | ---: | ---: |
| **win32** | 3,212 | **50.86%** | **4** |
| **unknown** | 1,447 | **22.91%** | **70** |
| dotnet | 842 | 13.33% | 266,819 |
| win64 | 814 | 12.89% | 513,107 |

**73.77% of the challenge set consists of subtypes with 74 distinct training
samples between them.** Four. For Win32.

Per-subtype challenge FNR (Wilson 95%; the block is all-malicious, so AUC, MCC and
FPR are undefined and are not reported):

| Model | Overall | win32 (3,212) | unknown (1,447) | dotnet (842) | win64 (814) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `v1_0_0` | 0.42328 `[.411, .436]` | 0.31382 | 0.77816 | **0.16508** | 0.49140 |
| `control` | 0.39715 `[.385, .409]` | 0.53300 | **0.18659** | **0.13183** | 0.50983 |
| `extended` | **0.37530** `[.363, .387]` | 0.31849 | 0.59572 | 0.13539 | **0.45577** |
| incumbent | 0.44386 `[.432, .456]` | 0.34029 | 0.52315 | 0.27197 | 0.88943 |

Three findings that the aggregate hides:

1. **The extractor repairs are not a wash on the challenge set** — the opposite of
   §4.1. They move `unknown` from 0.77816 to 0.18659. Repairing five wrong-field
   reads changes how the model treats *malformed* PEs, which is precisely what
   benign-vs-malicious discrimination never exercises. This is the clearest
   evidence in the sprint that these repairs matter.

2. **The 142 new features regress the `unknown` bucket badly** — 0.18659 →
   0.59572. Meanwhile they improve win32 (0.53300 → 0.31849) and win64
   (0.50983 → 0.45577). The aggregate improvement hides a 0.41 FNR regression on
   1,447 samples that a per-subtype view is the only way to see.

3. **Coverage explains part of the challenge FNR, not all of it.** Restricted to
   the two subtypes actually trained on, `extended` misses 0.29288 — still
   **13.4× its own test Win64 FNR of 0.02105**. AV evasion is a real weakness
   independent of the coverage gap.

## 7. Comparison against the production incumbent

Scored on the identical rows, by the identical code, at each model's own
threshold. Two preconditions were proven first: the 1,926,315 row identities are
element-wise identical across both corpora, and the incumbent's 231 declared
`feature_names` equal the current universal `FEATURE_NAMES` exactly.

| Model | Test AUC | MCC | F1 | Precision | Recall | FPR | FNR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| incumbent (universal, 231) | 0.99454 | 0.87601 | 0.93111 | **0.99191** | 0.87733 | **0.00716** | 0.12267 |
| `extended` (PE, 373) | **0.99775** | **0.95786** | **0.97892** | 0.97970 | **0.97813** | 0.02028 | **0.02187** |

Paired, 400 replicates — `extended` − incumbent:

| Metric | Δ | 95% CI |
| --- | ---: | :---: |
| ROC AUC | **+0.00320** | [+0.00302, +0.00340] |
| MCC | +0.08184 | [+0.07983, +0.08358] |
| F1 | +0.04781 | [+0.04659, +0.04886] |
| Recall | +0.10080 | [+0.09880, +0.10272] |
| FNR | −0.10080 | [−0.10272, −0.09880] |
| FPR | **+0.01312** | [+0.01227, +0.01389] |
| Precision | −0.01221 | [−0.01300, −0.01134] |

### 7.1 The incumbent's FPR advantage is a threshold artefact, not a model

At its own threshold the incumbent's FPR is 3.5× lower. That does not survive
equalisation. Re-thresholding every model to the **same test FPR of 0.02028**:

| Model | Own threshold | Own FPR | Own FNR | Matched threshold | **Matched FNR** |
| --- | ---: | ---: | ---: | ---: | ---: |
| incumbent | 0.50000 | 0.00716 | 0.12267 | 0.18987 | 0.05492 |
| `v1_0_0` | 0.52254 | 0.02388 | 0.02548 | 0.58713 | 0.02907 |
| `control` | 0.51751 | 0.02557 | 0.02464 | 0.62085 | 0.03076 |
| `extended` | 0.50361 | 0.02028 | 0.02187 | 0.50374 | **0.02187** |

At equal false-alarm cost `extended` misses **2.5× less malware** than the
incumbent (0.02187 vs 0.05492). The incumbent shipped at an untuned `0.5`; the
candidates were thresholded by Youden's J on validation, which maximises
`TPR − FPR` and so does not penalise false positives. Comparing an untuned
threshold against a tuned one measures the tuning, not the model.

This is descriptive — no threshold is recorded and no artifact was produced.

## 8. What is not claimed

1. **No winner is declared.** `extended` is better on every threshold-free and
   every rate metric measured here, but "better" is not "chosen"; activation is a
   separate decision and is not this document's to make.
2. **The paired tests are on the test split.** They are correctly paired and
   stratified, but they are the last thing computed, not the basis of any
   selection.
3. **No Win32 or `unknown` capability is claimed.** Four and seventy distinct
   training samples respectively; §6.
4. **Challenge FNR is not a subtype-blind number** and the aggregate 0.37530
   should not be quoted as "the model's evasion rate". Restricted to supported
   subtypes it is 0.29288.
5. **Wilson intervals assume independent rows.** Challenge rows sharing a malware
   family are not independent, so the true intervals are wider than printed.
6. **The corpus has no `Win32_*` files at all.** Win32 rows are whatever
   non-CLR 32-bit images happen to sit inside `Dot_Net_*` and `Win64_*`. That is
   a property of EMBER2024's PE side and it caps what any Win32 claim could ever
   have been.