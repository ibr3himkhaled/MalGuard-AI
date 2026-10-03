# Training Experiment 001 — EMBER2024 `.NET` (PE)

**Run:** `exp-001-dotnet-pe` · **Date:** 2026-10-03 · **Status:** complete, **not activated**
**Artifact SHA-256:** `06ec5c819d786ca994d9d73fcc8186085f63a28ae1a2c556a65e9bf5c86306f7`

---

## 1. Command

```bash
python -m scripts.ml.train_pe_experiment \
  --run-name exp-001-dotnet-pe \
  --raw-dir D:\MalGuard\datasets\ember2024\pe\raw \
  --output-root D:\MalGuard\experiments \
  --schema-id b8ea3cc711f85c2b \
  --seed 20261003 \
  --control-v1
```

Elapsed **302.5 s** (169.3 s fitting, ~100 s control, remainder cache read and
evaluation). Host, library versions and memory profile in
`TRAINING_PROTOCOL.md` §9.

| | |
| --- | --- |
| Dataset | EMBER2024 `Dot_Net` (PE) + challenge |
| Source | `https://huggingface.co/datasets/joyce8/EMBER2024` |
| Dataset digest | `sha256:ac6b33b3ddbc7e7803b58b1a007fb45db9a310719e557ab7b0831852a6a7af77` |
| Source files | 128 (52 train weeks, 12 test weeks, 64 challenge) |
| Schema | `1.1.0`, id `b8ea3cc711f85c2b`, 373 features, float64 |
| Seed | 20261003 |
| Objective | validation ROC AUC |
| Label mapping | benign → 0, malicious → 1 |
| Preprocessing | raw thrember JSONL → `flatten_pe_features()` → zero-fill of documented optional keys → float64 matrix in `PE_FEATURE_NAMES` order |

## 2. Splits

| Split | Rows | Positives | Negatives |
| --- | ---: | ---: | ---: |
| train | 221,000 | — | — |
| validation | 39,000 | 19,500 | 19,500 |
| **test** | **59,953** | 30,000 | 29,953 |
| challenge | 6,315 | 6,315 | 0 |

Fingerprint `9a415e762b2e4a96cf381d385963aa00`.

From 646,315 physical rows: **320,047 removed as duplicates (49.5 %)**, leaving
326,268 distinct samples; **0 cross-split duplicates**; **0 label-conflict
groups**; **0 invalid rows**; **0 non-finite cells**; **0 required-key
violations**; **0 unmapped feature names**; zero-fill mean **0.117**/row, max
**52**/373.

## 3. Candidate grid — selection on validation only

| Rank | Candidate | Type | Validation AUC | Fit (s) |
| ---: | --- | --- | ---: | ---: |
| **1** | **`lightgbm_default`** | lightgbm | **0.99877** | 13.6 |
| 2 | `xgboost_d6_lr03` | xgboost | 0.99869 | 24.2 |
| 3 | `xgboost_d10_lr05` | xgboost | 0.99866 | 39.6 |
| 4 | `xgboost_d3_lr10` | xgboost | 0.99688 | 23.9 |
| 5 | `logistic_regression_baseline` | logistic | 0.74549 | 16.1 |

Selected: `lightgbm_default` (`n_estimators=400, num_leaves=63, learning_rate=0.1`).

**The margin between rank 1 and rank 2 is 0.00007 AUC.** That is below the
validation AUC standard error at n=39,000 (~0.0012). The selection is a
coin-flip between the top two and should not be read as LightGBM being better
than XGBoost — the honest statement is that four boosting configurations landed
within 0.002 of each other on validation and the protocol picked the highest.
The control experiment (§6) then ran *both* feature sets through the *same*
winner, so this ambiguity does not affect the headline comparison.

**The linear baseline at 0.74549 is the more informative row.** A single
decision surface over 373 features reaches 0.745 while four boosted ensembles
reach 0.997–0.999, which says the decision boundary is strongly non-linear — as
expected for PE packing and import-graph heuristics, and a reason a linear model
was never a plausible production candidate for this problem regardless of tuning.

**Threshold: 0.5453574852038652**, by Youden's J on validation (objective value
0.969795, 999 candidates). Applied unchanged to test.

## 4. Results

### Validation (n = 39,000) — used for selection

| | |
| --- | ---: |
| ROC AUC | 0.99877 |
| MCC | 0.96980 |
| F1 | 0.98491 |
| Precision | 0.98388 |
| Recall | 0.98595 |
| FPR | 0.01615 |
| FNR | 0.01405 |
| Confusion matrix | TP 19,226 · FP 315 · TN 19,185 · FN 274 |

### **Final test (n = 59,953) — read once, after selection**

| Metric | Value |
| --- | ---: |
| **ROC AUC** | **0.99735** |
| **MCC** | **0.95202** |
| **F1** | **0.97610** |
| **Precision** | **0.97257** |
| **Recall** | **0.97967** |
| **FPR** | **0.02768** |
| **FNR** | **0.02033** |
| Accuracy | 0.97600 |
| Average precision | 0.99741 |
| Balanced accuracy | 0.97599 |
| NPV | 0.97948 |
| Confusion matrix | **TP 29,390 · FP 829 · TN 29,124 · FN 610** |

The **validation → test degradation is the result to read first.**

| | Validation | Test | Δ |
| --- | ---: | ---: | ---: |
| ROC AUC | 0.99877 | 0.99735 | −0.00142 |
| FPR | 0.01615 | 0.02768 | **+0.01153 (1.71×)** |
| FNR | 0.01405 | 0.02033 | +0.00628 (1.45×) |
| MCC | 0.96980 | 0.95202 | −0.01778 |

This gap is the signature of a **correct** protocol. The test weeks are 12 weeks
*later in time* than the training weeks, so both error rates rising is the
expected forward-in-time cost, and the false-positive rate rising 1.71× matters
more in practice than the headline AUC — every extra FP is a legitimate file
quarantined. A contaminated run reports a much smaller gap, because it selected
on the rows it then reports.

### Challenge set (n = 6,315, all malicious)

| Metric | Value |
| --- | ---: |
| **FNR** | **0.08456** |
| Recall | 0.91544 |
| F1 | 0.95585 |
| Precision | 1.0 *(by construction — no negatives)* |
| ROC AUC | `nan` *(undefined, single class)* |
| MCC | `nan` *(undefined, TN = 0)* |
| Confusion matrix | TP 5,781 · FN 534 · FP 0 · TN 0 |

**This is the most important number in the run.**

Test FNR is 0.02033. Challenge FNR is 0.08456 — **4.2× worse**. The model misses
**534 of 6,315** samples that ~70 antivirus products had already failed to flag,
while its miss rate on ordinary test malware is 610 in 59,953.

Read plainly: the model is close to state of the art on the population AV
engines label, and materially behind it on the population AV engines *don't*.
That is the honest characterisation of a detector trained on AV-derived labels.
It is the single strongest argument in this report against activating anything
without a decision about what the operating point should be when the input is
adversarial.

## 5. Artifact and provenance

| | |
| --- | --- |
| Path | `experiments/exp-001-dotnet-pe/exp-001-dotnet-pe.joblib` |
| **SHA-256** | **`06ec5c819d786ca994d9d73fcc8186085f63a28ae1a2c556a65e9bf5c86306f7`** |
| `production_model_dir_written` | **false** |
| `model_activated` | **false** |
| Control artifact SHA-256 | `23e26162361c375186c791fc969f91457912d2708b41d470432abd852d2be749` |

Written: `metrics.json`, `provenance.json`, `feature_set_comparison.json`, the
`.joblib` artifact. **The production model directory was not written and no
model was activated.**

## 6. Controlled comparison against the v1.0.0 contract

The question the comparison answers is *not* "is 0.99735 good?" — nothing here
establishes that. It is: **did the 142 new features buy anything?** That requires
holding everything else fixed.

**Design.** Same corpus, same de-duplicated rows, **same split fingerprint**
(`9a415e762b2e4a96cf381d385963aa00`), same seed, same candidate grid, same
threshold procedure, same `lightgbm_default` winner — with the feature set
restricted to v1.0.0's 231 names.

Both models scored on the **identical 59,953 test rows**, so the comparison is
**paired**.

| | v1.1.0 (373) | v1.0.0 (231) | Δ |
| --- | ---: | ---: | ---: |
| Schema id | `b8ea3cc711f85c2b` | `9e8169dd826762ec` | |
| ROC AUC | 0.99735 | 0.99704 | **+0.000310** |
| MCC | 0.95202 | 0.94973 | **+0.002290** |
| F1 | 0.97610 | 0.97492 | +0.001190 |
| Precision | 0.97257 | 0.97354 | −0.000975 |
| Recall | 0.97967 | 0.97630 | **+0.003367** |
| **FNR** | **0.02033** | **0.02370** | **−0.003367 (−14.2 % rel.)** |
| FPR | 0.02768 | 0.02657 | +0.001102 (+4.1 % rel.) |

### 6.1 Is the difference real?

Two **paired** tests on identical rows, because at n=59,953 the unpaired AUC
standard error is ~0.0006 and the observed difference is 0.00031 — half of it.

| Test | p | 95 % CI on ΔAUC |
| --- | ---: | --- |
| **DeLong** (Sun & Xu covariance) | **1.13e-07** | [0.000196, 0.000425] |
| **Paired bootstrap** (2000 resamples, seed 0) | 0.0004998 | [0.000197, 0.000431] |

Both put the interval **entirely above zero**, and they agree. The bootstrap
p-value is the minimum attainable with 2000 resamples (1/2000 = 0.0005), so it
is bounded by resample count rather than by the data.

The improvement is **statistically significant and practically small**. AUC moves
0.03 %; MCC moves 0.24 %.

### 6.2 What actually improved

**FNR fell 14.2 % relative (0.02370 → 0.02033) while FPR rose 4.1 % relative.**
In deployment terms that is the better direction: a missed detection is a
compromised machine, a false positive is a support ticket. But it is a trade, not
a free gain, and a deployment with a different benign/malicious base rate should
not assume this operating point transfers.

Mechanistically this is what the repairs predict. v1.0.0's `timestamp` was
identically `0.0` for every sample in its training data — the model could not
have learned anything from it. v1.1.0 reads the real COFF timestamp, and it is
now the **highest-importance feature in the model** (0.02847 gain share, rank 1
of 373). `vc_0_size` / `vc_1_size` and the entire optional-header block were
likewise dead and are now live. `timestamp` is also the group's most
forward-in-time-discriminating value on a temporally current corpus, which is
precisely why it pays off on the later-in-time test weeks.

### 6.3 Statistically comparable?

**Yes, and the comparison is as controlled as this dataset allows.**

| Controlled | Value |
| --- | --- |
| Corpus | identical (`sha256:ac6b33b3…`) |
| Rows | identical, de-duplicated |
| Split | identical — fingerprint `9a415e762b2e4a96cf381d385963aa00` on both |
| Evaluation rows | identical 59,953, paired |
| Seed | 20261003 on both |
| Candidate grid | identical |
| Winner | `lightgbm_default` on both |
| Threshold procedure | Youden's J on validation on both |
| Test reads | one per model |

Stated limitations of that claim:

- **Both models are evaluated on one forward-in-time shift** (train weeks 1–52 →
  test weeks 53–64). The ΔAUC measured here is specific to that shift.
- **Both carry the same AV-label bias**, so a shared blind spot does not show up
  as a difference. The challenge-set FNR gap (§4) is a shared limitation that
  this comparison cannot detect.
- **Single seed, single split** — no seed-averaged metric.
- **The v1.0.0 arm is a reimplementation of v1.0.0's contract, not its shipped
  `xgboost_v1.0` model.** It does not have a `provenance.json`, was not
  hyperparameter-selected, and shares none of the training history of the
  deployed artifact. It answers "what would v1.0.0's *features* score under
  *this* protocol", not "how does the deployed model compare".

### 6.4 Why no winner is declared

**No model was activated and none should be, on this evidence.**

1. **The margin is significant but small.** ΔAUC +0.00031, ΔMCC +0.00229. Real,
   paired, CI above zero — and worth having, but not worth activating a new
   contract on its own.
2. **The deployed `xgboost_v1.0` was never measured here.** The v1.0.0 arm shares
   none of its provenance. Its production performance is unmeasured against this
   corpus, so "v1.1.0 beats production" is not a claim this experiment supports.
3. **Scope is .NET only.** 8.2 GB of Win64 is unused. Activating a PE model
   trained exclusively on .NET would silently misroute Win32/Win64 uploads to a
   model that has never seen them.
4. **The challenge FNR of 0.08456 is unresolved**, and it is the number that
   matters most for a security product.
5. **The artifact is not bit-reproducible** even at fixed seed
   (`TRAINING_PROTOCOL.md` §10), so activation would pin a model whose weights
   cannot be regenerated — only re-derived.

### 6.5 What would justify activation

In order:

1. A **Win64 or full-PE run** so the contract is not .NET-only, and the deployed
   model is measured under the same protocol so there is a real incumbent to beat.
2. A decision about the **operating point under adversarial input**, given
   FNR 0.08456.
3. **Seed-averaged metrics** over ≥3 seeds so the top-2 candidate gap
   (0.00007 AUC) is resolved rather than coin-flipped.
4. Reproduction of the artifact digest, or an explicit acceptance that it is
   non-deterministic.

## 7. Production model status

**Unchanged. Not touched by this run.**

Verified by digest after the run:

| File | SHA-256 |
| --- | --- |
| `models/xgboost_v1.0.joblib` | `a763c06f3bc03798d6916c335422baa17e650c7a3889a110cf706e7fc58c7ab8` |
| `models/lightgbm_v1.0.joblib` | `71cea658cb6f875882965f107915a1be33e2d88c6aaeccdb636f75a091ded5fe` |
| `models/random_forest_v1.0.joblib` | `9925e613ed71f1e01e8462af0d953597afaf3410d9034e0f0d1cee28e0d19ebd` |

All three match their pre-milestone digests. The active model remains
`xgboost_v1.0` on schema `1.0.0` (`9e8169dd826762ec`, 231 features).

`UNIVERSAL_SCHEMA.schema_version` is still `1.0.0` and still hashes to
`9e8169dd826762ec` — verified directly, because bumping it in place would have
stopped the active model from resolving to a contract (§6 of
`CORE_FEATURE_ENGINEERING.md` is why it was added alongside instead).

The full ML suite — **290 passed, 1 xfailed** — includes
`test_the_shipped_production_model_still_loads_and_scores`, which loads the real
`models/xgboost_v1.0.joblib`, asserts its recorded names are the 231 universal
ones and its `target_analyzer` is `"universal"`, and scores a real prediction
through `MLEngine`. If the new contract had taken the inference path down, that
test fails.

## 8. Remaining limitations

Ordered by how much they should change a decision.

1. **`.NET` only.** 326,268 samples of managed-code PE. Nothing measured on
   Win32, Win64, APK or PDF. This is not a PE detector; it is a .NET detector.
2. **Challenge FNR 0.08456 — 4.2× the test FNR.** 534 evasive samples missed.
   This is the sharpest available evidence that the model is well behind the AV
   labelling process on exactly the samples that matter.
3. **Inherited bias from AV-derived labels.** EMBER's malicious labels come from
   AV verdicts, so the ceiling is the AV consensus's ceiling, and the label set is
   biased toward what AV detects.
4. **Five repaired columns are confounded in one comparison.** `timestamp`,
   `vc_0/vc_1_size`, `size_of_headers`, `size_of_image` are repaired *and* the
   schema is extended at the same time, so ΔAUC = 0.00031 cannot be attributed to
   the 142 new features versus the 5 repairs. Given `timestamp` is rank 1, the
   repairs plausibly account for most of it. Separating them needs a third arm:
   231 names with the repairs applied.
5. **Single seed, single split, single forward-in-time shift.** No seed-averaged
   metric; the top-2 candidate gap of 0.00007 AUC is unresolved.
6. **The artifact is not bit-reproducible at fixed seed** (§5).
7. **Validation is not forward-in-time.** Carved from the train weeks, so it does
   not exercise the shift the test set does. Deliberate — `TRAINING_PROTOCOL.md`
   §3 — but it means hyperparameters were chosen under a milder shift.
8. **No calibration and no cross-validation.** Raw probabilities are uncalibrated;
   the threshold assumes only that they are *ordered*. Variance across splits is
   not estimated.
9. **Gain share is not attribution.** The importance table in
   `CORE_FEATURE_ENGINEERING.md` §7 is a split-count-weighted measure biased
   toward finely-splittable continuous columns. It is not an ablation.
10. **The adapter fetch is not pinned.** 5.32 GB re-downloaded on a fresh
    checkout, ~10–30 min depending on bandwidth. The dataset digest
    (`ac6b33b3…`) detects drift but does not prevent it.
11. **The 5-candidate grid was not tuned.** Tuning it on validation and then
    reporting test would be the same defect one level up, so it was left alone.
    The cost is that the grid may not contain the best model.

## 9. See also

- `CORE_DATASET_EXPANSION.md` — corpus selection, audit, leakage traps
- `CORE_FEATURE_ENGINEERING.md` — the 373-feature contract, the 5 defects repaired
- `TRAINING_PROTOCOL.md` — splitting, test isolation, thresholds, DeLong fix