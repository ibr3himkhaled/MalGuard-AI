# PE Subtype Rollout — Win64 and .NET

**Milestone:** CORE M12.7 (PE Sprint 7) **Date:** 2026-10-05
**Subject:** two new validated PE subtype models, routed, rendered, and left inactive.

**Status: both candidates trained, evaluated, registered, routed and rendered.
Neither is activated. `models/` is unchanged.**

| | |
|---|---|
| Models added | `win64_candidate` v0.1.0, `dotnet_candidate` v0.1.0 |
| Downloaded | **nothing** |
| Product code changed | **nothing** |
| New UI, endpoint or template | **none** |
| Activation | **none.** `is_active: false`, `auto_activate: false`, `eligible: false`, both |
| Detailed reports | [`WIN64_MODEL_REPORT.md`](WIN64_MODEL_REPORT.md), [`DOTNET_MODEL_REPORT.md`](DOTNET_MODEL_REPORT.md) |

---

## 1. What M12.6 left, and what is now true

M12.6 made the PE subtype gap honest and measurable. It did not close it. On the morning of this
sprint, 50,751 distinct non-Win32 samples were refused with a sentence that said acquiring
training data would help.

| Capability | M12.6 | M12.7 |
|---|---|---|
| APK / PDF classification | available (`xgboost v1.0`) | **unchanged** |
| Win32 PE classification | available, experimental | **unchanged** (`win32_candidate v0.1.0`) |
| Win64 PE classification | **refused, honestly** | **available, experimental** (`win64_candidate v0.1.0`) |
| .NET PE classification | **refused, honestly** | **available, experimental** (`dotnet_candidate v0.1.0`) |
| PE subtype undeterminable | inconclusive | **unchanged** |
| Non-PE formats | refused | **unchanged** |
| Universal coverage claim | not made anywhere | **not made anywhere** |

Every PE subtype that can be **identified** and has ≥1,000 distinct training samples now has a
model that has actually seen that subtype in training. That is the whole claim. `unknown` is the
fourth member of the enum and is deliberately not in it: a row whose subtype could not be
determined is a row whose population is unknown, and it is excluded from training and refused at
inference rather than filed under the nearest bucket.

---

## 2. §2 — Dataset selection: nothing was downloaded

The brief asked for an existing local corpus and ruled out speculative multi-GB downloads. **No
download happened.** Both corpora were already on disk from M12.2.

| | Win64 | .NET |
|---|---|---|
| Source | `joyce8/EMBER2024`, `Win64_train` + `Win64_test` | `joyce8/EMBER2024`, `Dot_Net_train` + `Dot_Net_test` |
| Licence | Apache-2.0, read from the Hub card | same |
| Raw size (the files used) | 31.24 GiB | 5.16 GiB |
| Extraction cost | **0** | **0** |
| Cache | `e412ee4ac6809f43`, schema 1.2.0, 9.19 GiB, 1,926,315 × 373 `float64` | **the same cache** |

The brief's §2 record — source, version, licence, size, labels, subtype coverage, temporal
information, compatibility, extraction cost — is tabulated per subtype in §2 of each model
report. Both corpora are weekly with per-row `week_id`; 64 distinct weeks span 2023-09-24 to
2024-12-08; labels are `0`/`1` with **zero label-conflict groups** across 966,261 distinct
samples.

**One cache, two candidates.** Both were trained from the same extracted memmap. The trainer
narrows it by detected subtype and hands the narrowed row set to the unchanged M12.1 protocol.
Splitting first and filtering later would have been faster and would have been wrong: it would
have let whichever copy of a 2×-duplicated sample fell inside the requested subtype survive,
making the training rows depend on the request.

---

## 3. §3/§4 — The finding that decides which rows these models saw

**`EMBER2024`'s filename token is not the same thing as the PE metadata inside the file.**

`PreparedCorpus.subtypes` is derived from the file name. Filtering on it would have trained
`win64_candidate` on **14,640 .NET assemblies** and called them Win64 — 1.1 % of its training
rows, silently folded into a corpus whose capability record would then be a statement about the
wrong population.

| Filename token | Rows | detected `win64` | detected `dotnet` | detected `win32` | detected `unknown` |
|---|---:|---:|---:|---:|---:|
| `win64` | 1,280,000 | 1,265,210 | **14,640** | 0 | 150 |
| `dotnet` | 640,000 | 0 | 639,978 | **14** | **8** |
| *(none — challenge)* | 6,315 | 814 | 842 | 3,212 | 1,447 |

**19,680 rows (1.02 %) disagree with the token their file name gave them.**

`scripts/ml/train_subtype_candidate.py` therefore replaces the filename column with subtypes
detected from the cached feature vectors by **the production `detect_pe_subtype`** — the same
function the inference gate calls. There is no second subtype rule to drift, and a test asserts
the two agree on a matrix that includes CLR-over-machine precedence and an unrecognised machine
code.

`unknown` rows are excluded, not assigned to the nearest bucket. A row whose subtype could not
be determined is a row whose population is unknown.

### Rows excluded from each run

| Detected subtype | Excluded from the Win64 run | Excluded from the .NET run |
|---|---:|---:|
| `win64` | — (633,419 retained) | 633,419 |
| `dotnet` | 328,097 | — (328,097 retained) |
| `win32` | 3,219 | 3,219 |
| `unknown` | 1,526 | 1,526 |
| **total excluded** | 332,842 (**34.45 %**) | 638,164 (**66.04 %**) |

The totals are complements of the same 966,261 distinct samples, which is the check that the
filter is a partition and not two independent samplings.

### Validation

| Check | Result |
|---|---|
| Label conflicts | **0** |
| Invalid rows / rows missing an identity | **0 / 0** |
| Cross-split identity overlap | **0** |
| Train entirely before test | **yes** — train ≤ week 739088, test strictly later |
| Class balance | Win64 49.73 % benign, .NET 50.25 % benign |
| Existing test/challenge sets contaminated | **no** — cache narrowed in memory, never written back; test never repartitioned |

---

## 4. §5 — Two separate models, because the evidence differs

There is no universal PE model here, and the reason is visible in the feature importances.

| | `win64_candidate` | `dotnet_candidate` |
|---|---|---|
| Family | LightGBM `lightgbm_default` | LightGBM `lightgbm_default` |
| Hyperparameters | `n_estimators=400`, `num_leaves=63`, `learning_rate=0.1` | same |
| Threshold | 0.4438249267177033 (`youden_j`, validation) | 0.5638518014236128 (`youden_j`, validation) |
| Distinct training samples | 513,107 | 266,819 |
| Split | 433,517 / 79,590 / 119,498 / 814 | 226,441 / 40,378 / 60,436 / 842 |
| Schema | `4e90a866324b0758`, 1.2.0, 373 features | same |
| Seed | 20261004 | 20261004 |
| Split fingerprint | `d03d543f8480aac793449521dd95f045` | `0b128fd3a1d870118f1f1a97599f5f46` |
| Dataset digest | `9f6a4a947c34bcbc…` | `4aae88c3821fdd69…` |
| Training artifact SHA-256 | `1b5802c605488521…` | `13050dd7155a80a8…` |
| Registered artifact SHA-256 | `88a90dfef5b98d69…` | `691e686b0790b067…` |

**The thresholds differ by 0.12 for a reason.** `youden_j` balances the error rate, not the
population; the two subtypes have different class balance, different corpus size and different
signal structure, so the same objective lands in a different place on each. A single threshold
shared across subtypes would have been a coverage claim dressed as a convenience.

**The models read different parts of the contract.** For Win64, importance is spread across data
directories (0.125), inherited scalars (0.124), byte histogram (0.123) and section geometry
(0.083). For .NET, **45 % sits in `byte_histogram` (0.302) and `string_keywords` (0.149)** — a
managed binary expresses its behaviour as strings resolved at runtime, four keyword features
(`str_process`, `str_system`, `str_file`, `str_service`) are individually in the top ten, and
`import_api_categories` is worth **187×** more to the Win64 model than the .NET one
(0.0377 against 0.0002).

One model over both would have averaged two genuinely different populations and been measurably
worse at both. Two models cost 2.7 MB each and are the honest answer.

### Sidecar completeness

Each sidecar carries, and `ModelCapability.from_sidecar` reads back and verifies:

`target_analyzer: "pe"` · `trained_subtypes: ["win64"]` / `["dotnet"]` ·
`supported_pe_subtypes` identical · state **`validated`** · `dataset_name` ·
`provenance.dataset` (the dataset digest) · `provenance.random_seed` ·
`provenance.split_fingerprint` · `provenance.schema_id` /
`contract_schema_id` / `feature_contract_id` · `provenance.threshold` and
`threshold_objective` · `provenance.training_datasets` · `provenance.artifact_sha256` ·
`provenance.evaluation_evidence` · `metrics.validation` · `metrics.test` ·
`metrics.test_confusion_matrix` · `metrics.challenge` · `metrics.scope` ·
`provenance.coverage_measured_subtypes` with the note that those subtypes are **NOT** claimed.

Verification results, through the production reader:

| Check | `win64_candidate` | `dotnet_candidate` |
|---|---|---|
| `trained_subtypes` | `("win64",)` | `("dotnet",)` |
| `supported_subtypes_state` | `VALIDATED` | `VALIDATED` |
| `can_score` its own subtype | `True` | `True` |
| `can_score` the other two | `False`, `False` | `False`, `False` |
| `unevaluated_claims()` | `()` | `()` |
| `is_active` | `False` | `False` |
| `is_experimental` | `True` | `True` |

---

## 5. §6 — Evaluation

Every number below was produced by `scripts/ml/subtype_candidate_evaluation.py` against the
frozen artifacts, at the thresholds those artifacts carry, with **no re-selection of anything**.

### (A) Own-subtype test set

| | `win64_candidate` | `dotnet_candidate` |
|---|---:|---:|
| n | 119,498 | 60,436 |
| ROC AUC | 0.99827 | 0.99722 |
| MCC | +0.96564 | +0.95261 |
| F1 | 0.98280 | 0.97635 |
| Precision | 0.98366 | 0.97619 |
| Recall | 0.98193 | 0.97652 |
| FPR | 0.01629 | 0.02391 |
| FNR | 0.01807 | 0.02348 |
| Confusion matrix `[[tp,fn],[fp,tn]]` | `[[58642, 1079],[974, 58803]]` | `[[29565, 711],[721, 29439]]` |

Validation, for the gap: Win64 AUC 0.99836 → test 0.99827 (**−0.00009**); .NET AUC 0.99713 →
test 0.99722 (**+0.00009**). Neither model improved materially on the split its threshold was
chosen on, which is what the selection ledger is supposed to guarantee. `test_access_count = 1`
for both.

### (B) PE challenge subset — evaluation only, never used for selection

The challenge set is 6,315 rows, all malicious, spanning 64 weeks. Detected subtype counts:
`win32` 3,212, `unknown` 1,447, `dotnet` 842, `win64` 814.

| | n | Detected | Missed | Recall | FNR | Precision |
|---|---:|---:|---:|---:|---:|---:|
| `win64_candidate` on Win64 rows | 814 | 462 | 352 | 0.56757 | **0.43243** | 1.00000 |
| `dotnet_candidate` on .NET rows | 842 | 724 | 118 | 0.85986 | **0.14014** | 1.00000 |
| `win32_candidate` on Win32 rows *(M12.5)* | 3,212 | 2,141 | 1,071 | 0.66656 | **0.33344** | 1.00000 |

ROC AUC and MCC are `nan` on all three — there are no negatives, so the balanced metrics are
undefined and precision is 1.0 by construction. `nan` is reported with a reason, never as `0`.

**These three numbers must travel together.** A reader who saw only the test tables would conclude
MalGuard misses roughly 2 % of the files it is shown. On AV-evasive samples — the files ~70
engines did not flag — each model misses between **14 % and 43 %**. MalGuard is not a signature
and not an AV replacement, and these are the rows where that is measurable.

### (C) Cross-subtype — evaluation only, never training coverage

| Model | Other subtype's test rows | ROC AUC | MCC | F1 | FPR | FNR |
|---|---:|---:|---:|---:|---:|---:|
| `win64_candidate` on .NET | 60,436 | 0.93450 | +0.72282 | — | 0.09227 | 0.18814 |
| `dotnet_candidate` on Win64 | 119,498 | 0.97028 | +0.82823 | 0.91583 | **0.11610** | 0.05710 |
| `win64_candidate` on Win32 | 3 | — | — | — | — | 0.33333 |
| `dotnet_candidate` on Win32 | 3 | — | — | 0.0 | — | 1.0 |

**These rows were not in either model's training set, and neither sidecar claims them.** The
numbers are published so the boundary is visible rather than assumed.

The AUCs are high — 0.93 and 0.97 — and they are **not** evidence of cross-subtype capability.
They measure feature overlap between populations that share a corpus and an architecture family.
The FPRs are the informative column: at a threshold tuned for Win64, the .NET model produces a
false positive on **11.6 %** of Win64 rows; at a threshold tuned for .NET, the Win64 model
produces one on 9.2 % of .NET rows. The score means something materially different off-subtype,
which is exactly why the router refuses rather than ranks.

The n=3 Win32 rows are reported only for completeness. Three rows support no claim.

---

## 6. §7 — Each candidate against the active model, identical samples

The incumbent is `xgboost v1.0` — `is_active: true`, `target_analyzer: "universal"`, 231
features, SHA-256 `a763c06f3bc03798…`.

**Two facts, stated before every comparison in this section.**

1. **The incumbent's sidecar records no threshold.** 0.5 is *assumed*, and every incumbent row
   below is tagged `ASSUMED`. Comparing error rates across two thresholds when one of them was
   never chosen is a comparison of two decisions, not two models.
2. **The incumbent declares `target_analyzer: "universal"` and its own provenance says its
   per-format reproduction covers `pdf` and `apk` only.** It has never been measured on PE. Every
   PE number below is a **new measurement of a model outside its validated scope**, not a
   retrieval of a previously published figure.

Row alignment is **proven**, not asserted from a split fingerprint. Both models scored a set of
rows whose identities were reduced to one digest each; the digests match within every
population.

| Population | n | Identity digest (both models) |
|---|---:|---|
| Win64 test | 119,498 | `ade36941da2fb6ca…` |
| Win64 challenge | 814 | `c0c18c6a822a4c47…` |
| .NET test | 60,436 | `a2c1f34e7a7d0fdf…` |
| .NET challenge | 842 | `ef1e8ba0ed0272ff…` |
| Win32 test *(M12.5)* | 346,553 | `ae2c7ba1afee5d9c…` |

### Test sets, each model at its own threshold

| Subtype | Model | ROC AUC | MCC | F1 | FPR | FNR |
|---|---|---:|---:|---:|---:|---:|
| Win64 | `win64_candidate` | 0.99827 | **+0.96564** | 0.98280 | 0.01629 | **0.01807** |
| Win64 | `xgboost v1.0` *(assumed 0.5)* | 0.99680 | +0.87085 | 0.92651 | **0.00132** | 0.13578 |
| Win64 | **Δ** | +0.00147 | **+0.09479** | +0.05629 | **+0.01497** | **−0.11771** |
| .NET | `dotnet_candidate` | 0.99722 | **+0.95261** | 0.97635 | 0.02391 | **0.02348** |
| .NET | `xgboost v1.0` *(assumed 0.5)* | 0.99089 | +0.70668 | 0.80347 | **0.00507** | 0.32511 |
| .NET | **Δ** | +0.00633 | **+0.24593** | +0.17289 | **+0.01883** | **−0.30163** |
| Win32 | `win32_candidate` *(M12.5)* | 0.99738 | +0.95105 | 0.97548 | 0.01593 | 0.032997 |
| Win32 | `xgboost v1.0` *(M12.5)* | 0.99555 | +0.84919 | 0.91348 | **0.00301** | 0.15678 |

### Challenge subsets, each model at its own threshold

| Subtype | Candidate FNR | Incumbent FNR | Δ FNR |
|---|---:|---:|---:|
| Win64 | **0.43243** | 0.88943 | **−0.45700** |
| .NET | **0.14014** | 0.36105 | **−0.22091** |
| Win32 *(M12.5)* | **0.33344** | not measured | — |

The Win32 row has no incumbent figure because M12.5 did not run one on the challenge set — its
incumbent comparison was scoped to the test split. The 0.51892 figure that appears in
[`WIN32_MODEL_REPORT.md`](WIN32_MODEL_REPORT.md) is the **candidate's own** unfiltered challenge
FNR over all 6,315 rows, not a comparison against the incumbent, and it is not reproduced here as
one. Reporting it in a comparison column would have been a fabricated matchup.

### What this table does and does not say

**It does not say a candidate is better.** It says all three trade false positives for false
negatives against the incumbent, in the same direction and by different amounts.

| Subtype | FPR cost | FNR benefit | FPR ratio | FNR ratio |
|---|---:|---:|---:|---:|
| Win64 | +0.01497 | −0.11771 | **12.3×** | **6.6×** |
| .NET | +0.01883 | −0.30163 | **4.7×** | **13.8×** |
| Win32 *(M12.5)* | +0.01292 | −0.12378 | 5.3× | 4.8× |

The Win32 FPR/FNR deltas are candidate 0.01593 − incumbent 0.00301 = **+0.01292**, and 0.03300 −
0.15678 = **−0.12378**.

The incumbent's FPR of 0.00132–0.00507 across the three subtypes is a genuine operational
advantage: on the Win64 test set it raises 537 false alarms where `win64_candidate` raises 974.
For a triage queue that reads more files than it can read, that matters. So does the candidate's
FNR: the incumbent misses 13.6 % of Win64 test malware and **88.9 % of Win64 evasive malware**,
where the candidate misses 1.8 % and 43.2 %.

Which of those two numbers should win is a decision about the operator, not about the model. It
has not been made, and **this document declares no winner** for any subtype. Higher AUC alone
would not have been sufficient grounds even if the margin had been larger — the AUC deltas here
are 0.001 to 0.006, and MCC, FPR, FNR and challenge robustness are what separate these models.

A matched-FPR comparison has not been run for any of the three.

---

## 7. §8 — Routing

One router, `malguard/ml/routing.py::route`, verified end-to-end through `InferenceService.route`
with **zero product code changed**.

| Input | Detected | Outcome | Model served |
|---|---|---|---|
| `machine=34404`, `dd_15_size=0` | `win64` | `predict` | `win64_candidate v0.1.0` |
| `machine=332`, `dd_15_size=0` | `win32` | `predict` | `win32_candidate v0.1.0` |
| `machine=34404`, `dd_15_size=72` | `dotnet` | `predict` | `dotnet_candidate v0.1.0` |
| `machine=99999`, `dd_15_size=0` | `unknown` | `inconclusive_subtype` | none |
| `machine=34404`, **no `dd_15_size` key** | `unknown` | `inconclusive_subtype` | none |
| any APK / PDF | — | `predict` | `xgboost v1.0` |
| `machine=34404`, only a `universal`-contract model registered | `win64` | `no_capability` | none |
| a .NET upload with no .NET candidate registered | `dotnet` | `unsupported_subtype` | none |

The refusal for an undetermined subtype reads:

> the PE subtype could not be determined from the extracted features, so no model can be shown
> to cover this file: … returning an ML score here would present an unmeasured extrapolation as
> a validated prediction

Three properties this table is built on, each with a test:

- **A missing CLR key is not a negative CLR signal.** The engine zero-fills optional features
  before vectorising, so "no `dd_15_size` key" and "no CLR header" would otherwise be
  indistinguishable — and an AnyCPU .NET assembly would be filed as Win64 and scored by the wrong
  model. The detector returns `unknown` when a required signal is *absent*, and only concludes
  "not .NET" when the signal is *present and negative*.
- **`inconclusive_subtype` and `unsupported_subtype` stay distinct.** The first means "read the
  file again"; the second means "acquire training data". Collapsing them would send an operator
  to look for a model that does not exist.
- **Selection is order-independent.** Capability gate → deployment → evaluated evidence →
  production before experimental → highest semantic version → model name. Never by metric,
  filename or directory order. Verified by reversing the candidate list.

Discovery accepts 6 models and rejects 3 — `pe_opt`, `pe_partial`, `pe_unit`, the byte-scale PE
stubs left by earlier sprints, each refused with `invalid-capability-declaration` rather than
silently entering the routing path.

### Activation stays behind explicit registry state

Both registry records carry, and both are verified to carry:

```json
"is_active": false,
"provenance": {
  "experimental": true,
  "activation": {
    "eligible": false,
    "is_active": false,
    "auto_activate": false,
    "reason": "Sprint 7 records and measures the candidate; it does not promote it. Activation is a separate decision with its own authority, its own threshold policy and its own rollback plan, and the brief withholds it here."
  }
}
```

`is_active: false` alone reads like an oversight. The `activation` block is carried into the
registry copy — not only into the stamped sidecar in the run directory — so a reader of the
registry, which is what discovery and the audit entry point read, sees the decision and its
justification together.

There is no key anywhere in either record that a deploy step could read as consent: no `active`,
no `promote`, no `ready`, no `staged`. Routing *to* a candidate is selection, not activation, and
the two are not the same decision.

---

## 8. §9 — The UI needed no change

There is no per-subtype template, no new endpoint, no branch in a renderer. The dashboard and the
PDF both read `malguard.ml.capability_view.capability_view`, which reads the capability registry.

| Field | `win32_candidate` | `win64_candidate` | `dotnet_candidate` |
|---|---|---|---|
| Model / version | `win32_candidate` 0.1.0 | `win64_candidate` 0.1.0 | `dotnet_candidate` 0.1.0 |
| Feature contract | `single-format PE contract` | same | same |
| Deployment status | `experimental - not production-active` | same | same |
| Experimental | `true` | `true` | `true` |
| Trained on | `PE` / `Win32` | `PE` / `Win64` | `PE` / `.NET` |
| Evaluated on | `Win32` | `Win64` | `.NET` |
| Supported for inference | `PE` / `Win32` | `PE` / `Win64` | `PE` / `.NET` |
| Coverage scope | measured on PE subtypes win32 only | …win64 only | …dotnet only |
| Artifact state / digest prefix | `verified` / `07e4d024b71a` | `verified` / `88a90dfef5b9` | `verified` / `691e686b0790` |

The report's three-axis table renders the subtype three times, because **trained on**, **evaluated
on** and **supported for inference** are three different questions with three different answers.
A model can be trained on a subtype and not measured on it; a model can be measured on a subtype
and still not serve it. M12.5's Win32 record already separated them; these two do the same.

Two guards run over every generated claim for all three models: `assert_no_paths` and
`assert_no_universal_claims`. All six pass. No filesystem path and no coverage word reaches
either surface. The label is `Win64` and `.NET`, not `win64` and `dotnet` — the refusal sentence
is read by an operator, not a parser.

`evaluated_formats` reads `none recorded`. That is honest: the corpus stores one format, so no
*per-format* measurement was reproduced, and `coverage_scope` names subtypes instead.

---

## 9. §11 — Definition of done, per subtype

| | Win64 | .NET |
|---|---|---|
| Data exists, locally, no download | ✅ 31.24 GiB, 64 files | ✅ 5.16 GiB, 64 files, same cache |
| Labels validated, no conflicts | ✅ 0 groups | ✅ 0 groups |
| Duplicates removed, overlap measured | ✅ 966,261 distinct, cross-split overlap 0 | ✅ same |
| Subtype determined from PE metadata, not file name | ✅ 19,680 disagreements handled | ✅ |
| Reproducible split (temporal, fingerprinted) | ✅ `d03d543f8480aac7…` | ✅ `0b128fd3a1d87011…` |
| Trained | ✅ LightGBM, 513,107 distinct training samples | ✅ LightGBM, 266,819 |
| Selection on validation only | ✅ 5 candidates, 999 thresholds | ✅ same |
| Final test evaluated, once | ✅ n=119,498 | ✅ n=60,436 |
| Challenge evaluated, never tuned on | ✅ n=814, FNR 0.43243 | ✅ n=842, FNR 0.14014 |
| Cross-subtype measured, not claimed | ✅ AUC 0.93450 on .NET, refused | ✅ AUC 0.97028 on Win64, refused |
| Compared to the active model on identical rows | ✅ digest-proven | ✅ digest-proven |
| Sidecar complete and verified | ✅ | ✅ |
| Loads through normal inference | ✅ 373 importances, scores a real vector | ✅ |
| Routing correct | ✅ | ✅ |
| UI correct, no new UI | ✅ | ✅ |
| Production model unchanged | ✅ `xgboost_v1.0` still the only active model | ✅ |
| **Candidate explicitly inactive** | ✅ | ✅ |

**Both subtypes met the definition of done.** Neither was left half-finished for want of data, and
neither was activated.

---

## 10. What is deliberately not claimed

1. **Not a claim about PE.** Three subtype models is not PE coverage. `can_score()` returns
   `false` for every subtype a given candidate was not trained on.
2. **Not an antivirus.** The three candidates miss 43 %, 33 % and 14 % of the AV-evasive samples
   in their own subtypes.
3. **Not better than the production model.** A trade was measured on identical rows for all
   three subtypes. No winner is declared and a matched-FPR comparison has not been run.
4. **Not activated.** Two candidates sit in `experiments/` with `is_active: false`. Routing to them
   is selection, not promotion.
5. **Not train/serve parity-verified.** The M12.5 residual applies in full: `pefilewarnings` is
   version-dependent and its cost cannot be measured here, because the corpus stores feature
   vectors rather than the bytes that produced them. The substitute extractor **abstains** rather
   than guessing, so no file is scored on a fabricated vector — but parity is unverified, and that
   is part of why both models are experimental.
6. **Not reproduced independently.** The recorded metrics are the metrics of these artifacts as
   measured by this pipeline, once. The sidecar says so in its own `limitations`, and it is the
   only defect either record carries.
7. **Not calibrated claims.** ECE was measured for the Win32 candidate (0.01126 aggregate) and is
   not restated here; the new runs report discrimination and confusion metrics only.
8. **No follow-on infrastructure milestone.** This milestone stops here.

---

## 11. Records

| | |
|---|---|
| Win64 report | [`WIN64_MODEL_REPORT.md`](WIN64_MODEL_REPORT.md) |
| .NET report | [`DOTNET_MODEL_REPORT.md`](DOTNET_MODEL_REPORT.md) |
| Prior capability record | [`ML_CAPABILITY_AND_ROUTING.md`](ML_CAPABILITY_AND_ROUTING.md) |
| Prior Win32 report | [`WIN32_MODEL_REPORT.md`](WIN32_MODEL_REPORT.md) |
| Trainer | `scripts/ml/train_subtype_candidate.py` |
| Evaluator | `scripts/ml/subtype_candidate_evaluation.py` |
| Sidecar stamper | `scripts/ml/stamp_subtype_sidecar.py` |
| Registrar | `scripts/ml/register_subtype_candidate.py` |
| Run — Win64 | `experiments/exp-005-win64-model/` |
| Run — .NET | `experiments/exp-006-dotnet-model/` |
| Corpus evidence | `experiments/exp-002-pe-dotnet-win64/subtype-inventory.json` |
| Tests | `tests/unit/test_ml/test_subtype_candidates.py` |
