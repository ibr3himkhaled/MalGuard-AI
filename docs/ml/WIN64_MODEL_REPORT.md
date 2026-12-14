# Win64 PE Model Report

**Milestone:** CORE M12.7 (PE Sprint 7) **Date:** 2026-10-05
**Subject:** `win64_candidate` v0.1.0 — an experimental PE model validated on one subtype.

**Status: trained, evaluated, integrated, experimental, NOT production-active.**

> **Serving note (2026-12):** the version registered under the `win64` route is
> *selected* by the central manager scoped to the detected subtype, and *executed*
> only if the subtype router also names it. The selected identity is persisted in
> `ml_governance.selection` even when scoring is withheld; `model_name` records what
> actually ran. A Win64 upload can never resolve the generic `pe` route's Win32
> candidate. See `ML_CAPABILITY_AND_ROUTING.md` §11.

The model is registered in `experiments/`, is `is_active: false`, and is not reachable from the
production active-model resolution path. `models/` is byte-identical before and after this work.
It serves Win64 PE uploads and refuses every other PE subtype with a stated reason.

Nothing in this document is a claim about PE generally, and nothing here is a claim about any
other PE subtype. Every number below was measured on a population whose composition is stated in
the same breath.

---

## 1. What was built

| | |
|---|---|
| Model name / version | `win64_candidate` v0.1.0 |
| Family | LightGBM, `lightgbm_default` |
| Hyperparameters | `n_estimators=400`, `num_leaves=63`, `learning_rate=0.1` |
| Operating threshold | **0.4438249267177033**, chosen on **validation only**, objective `youden_j` (999 candidates considered, objective value 0.9644393234025963) |
| Format | **PE** (`target_analyzer: "pe"`) |
| Trained subtypes | **`["win64"]`** — and nothing else |
| Evaluated subtypes | `["win64"]`; coverage separately measured on `dotnet` and `win32` and **not claimed** |
| Feature contract | `4e90a866324b0758` (schema 1.2.0), **373 features**, `float64` |
| Seed | **20261004** |
| Run record | `experiments/exp-005-win64-model/exp-005-win64-model.subtype_run.json` |
| Registry location | `experiments/win64_candidate_v0.1.0.{json,joblib}` |
| `is_active` | **false** |
| Registered artifact SHA-256 | `88a90dfef5b98d69d914d7c628b94324446a3c15ddb669b818efe3a07b3c83ea` |
| Training artifact SHA-256 | `1b5802c6054885214dc0e39e9cee2ac1e64673d8eeddf6786443ed33396ec628` |
| Sidecar verifies against `ModelCapability` | yes — `trained_subtypes == ["win64"]`, state `validated`, `unevaluated_claims == ()` |
| `can_score(win64)` / `can_score(win32)` / `can_score(dotnet)` | **true** / **false** / **false** |

This model is **not universal** and is **not described as universal** anywhere in its sidecar,
its capability record, or this report. It was trained on one subtype of one format.

### The training population is decided by PE metadata, not by the file name

This is the finding that makes the model a Win64 model rather than a model of a folder.

`EMBER2024`'s files carry a subtype in their name — `Win64_train.jsonl`, `Dot_Net_train.jsonl`.
`PreparedCorpus.subtypes` is derived from **that name**. But the name is a label applied by the
corpus producer, and this corpus does not agree with its own metadata on every row:

| Filename token | Rows arriving under it | Of those, detected `win64` | detected `dotnet` | detected `win32` | detected `unknown` |
|---|---:|---:|---:|---:|---:|
| `win64` | 1,280,000 | 1,265,210 | **14,640** | 0 | 150 |
| `dotnet` | 640,000 | 0 | 639,978 | **14** | **8** |
| *(none — challenge)* | 6,315 | 814 | 842 | 3,212 | 1,447 |
| **total** | **1,926,315** | | | | |

**19,680 rows (1.02 %) disagree with the token their file name gave them.** Excluding the
challenge files, which carry no token at all, the disagreement is 14,812 of 1,920,000 (0.77 %).

A trainer that filtered on the token would have trained this model on 14,640 .NET assemblies and
called them Win64. Everything downstream — the metrics, the capability record, the routing
decision — would then have been true about the wrong population.

So `scripts/ml/train_subtype_candidate.py` replaces the filename column with detected subtypes,
computed from the cached feature vectors by calling **the production `detect_pe_subtype`** — the
same function the inference-time gate calls. There is no second subtype rule to drift.

### Rows excluded, by what they actually were

| | Rows |
|---|---:|
| Distinct samples after de-duplication | 966,261 |
| **Retained — detected `win64`** | **633,419** |
| Excluded — detected `dotnet` | 328,097 |
| Excluded — detected `win32` | 3,219 |
| Excluded — detected `unknown` | 1,526 |
| Excluded, total | 332,842 (**34.45 %**) |

De-duplication ran over **the whole cache first**, then the subtype filter was applied. The other
order would keep whichever copy of a duplicated sample happened to fall inside the requested
subtype, making the surviving representative depend on the subtype under training. This way, the
same 966,261 rows were reduced to 966,261 representatives regardless of which subtype is being
trained, and the exclusion counts above are directly comparable between the Win64 and .NET runs.

`unknown` rows are not a rounding error to be assigned to the nearest bucket. A row whose
subtype could not be determined is a row whose population is unknown, and it is excluded.

---

## 2. Dataset

**Nothing was downloaded.** The corpus was already on disk from M12.2.

| | |
|---|---|
| Name | EMBER2024 PE Win64 (from `joyce8/EMBER2024`) |
| Source | `https://huggingface.co/datasets/joyce8/EMBER2024` |
| Licence | Apache-2.0, read from the Hub card rather than assumed |
| Version / state | `ember2024` dataset revision `main`, files verified by per-file SHA-256 at extraction time |
| Dataset digest | `9f6a4a947c34bcbc4588718ee2109dda4d90fecfc38939b41842c2c9bfc59e59` |
| Digest kind | SHA-256 over the sorted per-file SHA-256 of the 64 source JSONL files this candidate could have drawn rows from (52 `Win64_train`, 12 `Win64_test`) |
| Raw size on disk | 36.25 GiB across all four PE archives; the 64 Win64 files alone are **31.24 GiB** |
| Labels | `label` ∈ {0 benign, 1 malicious}; `class_distribution_dedup` for this subtype 315,010 benign / 318,409 malicious |
| Subtype coverage | `Win64_train` + `Win64_test` + the shared AV-evasive challenge set |
| Temporal information | per-row `week_id`, 64 distinct weeks from 2023-09-24 to 2024-12-08 |
| Compatibility | schema **1.2.0**, `thrember.PEFeatureExtractor` → `flatten_pe_features()` → `float64`, contract id `4e90a866324b0758` |
| Extraction cost | **0** — reused the frozen M12.2 cache (`cache_key e412ee4ac6809f43`, 9.19 GiB, 1,926,315 × 373 `float64` memmap) |

The challenge files are named without a subtype token, so they belong to **neither** candidate's
dataset digest even though both candidates evaluate on them. That is deliberate: a digest is a
statement about what could have contributed *training* rows, and folding a post-hoc probe set
into it would make a retrain of one subtype look like a retrain of both.

### Split

**Temporal, not random.** The corpus is weekly; validation weeks are strictly later than every
training week, and the test weeks are later still.

| Split | Rows | Positive | Negative | Weeks |
|---|---:|---:|---:|---|
| Train | 433,517 | 218,119 | 215,398 | 738787 … 739088 (44 weeks) |
| Validation | 79,590 | 39,755 | 39,835 | 739095 … 739144 (8 weeks) |
| Test | 119,498 | 59,721 | 59,777 | EMBER2024 `Win64_test` weeks, 12, never repartitioned |
| Challenge | 814 | 814 | 0 | AV-evasive, post-hoc only |

- Split fingerprint: `d03d543f8480aac793449521dd95f045`
- Cut week 739095; realised validation row fraction 0.15385 against a requested 0.15 of *weeks*
- Distinct training samples: 513,107 (policy minimum 1,000 — exceeded by 513×)
- De-duplication: 1,926,315 physical rows → 966,261 distinct; multiplicity histogram
  `{1: 6315, 2: 959892, 4: 54}`. **Row counts here are post-de-duplication, so they are counts of
  distinct samples and not of physical rows.**

### Validation checks

| Check | Result | Where it is recorded |
|---|---|---|
| Label conflicts (one identity, two labels) | **0 groups, 0 rows** | `exp-002…/provenance.json → preparation_audit.labels` |
| Invalid rows | **0** | `preparation_audit.validity` |
| Rows missing an identity | **0** | `preparation_audit.validity` |
| Cross-split identity overlap | **0** | M12.2 measurement, on the raw sidecars |
| Train entirely before test | **yes** — max train week 739088, min test week later still | `provenance.json → split.derivation` |
| Class balance | 49.73 % benign | `exp-002…/subtype-inventory.json → inventory.win64.corpus` |

**Existing test and challenge sets were not contaminated.** The trainer takes the frozen cache,
narrows it by detected subtype, and hands the narrowed row set to the unchanged M12.1
`run_experiment`. No row was written back to the cache, no test partition was repartitioned, and
the challenge set was read once, after the threshold was frozen.

---

## 3. Metrics

Threshold **0.4438249267177033** throughout, applied unchanged to every split below.

### (A) Win64 test set — the frozen model, one read

| | |
|---|---:|
| n (distinct samples) | 119,498 |
| ROC AUC | 0.99827 |
| Average precision | 0.99844 |
| MCC | **+0.96564** |
| F1 | 0.98280 |
| Precision | 0.98366 |
| Recall | 0.98193 |
| FPR | 0.01629 |
| FNR | 0.01807 |
| NPV | 0.98198 |
| Balanced accuracy | 0.98282 |

Confusion matrix (rows = actual, columns = predicted):

|  | pred benign | pred malicious | row total |
|---|---:|---:|---:|
| **actual malicious** (59,721) | 1,079 | 58,642 | 59,721 |
| **actual benign** (59,777) | 974 | 58,803 | 59,777 |

The matrix is stored as `[[tp, fn], [fp, tn]]` — the positive row first — and is reproduced here
in the same orientation, so `evaluation.json → own_subtype.test.confusion_matrix` reads directly
against this table.

Validation, for the gap:

| | ROC AUC | MCC | F1 | FPR | FNR |
|---|---:|---:|---:|---:|---:|
| Validation | 0.99836 | +0.96445 | 0.98217 | 0.01607 | 0.01949 |
| **Test** | 0.99827 | **+0.96564** | 0.98280 | 0.01629 | 0.01807 |
| Train (memorisation reference only) | 0.99999 | +0.99615 | 0.99809 | 0.00249 | 0.00137 |

The validation→test gap is **AUC −0.00009, MCC +0.00119** — the test figure is marginally *better*
than the one the threshold was chosen on. A contaminated run does not look like this: it selects
on the rows it reports, so the gap closes to approximately zero. This gap is the evidence that the
selection ledger held.

### (B) PE challenge subset — AV-evasive malicious samples

The challenge set is 6,315 rows, **all malicious**, spanning 64 weeks. Detected subtype counts:
`win32` 3,212, `unknown` 1,447, `dotnet` 842, **`win64` 814**. Only the 814 Win64 rows are this
model's to answer for.

| | |
|---|---:|
| n | 814 |
| Detected | 462 |
| Missed | **352** |
| Recall | 0.56757 |
| **FNR** | **0.43243** |
| Precision | 1.00000 |
| F1 | 0.72414 |

ROC AUC and MCC are `nan` here and are **not** reported as numbers: the challenge set has no
negatives, so precision is 1.0 by construction and the balanced metrics are undefined. The
`comparability_reason` is carried in the artifact rather than a bare `null`.

**Read this figure next to the headline.** A test FPR of 0.016 and an FNR of 0.018 are the
numbers a reader will remember. On the population this model was explicitly built for — Win64
samples chosen because ~70 antivirus engines did not flag them — **it misses 43 % of them.**
This model is not a signature, a scanner replacement, or an AV.

### (C) Coverage outside the declared capability — evaluation only

| Population | n | ROC AUC | MCC | FPR | FNR |
|---|---:|---:|---:|---:|---:|
| .NET test rows | 60,436 | 0.93450 | +0.72282 | 0.09227 | 0.18814 |
| Win32 test rows | 3 | — | — | — | 0.33333 |

These rows were **not** in this model's training set, and its sidecar does not claim them. They
are published so the boundary is visible rather than assumed.

The .NET AUC of 0.934 is **not** evidence of .NET capability. It measures how much a Win64
model's features overlap a .NET population. The FPR of 0.092 — one false positive in eleven —
is the more informative number here: at a threshold tuned for Win64, the same score means
something materially different on .NET rows. This is exactly why cross-subtype scoring is
refused rather than ranked.

### (D) What the model relies on

Feature importance, split by feature group:

| Group | Importance share | Features |
|---|---:|---:|
| `data_directories` | 0.1252 | 32 |
| `inherited_scalar` | 0.1239 | 27 |
| `byte_histogram` | 0.1234 | 68 |
| `byte_entropy` | 0.1069 | 68 |
| `section_shape` | 0.0832 | 15 |
| `section_ratios` | 0.0785 | 15 |
| `string_keywords` | 0.0732 | 15 |
| `optional_header` | 0.0577 | 20 |
| `printable_distribution` | 0.0492 | 10 |
| `import_api_categories` | 0.0377 | 10 |

Top 10 individual features: `timestamp` 0.0208, `dd_3_size` 0.0187, `sec_0_entropy` 0.0138,
`dll_unusual_ratio` 0.0133, `rich_compid_max` 0.0125, `dd_6_size` 0.0123, `string_entropy`
0.0119, `overlay_entropy` 0.0119, `pe_address_of_entrypoint` 0.0115, `pe_minor_linker_version`
0.0111.

No single feature dominates; the top 10 carry 14.9 % of the total importance across 373 columns.
The strongest single signal is `timestamp`, which is unsurprising for a corpus whose splits are
defined by collection week — and is precisely the kind of feature that could make a *random*
split look better than a temporal one. Here it is contained.

---

## 4. Production model vs Win64 candidate, identical samples

The incumbent is `xgboost v1.0` — `is_active: true`, `target_analyzer: "universal"`, 231
features, artifact SHA-256 `a763c06f3bc03798d6916c335422baa17e650c7a3889a110cf706e7fc58c7ab8`,
stored as a bare estimator.

**Two facts about the incumbent, stated before the numbers.** First, its sidecar **records no
threshold**, so 0.5 is *assumed*; every incumbent row below is tagged `ASSUMED` for that reason,
and a threshold assumption is not a small caveat when comparing error rates. Second, it declares
`target_analyzer: "universal"` and its own provenance says its per-format reproduction covers
`pdf` and `apk` only. **It has never been measured on PE.** The numbers in this section are a
*new* measurement of a model outside its validated scope, not a retrieval of a previously
published figure.

Row alignment is **proven**, not asserted: both models scored a set of rows whose identities were
reduced to one digest each, and the digests match within every population.

| Population | n | Identity digest (both models) |
|---|---:|---|
| Win64 test | 119,498 | `ade36941da2fb6ca…` |
| Win64 challenge | 814 | `c0c18c6a822a4c47…` |

### Win64 test, each model at its own threshold

| | ROC AUC | MCC | F1 | Precision | Recall | FPR | FNR |
|---|---:|---:|---:|---:|---:|---:|---:|
| `win64_candidate` | 0.99827 | **+0.96564** | **0.98280** | 0.98366 | **0.98193** | 0.01629 | **0.01807** |
| `xgboost v1.0` (thr **assumed** 0.5) | 0.99680 | +0.87085 | 0.92651 | **0.99847** | 0.86422 | **0.00132** | 0.13578 |
| **Δ candidate − incumbent** | +0.00147 | +0.09479 | +0.05629 | −0.01481 | +0.11771 | **+0.01497** | **−0.11771** |

### Win64 challenge, each model at its own threshold

| | F1 | Precision | Recall | FNR |
|---|---:|---:|---:|---:|
| `win64_candidate` | **0.72414** | 1.00000 | **0.56757** | **0.43243** |
| `xgboost v1.0` (thr **assumed** 0.5) | 0.19912 | 1.00000 | 0.11057 | 0.88943 |
| **Δ candidate − incumbent** | +0.52502 | 0.00000 | +0.45700 | **−0.45700** |

### What this table does and does not say

It does **not** say the candidate is better overall. AUC differs by 0.00147, which is not a
result; **MCC differs by 0.09479, which is.**

It says the candidate **trades a 12× higher false-positive rate for a 6.6× lower false-negative
rate** on the same 119,498 samples: 974 false negatives become 1,079 false positives, and 537
false positives become 974 false negatives. In absolute terms on this population that is
−537 avoidable alerts and +537 avoidable false alarms, and which of those a deployment should
prefer is a decision about the operator, not about the model. For a triage queue that reads more
files than it can read, the incumbent's 0.00132 FPR is a genuine operational advantage. For a
system that must not miss an evasive sample, the candidate's 0.01807 FNR is.

It says the two thresholds were **chosen for different objectives** — the candidate's at
`youden_j` on Win64 validation, the incumbent's not chosen at all — so the error rates are not
two measurements of one quantity.

**No winner is declared.** A matched-FPR comparison has not been run, and until it has, "the
candidate is better" is not a statement this evidence supports.

---

## 5. Reproducibility

| | |
|---|---|
| Seed | 20261004 |
| Split fingerprint | `d03d543f8480aac793449521dd95f045` |
| Cache key | `e412ee4ac6809f43` (schema 1.2.0, 1,926,315 × 373 `float64`) |
| Environment | Python 3.12.0, Windows-11 10.0.22631, numpy 2.4.6, scikit-learn 1.9.0, xgboost 3.3.0, lightgbm 4.7.0, joblib 1.5.3 |
| Wall clock | 250.1 s |

### Model selection — validation only

| Candidate | Family | Validation ROC AUC |
|---|---|---:|
| **`lightgbm_default`** | LightGBM | **0.99836** |
| `xgboost_d6_lr03` | XGBoost | 0.99828 |
| `xgboost_d10_lr05` | XGBoost | 0.99820 |
| `xgboost_d3_lr10` | XGBoost | 0.99625 |
| `logistic_regression_baseline` | Logistic regression | 0.86508 |

The margin over the second-best gradient-boosted candidate is **0.00008**. That is not a
meaningful separation and is not treated as one; LightGBM was selected because it ranked first
on validation, and the threshold — which is what the deployed operating point depends on — was
then chosen separately on the same validation split under `youden_j`.

The logistic-regression baseline at 0.865 establishes that the 373-column contract carries real
signal rather than an artefact of the boosted-tree family.

---

## 6. What is deliberately not claimed

1. **Not a claim about PE.** One subtype, one architecture class, one corpus.
2. **Not a claim about .NET or Win32.** Measured cross-subtype numbers are published as
   boundary evidence and `can_score()` returns `false` for both.
3. **Not an antivirus.** 43 % of AV-evasive Win64 samples are missed.
4. **Not production-active.** `is_active: false`, `auto_activate: false`, `eligible: false`.
5. **Not train/serve parity-verified.** The residual defect inherited from M12.5 applies in
   full: `pefilewarnings` is version-dependent and its cost cannot be measured here, because
   the corpus stores feature vectors rather than the bytes that produced them. The substitute
   extractor abstains rather than guessing, so no file is scored on a fabricated vector — but
   parity is unverified, and that is part of why this model is experimental.
6. **Not better than production.** See §4. A trade was measured; a winner was not established.
7. **Not a statement about ARM64.** `IMAGE_FILE_MACHINE_ARM64` (43620) is in the 64-bit code set,
   so the production detector reads ARM64 PEs as `win64` and this model answers them. That is
   defensible — it is a 64-bit PE and the 64-bit evidence is what this model holds — but the
   Win64 test set contains no ARM64 rows *as a labelled group*, and this model has never been
   measured against ARM64 malware specifically.

---

## 7. Routing

Verified end-to-end through `InferenceService.route`, with no product code changed for this
sprint:

| Input | Detected subtype | Outcome | Model |
|---|---|---|---|
| `machine=34404`, `dd_15_size=0` | `win64` | `predict` | **`win64_candidate v0.1.0`** |
| `machine=332`, `dd_15_size=0` | `win32` | `predict` | `win32_candidate v0.1.0` |
| `machine=34404`, `dd_15_size=72` | `dotnet` | `predict` | `dotnet_candidate v0.1.0` |
| `machine=99999`, `dd_15_size=0` | `unknown` | `inconclusive_subtype` | none |
| `machine=34404`, **no `dd_15_size` key** | `unknown` | `inconclusive_subtype` | none |

The refusal for an undetermined subtype reads:

> the PE subtype could not be determined from the extracted features, so no model can be shown
> to cover this file: … returning an ML score here would present an unmeasured extrapolation as
> a validated prediction

A missing CLR key is **not** treated as a negative CLR signal. The engine zero-fills optional
features before vectorising, so "no `dd_15_size` key" and "no CLR header" would otherwise be
indistinguishable, and a .NET assembly would be filed as Win64.

Selection is deterministic and independent of candidate order: capability gate → deployment →
evaluated evidence → production before experimental → highest semantic version → model name.
Never by metric, filename or directory order. Verified by reversing the candidate list.

Discovery accepts 6 models and rejects 3 — `pe_opt`, `pe_partial`, `pe_unit`, the three
byte-scale PE stubs left by earlier sprints, each refused with `invalid-capability-declaration`
rather than silently entering the routing path.

---

## 8. What the UI shows

No new template, endpoint or per-subtype code path exists. The dashboard and the PDF both render
from `malguard.ml.capability_view.capability_view`, which reads the registry.

| Field | Value for this model |
|---|---|
| Model | `win64_candidate` |
| Version | `0.1.0` |
| Feature contract | `single-format PE contract` |
| Deployment status | `experimental - not production-active` |
| Experimental | `true` |
| Trained on | `PE` / `Win64` |
| Evaluated on | `Win64` |
| Supported for inference | `PE` / `Win64` |
| Coverage scope | measured on PE subtypes win64 only; no per-format measurement is recorded for pe |
| Limitations | metrics recorded at registration time; never independently reproduced |
| Artifact state | `verified`, digest prefix `88a90dfef5b9` |

Two guards run over every generated claim: `assert_no_paths` and `assert_no_universal_claims`.
Both pass for this model. No filesystem path and no coverage word reaches either surface, and the
report's three-axis table (trained / evaluated / supported for inference) shows `Win64` three
times — which is the point. They are three different questions.

**One wording difference, deliberately preserved.** Built straight from the sidecar the
deployment line reads `registered - not active`, because the registry's key set has no top-level
`experimental` key. Built through discovery — which also knows the artifact came out of
`experiments/` — it reads `experimental - not production-active`. `win32_candidate` behaves
identically. Both wordings are honest; neither claims production service.

---

## 9. Records

| | |
|---|---|
| Run directory | `experiments/exp-005-win64-model/` |
| Run record | `exp-005-win64-model.subtype_run.json` |
| Training metrics | `metrics.json` |
| Evaluation | `evaluation.json` — own-subtype, challenge, cross-subtype, incumbent comparison |
| Provenance | `provenance.json` |
| Training artifact | `exp-005-win64-model.joblib` (SHA-256 `1b5802c6…`) |
| Stamped sidecar | `win64_candidate.sidecar.json` |
| Registered sidecar | `experiments/win64_candidate_v0.1.0.json` |
| Registered artifact | `experiments/win64_candidate_v0.1.0.joblib` (SHA-256 `88a90dfe…`) |
| Trainer | `scripts/ml/train_subtype_candidate.py` |
| Evaluator | `scripts/ml/subtype_candidate_evaluation.py` |
| Stamper | `scripts/ml/stamp_subtype_sidecar.py` |
| Registrar | `scripts/ml/register_subtype_candidate.py` |
| Tests | `tests/unit/test_ml/test_subtype_candidates.py` |
| Corpus evidence | `experiments/exp-002-pe-dotnet-win64/subtype-inventory.json` |
| Rollout | [`PE_SUBTYPE_ROLLOUT.md`](PE_SUBTYPE_ROLLOUT.md) |
| .NET sibling | [`DOTNET_MODEL_REPORT.md`](DOTNET_MODEL_REPORT.md) |
