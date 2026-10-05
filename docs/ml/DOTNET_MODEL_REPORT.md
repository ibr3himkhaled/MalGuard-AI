# .NET PE Model Report

**Milestone:** CORE M12.7 (PE Sprint 7) **Date:** 2026-10-05
**Subject:** `dotnet_candidate` v0.1.0 — an experimental PE model validated on one subtype.

**Status: trained, evaluated, integrated, experimental, NOT production-active.**

The model is registered in `experiments/`, is `is_active: false`, and is not reachable from the
production active-model resolution path. `models/` is byte-identical before and after this work.
It serves .NET PE uploads and refuses every other PE subtype with a stated reason.

Nothing in this document is a claim about PE generally, and nothing here is a claim about any
other PE subtype. Every number below was measured on a population whose composition is stated in
the same breath.

---

## 1. What was built

| | |
|---|---|
| Model name / version | `dotnet_candidate` v0.1.0 |
| Family | LightGBM, `lightgbm_default` |
| Hyperparameters | `n_estimators=400`, `num_leaves=63`, `learning_rate=0.1` |
| Operating threshold | **0.5638518014236128**, chosen on **validation only**, objective `youden_j` (999 candidates considered, objective value 0.9520908048852769) |
| Format | **PE** (`target_analyzer: "pe"`) |
| Trained subtypes | **`["dotnet"]`** — and nothing else |
| Evaluated subtypes | `["dotnet"]`; coverage separately measured on `win64` and `win32` and **not claimed** |
| Feature contract | `4e90a866324b0758` (schema 1.2.0), **373 features**, `float64` |
| Seed | **20261004** |
| Run record | `experiments/exp-006-dotnet-model/exp-006-dotnet-model.subtype_run.json` |
| Registry location | `experiments/dotnet_candidate_v0.1.0.{json,joblib}` |
| `is_active` | **false** |
| Registered artifact SHA-256 | `691e686b0790b067d5c861af8075cf9b0e9ea557d3fbac7766d47d3c33d88a2c` |
| Training artifact SHA-256 | `13050dd7155a80a8749b8bf453c4c12fc8ef260ce1fc0995470c725cd7d1f061` |
| Sidecar verifies against `ModelCapability` | yes — `trained_subtypes == ["dotnet"]`, state `validated`, `unevaluated_claims == ()` |
| `can_score(dotnet)` / `can_score(win32)` / `can_score(win64)` | **true** / **false** / **false** |

This model is **not universal** and is **not described as universal** anywhere in its sidecar,
its capability record, or this report. It was trained on one subtype of one format.

### The same corpus, the second slice — no second download

§4 of the brief asked for reuse of the existing EMBER2024 .NET corpus and explicitly ruled out a
second download. **Nothing was downloaded for either subtype.** Both corpora were already on disk
from M12.2, and both candidates read the *same* extracted cache.

| | Win64 run | .NET run |
|---|---|---|
| Cache key | `e412ee4ac6809f43` | `e412ee4ac6809f43` — **identical** |
| Cache size | 9.19 GiB, 1,926,315 × 373 `float64` | same file, opened read-only |
| Extraction cost | 0 | **0** |
| Source files behind the digest | 64 (52 `Win64_train`, 12 `Win64_test`) | 64 (52 `Dot_Net_train`, 12 `Dot_Net_test`) |
| Dataset digest | `9f6a4a947c34bcbc4588718ee2109dda4d90fecfc38939b41842c2c9bfc59e59` | `4aae88c3821fdd693b0ed647553be85b290deb822fd1590da37b9507f0f664ad` |

The digests differ because they are computed over the source files each candidate *could* have
drawn rows from. One shared digest would have made a retrain of one subtype indistinguishable
from a retrain of both, which is the same class of error as reporting `n_samples` instead of
`n_distinct_samples`.

The corpus already agreed with its own metadata almost perfectly: of the 640,000 rows in
`Dot_Net_train`, **639,978** carry a CLR runtime header. The 22 exceptions (14 detected `win32`,
8 detected `unknown`) and the 14,640 CLR-carrying rows filed under `Win64_train` are why the
trainer filters on detected metadata anyway. See
[`WIN64_MODEL_REPORT.md` §1](WIN64_MODEL_REPORT.md) for the full disagreement table.

### Rows excluded, by what they actually were

| | Rows |
|---|---:|
| Distinct samples after de-duplication | 966,261 |
| **Retained — detected `dotnet`** | **328,097** |
| Excluded — detected `win64` | 633,419 |
| Excluded — detected `win32` | 3,219 |
| Excluded — detected `unknown` | 1,526 |
| Excluded, total | 638,164 (**66.04 %**) |

Two thirds of this corpus is not .NET. De-duplication ran over the whole cache **before** the
subtype filter, so the 966,261 representatives are the same representatives the Win64 run saw;
the two exclusion tables are directly comparable and neither is a function of which subtype was
requested.

`.NET` is the minority subtype in EMBER2024's PE corpus — 328,097 distinct samples against
633,419 for Win64 — which is visible later as a slightly noisier operating point (see §3).

---

## 2. Dataset

| | |
|---|---|
| Name | EMBER2024 PE Dot_Net (from `joyce8/EMBER2024`) |
| Source | `https://huggingface.co/datasets/joyce8/EMBER2024` |
| Licence | Apache-2.0, read from the Hub card rather than assumed |
| Version / state | `ember2024` dataset revision `main`, files verified by per-file SHA-256 at extraction time |
| Dataset digest | `4aae88c3821fdd693b0ed647553be85b290deb822fd1590da37b9507f0f664ad` |
| Digest kind | SHA-256 over the sorted per-file SHA-256 of the 64 source JSONL files this candidate could have drawn rows from |
| Raw size on disk | the 64 `Dot_Net` files are **5.16 GiB** of the 36.25 GiB PE download |
| Labels | `label` ∈ {0 benign, 1 malicious}; `class_distribution_dedup` for this subtype 164,881 benign / 163,216 malicious |
| Subtype coverage | `Dot_Net_train` + `Dot_Net_test` + the shared AV-evasive challenge set |
| Temporal information | per-row `week_id`, 64 distinct weeks from 2023-09-24 to 2024-12-08 |
| Compatibility | schema **1.2.0**, `thrember.PEFeatureExtractor` → `flatten_pe_features()` → `float64`, contract id `4e90a866324b0758` |
| Extraction cost | **0** — reused the frozen M12.2 cache |

The challenge files carry no subtype token in their name, so they belong to neither candidate's
dataset digest even though both evaluate on them. A digest states what could have contributed
*training* rows; folding a post-hoc probe set into it would misrepresent the training evidence.

### Split

**Temporal, not random.** Validation weeks are strictly later than every training week, and the
test weeks are later still. This is the same protocol, unchanged, as the Win32 and Win64 runs.

| Split | Rows | Positive | Negative | Weeks |
|---|---:|---:|---:|---|
| Train | 226,441 | 111,854 | 114,587 | 738787 … 739088 (44 weeks) |
| Validation | 40,378 | 20,244 | 20,134 | 739095 … 739144 (8 weeks) |
| Test | 60,436 | 30,276 | 30,160 | EMBER2024 `Dot_Net_test` weeks, 12, never repartitioned |
| Challenge | 842 | 842 | 0 | AV-evasive, post-hoc only |

- Split fingerprint: `0b128fd3a1d870118f1f1a97599f5f46`
- Cut week 739095; realised validation row fraction 0.15385 against a requested 0.15 of *weeks*
- Distinct training samples: 266,819 (policy minimum 1,000 — exceeded by 267×)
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
| Class balance | 50.25 % benign | `exp-002…/subtype-inventory.json → inventory.dotnet.corpus` |

**Existing test and challenge sets were not contaminated.** The frozen cache was narrowed by
detected subtype and handed to the unchanged M12.1 `run_experiment`. No row was written back, no
test partition was repartitioned, and the challenge set was read once, after the threshold was
frozen.

---

## 3. Metrics

Threshold **0.5638518014236128** throughout, applied unchanged to every split below.

### (A) .NET test set — the frozen model, one read

| | |
|---|---:|
| n (distinct samples) | 60,436 |
| ROC AUC | 0.99722 |
| Average precision | 0.99728 |
| MCC | **+0.95261** |
| F1 | 0.97635 |
| Precision | 0.97619 |
| Recall | 0.97652 |
| FPR | 0.02391 |
| FNR | 0.02348 |
| NPV | 0.97642 |
| Balanced accuracy | 0.97631 |

Confusion matrix (rows = actual, columns = predicted):

|  | pred benign | pred malicious | row total |
|---|---:|---:|---:|
| **actual malicious** (30,276) | 711 | 29,565 | 30,276 |
| **actual benign** (30,160) | 721 | 29,439 | 30,160 |

Validation, for the gap:

| | ROC AUC | MCC | F1 | FPR | FNR |
|---|---:|---:|---:|---:|---:|
| Validation | 0.99713 | +0.95211 | 0.97617 | 0.02612 | 0.02178 |
| **Test** | 0.99722 | **+0.95261** | 0.97635 | 0.02391 | 0.02348 |
| Train (memorisation reference only) | 1.00000 | +0.99905 | 0.99952 | 0.00027 | 0.00069 |

The validation→test gap is **AUC +0.00009, MCC +0.00050**. The test figure is marginally *better*
than the one the threshold was chosen on. A contaminated run does not look like this: it selects
on the rows it reports, so the gap closes to approximately zero.

The train row is reported as a memorisation reference and is **not** a performance claim. AUC of
1.00000 and an F1 of 0.99952 on 226,441 rows means the model has memorised its training set, which
is the expected and uninteresting result.

The operating point is noisier than the Win64 candidate's: FPR 0.02391 against 0.01629, FNR
0.02348 against 0.01807. The cause is visible in the corpus — 328,097 distinct .NET samples
against 633,419 Win64, roughly half the evidence for the same 373-column contract. The
`youden_j` threshold sits higher (0.5639 against 0.4438) and lands closer to balanced error,
which is the protocol behaving as designed on a smaller sample rather than a different target.

### (B) PE challenge subset — AV-evasive malicious samples

The challenge set is 6,315 rows, **all malicious**, spanning 64 weeks. Detected subtype counts:
`win32` 3,212, `unknown` 1,447, **`dotnet` 842**, `win64` 814. Only the 842 .NET rows are this
model's to answer for.

| | |
|---|---:|
| n | 842 |
| Detected | 724 |
| Missed | **118** |
| Recall | 0.85986 |
| **FNR** | **0.14014** |
| Precision | 1.00000 |
| F1 | 0.92465 |

ROC AUC and MCC are `nan` here and are **not** reported as numbers: the challenge set has no
negatives, so precision is 1.0 by construction and the balanced metrics are undefined. The
`comparability_reason` is carried in the artifact rather than a bare `null`.

**This model misses 14 % of AV-evasive .NET samples.** That is a third of what the Win64 candidate
misses on its own subtype (0.43243) and less than half what the incumbent misses on these rows
(0.36105). The two candidates are **not equally good**, and a reader who saw only "two PE
subtype models registered, both validated" would not know that.

### (C) Coverage outside the declared capability — evaluation only

| Population | n | ROC AUC | MCC | F1 | FPR | FNR |
|---|---:|---:|---:|---:|---:|---:|
| Win64 test rows | 119,498 | 0.97028 | +0.82823 | 0.91583 | **0.11610** | 0.05710 |
| Win32 test rows | 3 | — | — | 0.0 | — | 1.0 |

These rows were **not** in this model's training set, and its sidecar does not claim them.

The Win64 AUC of 0.970 is **not** evidence of Win64 capability. It measures feature overlap
between two populations that share a corpus and an architecture family. The FPR of 0.116 — one
false positive in nine — is the informative number: at a threshold tuned for .NET, the same score
means something materially different on Win64 rows. This is why cross-subtype scoring is refused
rather than ranked.

The Win32 row is n=3 and is reported only so the table is complete. Three rows support no claim
of any kind, and their all-malicious outcome (FNR 1.0) is a reminder of how thin the challenge
set is for the subtypes it does not target.

### (D) What the model relies on

Feature importance, split by feature group:

| Group | Importance share | Features |
|---|---:|---:|
| `byte_histogram` | 0.3023 | 68 |
| `string_keywords` | 0.1488 | 15 |
| `inherited_scalar` | 0.1398 | 27 |
| `byte_entropy` | 0.0856 | 68 |
| `data_directories` | 0.0652 | 32 |
| `printable_distribution` | 0.0570 | 10 |
| `section_shape` | 0.0553 | 15 |
| `section_ratios` | 0.0483 | 15 |
| `authenticode` | 0.0258 | 9 |
| `optional_header` | 0.0232 | 20 |

Top 10 individual features: `timestamp` 0.0278, `avg_string_length` 0.0205, `unique_str_count`
0.0204, `dd_3_size` 0.0188, `string_entropy` 0.0187, `sec_1_entropy` 0.0179, `str_process`
0.0174, `str_system` 0.0160, `str_file` 0.0148, `str_service` 0.0148.

The shape here is **qualitatively different from the Win64 model's**, and the difference is
informative rather than incidental. For a native Win64 image the signal spreads across data
directories, section geometry, DLL characteristics and the overlay. For a .NET assembly, **45 %
of the importance sits in two groups** — `byte_histogram` (0.3023) and `string_keywords`
(0.1488) — and **four** keyword features are individually in the top ten (`str_process` 0.0174,
`str_system` 0.0160, `str_file` 0.0148, `str_service` 0.0148), with four more inside the top 20
(`str_download`, `str_http://`, `str_debug`, `str_install`).

That is what a managed binary looks like from the outside: its behaviour is expressed as strings
resolved at runtime rather than as imports in a static table. `import_api_categories`, which
carries 0.0377 for Win64, is worth 0.0002 here — **187× less**. `coff_scalars` carries literally
zero, and `rich_header` — meaningful on a natively compiled binary — carries 0.00008.

This also means the model is reading a **narrower band of the contract** than its sibling, and a
smaller part of its evidence base is structural. It is a different model that happens to share a
feature list, which is exactly why one universal PE model was not the right answer.

---

## 4. Production model vs .NET candidate, identical samples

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
| .NET test | 60,436 | `a2c1f34e7a7d0fdf…` |
| .NET challenge | 842 | `ef1e8ba0ed0272ff…` |

### .NET test, each model at its own threshold

| | ROC AUC | MCC | F1 | Precision | Recall | FPR | FNR |
|---|---:|---:|---:|---:|---:|---:|---:|
| `dotnet_candidate` | 0.99722 | **+0.95261** | **0.97635** | 0.97619 | **0.97652** | 0.02391 | **0.02348** |
| `xgboost v1.0` (thr **assumed** 0.5) | 0.99089 | +0.70668 | 0.80347 | **0.99257** | 0.67489 | **0.00507** | 0.32511 |
| **Δ candidate − incumbent** | +0.00633 | +0.24593 | +0.17289 | −0.01638 | +0.30163 | **+0.01883** | **−0.30163** |

Confusion matrices on the identical rows:

| Model | actual malicious → benign | actual benign → malicious |
|---|---:|---:|
| `dotnet_candidate` | 711 | 721 |
| `xgboost v1.0` (thr **assumed** 0.5) | **9,843** | **153** |

### .NET challenge, each model at its own threshold

| | F1 | Precision | Recall | FNR |
|---|---:|---:|---:|---:|
| `dotnet_candidate` | **0.92465** | 1.00000 | **0.85986** | **0.14014** |
| `xgboost v1.0` (thr **assumed** 0.5) | 0.77971 | 1.00000 | 0.63895 | 0.36105 |
| **Δ candidate − incumbent** | +0.14494 | 0.00000 | +0.22091 | **−0.22091** |

### What this table does and does not say

It does **not** say the candidate is better overall. It says the candidate **trades a 4.7× higher
false-positive rate for a 13.8× lower false-negative rate** on the same 60,436 samples: 9,843
false negatives become 711, and 153 false positives become 721.

The gap here is much wider than the Win64 comparison, and the asymmetry is worth naming: the
candidate converts 9,132 missed malicious samples into 568 additional false alarms. On a
population where an operator can act on a hundred alerts, that is a very good trade. On a
population where a single false alarm has already caused a termination, it may not be. That is
the deployment decision, and it has not been made.

It also says the two thresholds were **chosen for different objectives** — the candidate's at
`youden_j` on .NET validation, the incumbent's not chosen at all — so the error rates are not two
measurements of one quantity.

**No winner is declared.** A matched-FPR comparison has not been run, and until it has, "the
candidate is better" is not a statement this evidence supports.

---

## 5. Reproducibility

| | |
|---|---|
| Seed | 20261004 |
| Split fingerprint | `0b128fd3a1d870118f1f1a97599f5f46` |
| Cache key | `e412ee4ac6809f43` (schema 1.2.0, 1,926,315 × 373 `float64`) |
| Environment | Python 3.12.0, Windows-11 10.0.22631, numpy 2.4.6, scikit-learn 1.9.0, xgboost 3.3.0, lightgbm 4.7.0, joblib 1.5.3 |
| Wall clock | 162.4 s |

### Model selection — validation only

| Candidate | Family | Validation ROC AUC |
|---|---|---:|
| **`lightgbm_default`** | LightGBM | **0.99713** |
| `xgboost_d6_lr03` | XGBoost | 0.99700 |
| `xgboost_d10_lr05` | XGBoost | 0.99694 |
| `xgboost_d3_lr10` | XGBoost | 0.99490 |
| `logistic_regression_baseline` | Logistic regression | 0.69142 |

The margin over the second-best gradient-boosted candidate is **0.00013**. That is not a
meaningful separation and is not treated as one; LightGBM was selected because it ranked first
on validation, and the threshold — which is what the deployed operating point depends on — was
then chosen separately on the same validation split under `youden_j`.

The logistic-regression baseline at **0.69142** is far below the Win64 run's 0.86508. The
feature groups in §3(D) explain it: a .NET population's signal is concentrated in 68 byte-histogram
columns and 15 string columns, and a linear model over 373 columns cannot exploit that structure
the way it can exploit spread-out geometric evidence. The baseline is reported because it is a
useful negative — it says the contract carries signal that depends on the model family, not just
on the column count.

---

## 6. What is deliberately not claimed

1. **Not a claim about PE.** One subtype, one runtime, one corpus.
2. **Not a claim about Win64 or Win32.** Measured cross-subtype numbers are published as
   boundary evidence and `can_score()` returns `false` for both.
3. **Not an antivirus.** 14 % of AV-evasive .NET samples are missed.
4. **Not production-active.** `is_active: false`, `auto_activate: false`, `eligible: false`.
5. **Not train/serve parity-verified.** The residual defect inherited from M12.5 applies in
   full: `pefilewarnings` is version-dependent and its cost cannot be measured here, because
   the corpus stores feature vectors rather than the bytes that produced them. The substitute
   extractor abstains rather than guessing, so no file is scored on a fabricated vector — but
   parity is unverified, and that is part of why this model is experimental.
6. **Not better than production.** See §4. A trade was measured; a winner was not established.
7. **Not a claim about AnyCPU detection quality.** CLR presence wins over machine type in the
   production detector, so an AnyCPU (I386) assembly is filed as `dotnet` and served by this
   model. That is the correct call — an AnyCPU assembly *is* .NET — but the I386-machine .NET
   rows are a small fraction of this training set, and this model has not been measured on them
   as a separate group.
8. **Not equally good as its Win64 sibling.** See §3(B). The two are both validated; they are
   not both strong.

---

## 7. Routing

Verified end-to-end through `InferenceService.route`, with no product code changed for this
sprint:

| Input | Detected subtype | Outcome | Model |
|---|---|---|---|
| `machine=34404`, `dd_15_size=72` | `dotnet` | `predict` | **`dotnet_candidate v0.1.0`** |
| `machine=34404`, `dd_15_size=0` | `win64` | `predict` | `win64_candidate v0.1.0` |
| `machine=332`, `dd_15_size=0` | `win32` | `predict` | `win32_candidate v0.1.0` |
| `machine=99999`, `dd_15_size=0` | `unknown` | `inconclusive_subtype` | none |
| `machine=34404`, **no `dd_15_size` key** | `unknown` | `inconclusive_subtype` | none |

A .NET upload is never routed to the Win64 candidate, and the refusal names the candidate that
was *not* selected and why — an operator reading only the outcome would otherwise have no way to
tell a misconfiguration from a correct refusal.

A missing CLR key is **not** treated as a negative CLR signal. The engine zero-fills optional
features before vectorising, so "no `dd_15_size` key" and "no CLR header" would otherwise be
indistinguishable, and an AnyCPU assembly would be filed as Win64 and scored by the wrong model.

Selection is deterministic and independent of candidate order: capability gate → deployment →
evaluated evidence → production before experimental → highest semantic version → model name.
Never by metric, filename or directory order.

Discovery accepts 6 models and rejects 3 — `pe_opt`, `pe_partial`, `pe_unit`, the three
byte-scale PE stubs left by earlier sprints, each refused with `invalid-capability-declaration`.

---

## 8. What the UI shows

No new template, endpoint or per-subtype code path exists. The dashboard and the PDF both render
from `malguard.ml.capability_view.capability_view`, which reads the registry.

| Field | Value for this model |
|---|---|
| Model | `dotnet_candidate` |
| Version | `0.1.0` |
| Feature contract | `single-format PE contract` |
| Deployment status | `experimental - not production-active` |
| Experimental | `true` |
| Trained on | `PE` / `.NET` |
| Evaluated on | `.NET` |
| Supported for inference | `PE` / `.NET` |
| Coverage scope | measured on PE subtypes dotnet only; no per-format measurement is recorded for pe |
| Limitations | metrics recorded at registration time; never independently reproduced |
| Artifact state | `verified`, digest prefix `691e686b0790` |

Two guards run over every generated claim: `assert_no_paths` and `assert_no_universal_claims`.
Both pass for this model. No filesystem path and no coverage word reaches either surface, and the
report's three-axis table shows `.NET` three times — trained, evaluated, and supported — which is
the point. They are three different questions.

The label is **`.NET`**, not `dotnet`: `win32` renders as `Win32` and `win64` as `Win64`. The
refusal sentence is read by an operator, not a parser.

`evaluated_formats` reads `none recorded`. That is honest — no *per-format* measurement was
reproduced for PE, because the corpus stores one format — and it is the reason
`coverage_scope` names subtypes rather than formats.

---

## 9. Records

| | |
|---|---|
| Run directory | `experiments/exp-006-dotnet-model/` |
| Run record | `exp-006-dotnet-model.subtype_run.json` |
| Training metrics | `metrics.json` |
| Evaluation | `evaluation.json` — own-subtype, challenge, cross-subtype, incumbent comparison |
| Provenance | `provenance.json` |
| Training artifact | `exp-006-dotnet-model.joblib` (SHA-256 `13050dd7…`) |
| Stamped sidecar | `dotnet_candidate.sidecar.json` |
| Registered sidecar | `experiments/dotnet_candidate_v0.1.0.json` |
| Registered artifact | `experiments/dotnet_candidate_v0.1.0.joblib` (SHA-256 `691e686b…`) |
| Trainer | `scripts/ml/train_subtype_candidate.py` |
| Evaluator | `scripts/ml/subtype_candidate_evaluation.py` |
| Stamper | `scripts/ml/stamp_subtype_sidecar.py` |
| Registrar | `scripts/ml/register_subtype_candidate.py` |
| Tests | `tests/unit/test_ml/test_subtype_candidates.py` |
| Corpus evidence | `experiments/exp-002-pe-dotnet-win64/subtype-inventory.json` |
| Rollout | [`PE_SUBTYPE_ROLLOUT.md`](PE_SUBTYPE_ROLLOUT.md) |
| Win64 sibling | [`WIN64_MODEL_REPORT.md`](WIN64_MODEL_REPORT.md) |
