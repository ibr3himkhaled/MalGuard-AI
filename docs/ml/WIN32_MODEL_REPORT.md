# Win32 PE Model Report

**Milestone:** CORE PE Sprint 5 **Date:** 2026-10-04
**Subject:** `win32_candidate` v0.1.0 — an experimental PE model validated on one subtype.

**Status: trained, evaluated, integrated, experimental, NOT production-active.**

The model is registered in `experiments/`, is `is_active: false`, and is not reachable from the
production active-model resolution path. `models/` is byte-identical before and after this work.
It serves Win32 PE uploads and refuses every other PE subtype with a stated reason.

Nothing in this document is a claim about PE generally, and nothing here is a claim about any
other PE subtype. Every number below was measured on a population whose composition is stated in
the same breath.

---

## 1. What was built

| | |
|---|---|
| Model name / version | `win32_candidate` v0.1.0 |
| Family | XGBoost, `xgboost_d6_lr03` |
| Hyperparameters | `n_estimators=400`, `max_depth=6`, `learning_rate=0.3`, `subsample=0.9`, `colsample_bytree=0.9` |
| Operating threshold | **0.4173818315437171**, chosen on **validation only**, objective `youden_j` (999 candidates considered) |
| Format | **PE** (`target_analyzer: "pe"`) |
| Trained subtypes | **`["win32"]`** — and nothing else |
| Evaluated subtypes | `["win32"]`; coverage separately measured on `win64`, `dotnet`, `unknown`, `<unreadable>` and **not claimed** |
| Feature contract | `4e90a866324b0758` (schema 1.2.0), **373 features**, `float64` |
| Seed | **20261004** |
| Registry location | `experiments/win32_candidate_v0.1.0.{json,joblib}` |
| `is_active` | **false** |
| Registered artifact SHA-256 | `07e4d024b71a016b1b6202b8f44fd8f3d1fde221b3d8e8a253f4818a4be26a7d` |
| Training artifact SHA-256 | `47f0494215d63bd7ea88539a5a93801539dd61f7cda0cae5024472238a4fb47e` |
| Sidecar verifies against `ModelCapability` | yes |
| `can_score(win32)` / `can_score(win64)` | **true** / **false** |

This model is **not universal** and is **not described as universal** anywhere in its sidecar,
its capability record, or this report. It was trained on one subtype of one format.

---

## 2. Dataset

| | |
|---|---|
| Name | EMBER2024 Win32 (PE) |
| Source | `https://huggingface.co/datasets/joyce8/EMBER2024` |
| Dataset digest | `85727204bf452b5ad2929d63d7a162efd0e3a2c811c72fbbefe3f24c777b0323` |
| Digest kind | sha256 over the sorted per-file sha256 of all 128 source JSONL files |
| Source digest (pre-curation) | `ed7039b440059223eda6e564a79fba0c9c38ab9b726be9099382a3d13f3cc873` |
| Split fingerprint | `4db197d6b74679421520d511853a2463` |
| Rows used | **1,862,117** of 1,862,117 retained at deduplication |
| Frozen corpus location | `E:\MalGuard\datasets\ember2024\pe_win32_curated\` |

### Split

**Temporal, not random.** Validation weeks are strictly later than every training week, and the
test weeks are later still. This is the property that makes the test figure mean anything: a
random split would let a near-duplicate of a test sample sit in train.

| Split | Rows | Positive | Negative | Weeks |
|---|---:|---:|---:|---|
| Train | 1,276,916 | 652,551 | 624,365 | 738787 … 739088 (44 weeks) |
| Validation | 232,333 | 118,154 | 114,179 | 739095 … 739144 (8 weeks) |
| Test | 346,553 | 175,015 | 171,538 | EMBER2024 test weeks, 12, never repartitioned |
| Challenge | 6,315 | 6,315 | 0 | AV-evasive, post-hoc only |

Realised validation row fraction 0.15394 against a requested 0.15 of *weeks*.

### Leakage audit

`splits.test_access_count = 1`. One read of the test partition, at an already-chosen threshold.
Every selection decision — feature set, model, threshold — is logged against the split it was
made on, in `provenance.json → split.ledger`.

A near-duplicate audit ran six layers over the frozen index
(`experiments/exp-004-win32-model/near_duplicate_audit.json`):

| Layer | Coverage | Worst cross-split shared |
|---|---|---:|
| exact sha256 | exhaustive | 0 |
| exact md5 | exhaustive | 0 |
| exact TLSH fingerprint | exhaustive | 0 |
| structural fingerprint | exhaustive | 0 |
| TLSH near match (≤10 differing bytes, 11-band LSH) | complete within the bound | 0 |
| sampled brute force | sampled | 0 |

**Zero exact identity crosses any split boundary.** Near-duplicate density is *below* what
independence would predict for train↔validation (0.771×) and train↔test (0.722×), far below for
train↔challenge (0.125×), and marginally above for validation↔test (1.063×). An all-pairs scan was
not attempted: 1.5M samples is ~2.3e12 pairs, and the guarantee claimed is a bounded one, stated
as such in the audit.

---

## 3. Metrics

Threshold 0.4173818315437171 throughout, applied unchanged to every split below.

### (A) Win32 test set — the frozen model, one read

n = **346,553**, positives 175,015, negatives 171,538. PE metrics only; no ELF, APK or PDF row
appears in any figure on this page.

| Metric | Value |
|---|---|
| Accuracy | **0.97545** |
| Precision | **0.98411** |
| Recall | **0.96700** |
| F1 | **0.97548** |
| ROC AUC | **0.99738** |
| Average precision (PR AUC) | 0.99765 |
| MCC | **0.95105** |
| FPR | **0.01593** |
| FNR | **0.03300** |
| Specificity | 0.98407 |
| Balanced accuracy | 0.97554 |
| NPV | 0.96692 |
| Brier | 0.01909 |
| ECE (10 bins) | 0.01126 |

**Confusion matrix** (threshold 0.417382, positives = malicious):

|  | Predicted malicious | Predicted benign |
|---|---:|---:|
| **Actual malicious** | TP **169,240** | FN **5,775** |
| **Actual benign** | FP **2,733** | TN **168,805** |

### (B) PE challenge subset

The EMBER2024 AV-evasive challenge set. **Every row is malicious**, so precision is 1.0 by
construction and ROC AUC, MCC, specificity and FPR are mathematically undefined. They are
reported as `nan`, never as 0.

**Unfiltered — all 6,315 rows, every format:**

| Metric | Value |
|---|---|
| n | 6,315 |
| TP / FN | 3,038 / 3,277 |
| Recall | 0.48108 |
| F1 | 0.64963 |
| **FNR** | **0.51892** |
| Brier | 0.44893 |
| ECE | 0.54391 |

**Detected-Win32-only — n = 3,212.** The unfiltered figure averages a supported population with
subtypes this model does not claim. This is the number that speaks to the declared capability,
and it is the one to read:

| Metric | Value |
|---|---|
| n | 3,212 |
| TP / FN | 2,141 / 1,071 |
| Recall | 0.66656 |
| F1 | 0.79993 |
| **FNR** | **0.33344** |
| Brier | 0.29424 |
| ECE | 0.38559 |

**A third of the AV-evasive samples this model actually claims to handle are missed.** That is
the single most important number in this report and it is a poor one. The test-set F1 of 0.975
and this FNR of 0.333 are not in conflict: the challenge set is selected for being hard, and a
model can be excellent on the distribution it was built for and still miss most of what a
70-vendor AV miss list looks like. **This model should not be read as a replacement for
signature or AV coverage.**

### Calibration (test, 10 bins)

| Predicted | n | Mean predicted | Observed rate | Gap |
|---|---:|---:|---:|---:|
| 0.0–0.1 | 164,382 | 0.005564 | 0.012544 | 0.00698 |
| 0.1–0.2 | 5,187 | 0.142916 | 0.286100 | 0.14318 |
| 0.2–0.3 | 2,806 | 0.245871 | 0.414469 | 0.16860 |
| 0.3–0.4 | 1,883 | 0.348824 | 0.469995 | 0.12117 |
| 0.4–0.5 | 1,581 | 0.447719 | 0.570525 | 0.12281 |
| 0.5–0.6 | 1,633 | 0.549878 | 0.669320 | 0.11944 |
| 0.6–0.7 | 1,750 | 0.651377 | 0.754857 | 0.10348 |
| 0.7–0.8 | 2,565 | 0.752872 | 0.830409 | 0.07754 |
| 0.8–0.9 | 4,284 | 0.857213 | 0.915033 | 0.05782 |
| 0.9–1.0 | 160,482 | 0.995504 | 0.997339 | 0.00184 |

Well calibrated at the extremes, **systematically over-confident through the middle**: in every
band from 0.1 to 0.7 the observed rate exceeds the predicted rate by 7–17 points. The aggregate
ECE of 0.011 looks excellent only because 97% of rows sit in the two outer bins where
calibration is good. **Read the bin table, not the ECE**, for anything in the middle of the
range — which is exactly where a 0.417 threshold operates.

### Coverage outside the declared capability

Measured on a 13,441-row evaluation pool (win64 7,224 / unknown 2,869 / dotnet 1,966 /
`<unreadable>` 1,382), excluded from training and never used to select anything. **These numbers
describe coverage. They are not claims, and `can_score()` is false for each of these subtypes.**

| Subtype | n | Positive | FNR | Brier | ECE |
|---|---:|---:|---:|---:|---:|
| win64 | 7,224 | 11 | 0.81818 | 0.00176 | 0.00179 |
| dotnet | 1,966 | 1,555 | 0.04823 | 0.04318 | 0.04279 |
| unknown | 2,869 | 2,167 | 0.03461 | 0.02811 | 0.03386 |
| `<unreadable>` | 1,382 | 1,252 | 0.04473 | 0.03215 | 0.02935 |

The win64 slice contains **11 malicious rows out of 7,224**. It cannot support a claim in either
direction, and its superficially excellent 0.99792 accuracy and 0.00083 FPR are an artifact of a
slice that is 99.85% benign. This is the clearest illustration in this document of why
"evaluated on N rows" is not "validated on N rows".

---

## 4. Production model vs Win32 candidate, identical samples

Both models scored through **one shared row index** over the same 346,553 test rows. Identity
digest `ae2c7ba1afee5d9cda4eff75b38b20095bab31abcd12412ebadb2d50bd989d0d` over the row identities
in stored order — a sample-set mismatch would change that digest rather than quietly compare
different samples. Each model uses **its own recorded operating point**; no threshold was
re-chosen for this table.

| Metric | Production `xgboost_v1.0` | Win32 candidate `win32_candidate_v0.1.0` |
|---|---|---|
| Contract | universal, 231 features | PE 1.2.0, 373 features |
| Threshold | 0.5 (its own) | 0.417382 (validation-selected) |
| Accuracy | 0.91933 | **0.97545** |
| Precision | **0.99652** | 0.98411 |
| Recall | 0.84322 | **0.96700** |
| F1 | 0.91348 | **0.97548** |
| ROC AUC | 0.99555 | **0.99738** |
| MCC | 0.84919 | **0.95105** |
| FPR | **0.00301** | 0.01593 |
| FNR | 0.15678 | **0.03300** |
| Brier | 0.06096 | **0.01909** |
| ECE | 0.11027 | **0.01126** |
| tp / fp / tn / fn | 147,576 / 516 / 171,022 / 27,439 | 169,240 / 2,733 / 168,805 / 5,775 |

### What this table does and does not say

**It does not say the new model is better.** The two operate at different thresholds chosen for
different objectives, and the production model's operating point buys it a 0.3% FPR at a 15.7%
FNR. That is a defensible trade for a scanner that must not cry wolf; it is a different trade
from the one the validation set selected, which maximised Youden's J. At a matched FPR the
comparison would be much closer, and this table does not attempt that match.

**The FPR difference is the whole story.** 0.00301 versus 0.01593 is roughly **5× the false
positives**: 2,733 instead of 516 across the same 171,538 benign files. For a user scanning a
directory of legitimate Windows binaries, five times the false alarms is a real cost that a 5.6
point F1 gain does not obviously repay. **This is a decision for an operator with knowledge of
the deployment, and it has not been made.**

Third arm, same index, reported as a control and **not** a winner: a 231-feature retrain of the
same corpus and pipeline reaches F1 0.96991 / MCC 0.93980 / FNR 0.03759 at threshold 0.413940 —
i.e. roughly 90% of the gain over production comes from the corpus and pipeline, and the extra
142 features contribute the rest.

**No winner is declared between the three arms.** No threshold, feature set or model in this
document was chosen using any number printed in this table. The test partition was scored, never
re-partitioned and never selected on.

---

## 5. Reproducibility

The pipeline was run twice, end to end, from the frozen corpus.

| | Run 1 | Run 2 |
|---|---|---|
| Split sizes | identical | identical |
| Split fingerprint | `4db197d6b74679421520d511853a2463` | `4db197d6b74679421520d511853a2463` |
| Winner | `xgboost_d6_lr03` | `xgboost_d6_lr03` |
| Threshold | 0.4173818315437171 (`youden_j`) | 0.4173818315437171 (`youden_j`) |
| Validation metrics | — | **bit-identical** |
| Test metrics | — | **bit-identical** |
| Challenge metrics | — | **identical except `nan != nan`** on undefined single-class metrics |
| Artifact SHA-256 | `47f04942…fb47e` | `3cba33f9…ff5d5` |

The two artifact digests differ because the bundle embeds `run_name` and `trained_at`. The
predictions do not.

Environment: Python 3.12.0, Windows 11 (build 22631), numpy 2.4.6, scikit-learn 1.9.0, xgboost
3.3.0, lightgbm 4.7.0, joblib 1.5.3. Run 1 took 1460.7 s, run 2 took 1307.1 s.

### Model selection

Five candidates, scored on validation ROC AUC. Nothing was selected on test.

| Candidate | Val ROC AUC | Val F1 | Val MCC | Selected |
|---|---:|---:|---:|---|
| `xgboost_d6_lr03` | **0.997382** | 0.976291 | 0.952400 | **yes** |
| `lightgbm_default` | 0.997088 | 0.973819 | 0.947518 | no |
| `xgboost_d10_lr05` | 0.996898 | 0.973450 | 0.946826 | no |
| `xgboost_d3_lr10` | 0.992153 | 0.954499 | 0.908824 | no |
| `logistic_regression_baseline` | 0.891496 | 0.867622 | 0.723070 | no |

(The candidate table above reports the default-0.5 threshold; the deployed operating point of
0.417382 was chosen afterwards, on validation only, and is what every headline metric uses.)

Top features by gain: `cc_DLL` 0.5109, `sec_0_mem_write` 0.0758, `num_distinct_pe_warnings`
0.0384, `dd_5_size` 0.0211, `ac_latest_signing_time` 0.0184.

---

## 6. Inference-time extractor parity — the model's largest known limitation

The corpus features were produced by **`thrember.PEFeatureExtractor` 0.1.0**, which MalGuard does
not vendor. Serving requires the same 373 numbers from raw bytes, so this sprint built
`malguard/analyzers/pe/raw_record.py` to reconstruct the thrember-shaped EMBER2024 record.

**Train/serve parity could not be verified in this environment.** The corpus stores flattened
vectors, not the raw records or the file bytes that produced them, so there is nothing to compare
against byte-for-byte. **This is the reason the model stays experimental.** What follows is a
section-by-section account of what was reconstructed, and — where a section is partial — a
measured bound on what that costs.

Conventions were **measured from the corpus, not assumed**: the histogram is 256 raw counts
summing to `general.size`; `signing_time_diff` is `latest_signing_time − coff.timestamp`;
`datadirectories` is 17 entries with reloc at index 0; flags are explicit contract-derived dicts
rather than whatever pefile happens to emit.

| Section | Contract features | Status | Effect |
|---|---:|---|---|
| `byteentropy` | 68 | **reproducible — corrected by the Win32 PE feature coverage audit** | Previously emitted as empty and zero-filled; now reconstructed from bytes as thrember's 16×16 windowed histogram. Historical cost measurement: 1.07% of verdicts moved; F1 0.97971 vs 0.97927 |
| `strings.string_counts` | 16 | partial | 7 of 76 dictionary name-patterns omitted; `unique_str_count` importance 0.000322, outside the top 50 |
| `richheader` | 3 | partial | header dwords not byte-identical; 0.24% of verdicts moved |
| `pefilewarnings` | 2 | **version dependent** | not independently measurable here |

> **Correction (Win32 PE feature coverage audit).** The claims in this section that the
> corpus stores only vectors and that `byteentropy` is not reproducible are wrong. The raw
> EMBER2024 corpus records contain the 256-element `byteentropy` arrays, and those arrays
> were verified against thrember's windowed algorithm; the raw-to-feature mapping is
> reproducible and `malguard/analyzers/pe/raw_record.py` now emits it. The earlier omission
> was a defect in MalGuard's extractor, not an inherent limitation. See
> [`../reports/WIN32_PE_FEATURE_COVERAGE_INVESTIGATION.md`](../reports/WIN32_PE_FEATURE_COVERAGE_INVESTIGATION.md).
> The rest of this section is retained as the pre-correction record.

### `byteentropy` — declared omission, not fabrication

thrember's per-byte entropy array is a count-valued vector whose definition could not be recovered
from the corpus and cannot be computed from file bytes. It is emitted as an **empty section**, so
the 68 `bent_*` columns are zero-filled. They are **optional** keys in schema 1.2.0, not required
ones, which is why this is legal rather than a schema violation.

The cost was measured rather than asserted, on 20,000 frozen Win32 test rows:

| Variant | F1 | FNR |
|---|---:|---:|
| Baseline | 0.97927 | — |
| **`byteentropy` omitted (shipped)** | **0.97971** | — |
| `byteentropy` substituted with the byte histogram | 0.96962 | 0.04260 |

**Omission beats fabrication.** Substituting a plausible-looking wrong value is measurably worse
than admitting the section is absent, which is why the extractor emits nothing rather than a
proxy. As a group the 68 columns carry 1.99% of total importance.

### The extractor abstains rather than guesses

`build_pe_raw_record` raises `PEFeatureExtractionError` whenever a required section cannot be
derived. **No file is ever scored on a fabricated vector.** When the contract layer cannot be
built, the PE analyzer returns the partial static + universal vector and the PE model is not
invoked — the analysis proceeds on static analysis alone.

This is a correctness property with a cost, and the cost is named here: a file whose section
layout defeats the extractor gets **no Win32 ML verdict**. That is the intended behaviour. The
alternative — score it anyway from whatever was recovered — is a number with no measured meaning
attached to it.

### `pefilewarnings` — the residual risk

These two columns are the model's **3rd and 6th most important features**, read from the installed
pefile, so the exact warning set depends on the pefile version. thrember also used pefile, at an
unknown version. This is the largest remaining parity risk in the model and **it cannot be
measured here**, because no corpus sample bytes are available to compare warning sets against. It
is recorded as `version_dependent` in `PARITY_NOTES` rather than as a residual to be discovered
in production.

---

## 7. Routing

PE routing is **opt-in on `target_analyzer == "pe"`**, which is why the historical universal path
is byte-identical for every non-PE type. There are four outcomes:

| Outcome | When | Result |
|---|---|---|
| `PREDICT` | a registered model's `can_score()` covers the detected subtype | prediction + the `RoutingDecision` logged |
| `UNSUPPORTED_SUBTYPE` | subtype recognised, no model validated on it | `PESubtypeNotValidated` — *"ML classification is not currently validated for this PE subtype."* |
| `INCONCLUSIVE_SUBTYPE` | subtype not determinable from the file | `PESubtypeIndeterminate` — same headline, different reason |
| `NO_PE_CAPABILITY` | nothing in the registry claims PE | falls through to the active universal model, unchanged |

Both refusals subclass `UnsupportedFileType`, so every existing caller that already handles "ML
declined to score this" handles them unchanged. **Neither ever produces a probability.**

`UNSUPPORTED_SUBTYPE` and `INCONCLUSIVE_SUBTYPE` are deliberately distinct. A Win64 binary is a
known subtype lacking coverage — acquiring Win64 data closes the gap. A machine code nobody
recognises is an input nobody can classify, and no amount of Win32 data changes that. Filing the
second as the first would send an operator to acquire data that cannot help.

Routing selects on **measured capability**, not on `is_active` and not on registration order, and
resolves which registry holds a model by `load()` rather than by version string. Experimental
models are included deliberately: a validated-but-inactive candidate is exactly the model that
*should* answer a Win32 upload.

**Verified end to end on real binaries:**

| File | Detected | Result |
|---|---|---|
| `C:\Windows\SysWOW64\appidtel.exe` | win32 | `PREDICT win32_candidate v0.1.0 prediction=0 p=0.003307 schema=4e90a866324b0758` |
| `SysWOW64\AboveLockAppHost.dll` | win32 | `PREDICT … prediction=0 p=0.000022 schema=4e90a866324b0758` |
| `System32\net.exe` | win64 | `PESubtypeNotValidated: … Detected PE subtype 'win64': no model in the registry declares a validated capability for 'win64'.` |
| `System32\kernel32.dll` | win64 | same |

Note that the two 32-bit files route to the same model and get **different** probabilities —
`.dll` is not a subtype in this taxonomy and does not become one here, so a 32-bit DLL is scored
under the PE contract it actually shares with a 32-bit EXE.

The experimental registry is **separate, not merged**: `MLEngine(registry=ModelRegistry(models_dir.parent / "experiments"))`. An experimental artifact that landed in `models/` would become servable by accident; keeping the directories apart makes that impossible rather than merely discouraged.

---

## 8. What the UI shows

For a Win32 ML result the detail page renders the model name and version, the detected PE
subtype, the ML verdict, the risk score where one is valid, the key explanation from feature
importance, and a capability indicator:

> **Model capability:** Validated on PE subtype: win32. This verdict covers PE subtype Win32 only;
> the same model is not applied to other PE subtypes.

For an unsupported PE subtype it renders the exact sentence, in its own paragraph, alongside the
static findings and risk score — which are unaffected:

> **ML classification is not currently validated for this PE subtype.** This file was detected as
> PE subtype Win64, and no registered model has been validated on that subtype. The findings and
> risk score shown here come from static analysis and hold regardless.

Capability is read from the scoring model's **own sidecar at render time**, not snapshotted onto
the analysis row. A stored copy is a second source of truth that goes stale on retrain and quotes
the coverage the *previous* artifact had — which is the exact failure this sprint exists to close.
The one new persisted field is `AnalysisResult.pe_subtype` (nullable, no default, no backfill,
migration `b2d84c1af307`), because the store does not retain the feature vector a subtype would
otherwise be re-derived from — and the next page load is exactly when a user reads the refusal.

The three shipped production models carry `target_analyzer: "universal"` and therefore no PE
capability record at all. For them the page says **"No PE subtype capability recorded for this
model"**. "Universal" in this repository is a feature-contract label; rendering it as a capability
would be the defect.

---

## 9. Defects found and fixed during this sprint

**`ModelRecord.get_feature_importance()` returned `{}` for every wrapped model.** The three
shipped production artifacts are *raw* estimators (`XGBClassifier`, …) carrying
`feature_importances_` directly. The Win32 artifact is a `BaseModelWrapper` holding its estimator
on `.model` and carrying neither attribute — so the registry looked in the wrong place and
reported no importances at all. This is not an "empty importance" result; it is a reader defect,
and it **reads** as one: a model with strong signal would have shipped with no key explanation at
all, violating the UI requirement above. Fixed by unwrapping first — the same idiom
`MLEngine.predict` already uses for the local explainer. The real artifact now returns all 373
importances; the production model is unchanged at 231.

**Every `*.json` in a model directory was read as a sidecar.** The experiment directories hold
`metrics.json`, `evaluation.json` and `provenance.json`; each became a phantom model labelled
`None vNone`, which then appeared in refusal messages as a model "contract-bound to `''`". Fixed
by requiring the registry's own sidecar shape. Also fixes the single most likely cause of a
confusing routing bug later.

---

## 10. What is deliberately not claimed

- **Not universal.** One format, one subtype.
- **Not production-active.** `is_active: false`; `models/` untouched.
- **Not better than the production model.** §4 compares, and does not declare a winner.
- **Not a replacement for AV or signatures.** A 0.333 FNR on the challenge Win32 subset is a
  poor result on exactly the population where it matters most.
- **Not verified at serve time.** Train/serve parity is unverifiable in this environment (§6).
- **Not calibrated through the middle.** The bin table in §3 shows 7–17 points of
  over-confidence between 0.1 and 0.7, which is where the threshold operates.
- **No claim on `win64`, `dotnet`, `unknown` or `<unreadable>`.** Measured for coverage in §3;
  `can_score()` is false for all four.
- **No ELF, APK or PDF row** appears in any PE metric in this document.

---

## 11. Records

| Record | Path |
|---|---|
| Run 1 metrics | `experiments/exp-004-win32-model/metrics.json` |
| Run 1 provenance | `experiments/exp-004-win32-model/provenance.json` |
| Evaluation (three-model comparison, coverage, calibration) | `experiments/exp-004-win32-model/evaluation.json` |
| Leakage / near-duplicate audit | `experiments/exp-004-win32-model/near_duplicate_audit.json` |
| Sidecar source of truth | `experiments/win32_candidate_v0.1.0.json` + `.joblib` |
| Run 2 reproducibility | `experiments/exp-004-win32-model-run2/` |
| 231-feature control arm | `experiments/exp-004-win32-model-control-v100/` |
| Tooling | `scripts/ml/{curate_win32_dataset,near_duplicate_audit,register_win32_candidate,stamp_win32_sidecar,win32_subtype_evaluation}.py` |
| Extractor | `malguard/analyzers/pe/raw_record.py` (`PARITY_NOTES`) |
| Routing | `malguard/ml/inference.py` |
| Tests | `tests/unit/test_ml/test_win32_model_routing.py`, `tests/unit/test_ml/test_pe_sprint5.py` |

Full suite: **2,063 passed, 1 xfailed, 0 failed.** `tests/unit/test_ml`: 781 passed (from 721).
`tests/integration`: 750 passed. The 54 tests in `test_win32_model_routing.py` build their
registry in a tmp directory, so they hold identically on a machine that has run the training
pipeline and on a clean checkout that has not.