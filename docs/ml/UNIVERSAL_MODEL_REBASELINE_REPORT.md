# Universal Model Evidence Rebaseline

**Sprint:** Universal Model Evidence Rebaseline
**Date:** 2026-10-07
**Execution commit:** `09718256476fdcfdf3aa3132856be4729d7797b4` (the commit the run executed against; this report and its JSON mirror are committed immediately after)
**Status of this report:** final, no placeholders
**Production safety:** active model byte-identical (`production_artifact_unchanged = true`, SHA-256 verified before and after the run); no routing, UI, schema, analyzer, Docker, CI, dataset or candidate changes; no new corpus downloads; no synthetic data; no hyperparameter search; no feature redesign.

Machine-readable mirror: `experiments/universal_model_rebaseline.json`.
Everything below comes from that execution — counts, fingerprints, metrics and the decision are transcribed from it, and §16 lists the consistency checks that pin the two together.

---

## 1. Executive summary

The evidence base for the active production model `universal.xgboost v1.0` was
rebuilt from scratch under a leakage-safe protocol, in-repo, on the four
formats present on disk (APK, PDF, Dot_Net, Win64): **2,560,000 raw corpus
rows → 1,276,555 distinct samples** after global SHA-256 deduplication, split
strictly by provider week into train (917,674) / validation (119,606) /
held-out test (119,519) / external temporal holdout (119,756). The accounting
invariant `raw = deduplicated + duplicate_rows + excluded` holds exactly, and
the run executed **exactly one** scoring pass over the held-out test
(`test_access_count = 1`) and **one** over the external holdout
(`external_access_count = 1`), enforced in code.

Three XGBoost configurations (the active model's family) were selected and
thresholded on **validation only** (primary metric MCC). The selected
configuration scores **MCC 0.913891 / AUC 0.992563** on the untouched test and
**MCC 0.907313 / AUC 0.991677** on the external holdout; the shipped artifact,
scored in the same passes at its library-default threshold 0.5, scores MCC
0.848114 / AUC 0.985426 (test) and MCC 0.856851 / AUC 0.984966 (external).

**Production decision: `KEEP_ACTIVE_WITH_CORRECTED_EVIDENCE`.**
Every pre-registered policy gate passed (§15); the active artifact remains
byte-identical (`a763c06f…c7ab8`) and unmodified. The decision means: keep
serving the current model, with its evidence slot now carrying corrected,
reproducible numbers. It does **not** mean the model was improved, replaced,
re-thresholded, or that any figure is "production-ready" — the historical
published metrics remain selection-contaminated for the shipped artifact (§13,
§16), and the latency evidence stays class D.

| Headline | Historical (published) | Corrected — selected config | Corrected — active artifact |
| --- | --- | --- | --- |
| Test rows | 1,212,000 (pooled 6 formats, 2× duplicated) | 119,519 (4 formats, deduplicated, weeks 1–6) | 119,519 (same rows) |
| AUC-ROC | 0.994469 | 0.992563 | 0.985426 |
| MCC | 0.924455 | 0.913891 | 0.848114 |
| Threshold | 0.5 (library default) | 0.46 (validation argmax MCC) | 0.5 (library default) |
| Selection rule | `max(auc_roc)` **on test** (M9-LEAK-002) | validation MCC only | (as shipped) |

## 2. Scope, active model identity and production safety

The active model was identified **from artifacts, not filenames**. Reading the
sidecar `models/xgboost_v1.0.json`: `name = "xgboost"`, `version = "1.0"`,
`target_analyzer = "universal"`, `is_active = true` — i.e. the served model is
`universal.xgboost v1.0`, weights in `models/xgboost_v1.0.joblib`.

| Identity field | Value |
| --- | --- |
| Artifact | `models/xgboost_v1.0.joblib` |
| Artifact SHA-256 | `a763c06f3bc03798d6916c335422baa17e650c7a3889a110cf706e7fc58c7ab8` |
| Sidecar SHA-256 | `77ada6cbeb4d92f0dd4c21d572f990c38d819a95c3b53f68538a3a61f4780769` |
| Schema ID | `d0382dd831d6348a` (`n_features = 231`, `feature_names` identical to `malguard.ml.universal_schema.FEATURE_NAMES`) |
| Recorded evidence | pooled test metrics class **C**, apk/pdf per-format class **A**, latency metric class **D** → `worst_evidence_class = D` |
| Recorded defects | `provenance.defects` already lists test-set model selection (M9-LEAK-002) and the mislabelled latency metric |

**Read-only guarantee.** The run hashes the joblib and the sidecar before
loading, parses the sidecar for historical metrics, and re-hashes both after
every evaluation. `active_model.production_artifact_unchanged = true` in the
JSON mirror asserts byte-identity; nothing under `models/` is ever opened for
writing. The active artifact is additionally *scored* (§10–§13) but never
re-trained, re-thresholded or replaced — this sprint changes evidence, not
production behavior.

**Scope, stated plainly.** The historical corpus was six formats; this
checkout retains `apk`, `pdf`, `pe/raw` (Dot_Net, Win64) — the Win32 *train*
and ELF corpora are absent. The corrected evidence therefore reconstructs
**four formats** (APK, PDF, Dot_Net, Win64) and the report never presents it
as a reproduction of the pooled six-format figures. This limitation is
recorded in the JSON mirror (`protocol.scope_note`) rather than being hidden.

## 3. Historical protocol reconstruction (what the legacy script actually did)

Source: `train_universal.py` (repository root). The protocol this rebaseline
corrects, reconstructed from the source:

1. **Corpus discovery.** `DATA_DIR.rglob(f"*_{ft}_{split}.jsonl")` collects, for
   each format, both the provider `*_train` and `*_test` week files (52 + 12
   weeks per format).
2. **Per-split deduplication.** `sample_digest` (canonical-JSON SHA-256, label
   excluded) is applied **separately** inside the train pool and inside the
   test pool — so each split is internally distinct, but dedup never happens
   corpus-wide before splitting.
3. **Random 90/10 carve-up.** `train_test_split(test_size=0.1,
   random_state=42, stratify=...)` over the pooled train rows gives
   `X_train` / `X_val`; `X_val` is only ever used for early stopping.
4. **Three model families, historical hyper-parameters.** XGBoost
   (`n_estimators=300, max_depth=8, learning_rate=0.1`, line 423), LightGBM
   (`n_estimators=300, max_depth=8, learning_rate=0.1`, early stopping 30,
   lines 433–439), RandomForest (`n_estimators=300, max_depth=20,
   min_samples_split=5`, lines 445–446).
5. **Selection on the test split.** `best = max(results, key=lambda r:
   r["auc_roc"])` (line 491) where `results` holds **test-split** scores.
6. **Threshold.** Never tuned: no threshold field exists in the sidecar, so
   serving uses the library default **0.5**.
7. **Activation.** `registry.activate(best_name, "1.0", "universal")`
   (line 601); the sidecar then records `test_auc_roc` as the headline figure.

Recorded outcome (sidecar): pooled test `1,212,000` rows, `test_auc_roc =
0.9944686695095253`, `test_mcc = 0.9244550183637873`, threshold 0.5.

## 4. Historical evidence defects this rebaseline corrects

| ID / issue | Severity | What is wrong | Status after this sprint |
| --- | --- | --- | --- |
| M9-LEAK-001 — every row appears exactly twice | high | APK/PDF: 640,000 rows = 320,000 distinct samples (multiplicity exactly 2.0 in all 128 files). Metric *values* survive uniform duplication (delta 0.0), but every sample count, CI and sidecar scope string was 2× too large. | Corrected: global SHA-256 dedup before splitting (§5–§6). |
| M9-LEAK-002 — model selected on the test split | high | `best = max(results, key=auc_roc)` over test scores, then activated: published `test_auc_roc` is the maximum of three optimistic estimates. The audit states it "cannot be fixed at all without retraining on a nested split." | Corrected for new evidence: selection and thresholding now run on validation only (§8–§9), and the audit's remedy — nested selection retraining — is exactly what this run does. **Not** retrospectively fixable for the shipped artifact's *published* figure; that remains selection-contaminated (§13). |
| M9-LEAK-003 — row-based census | medium | M8's 1,408,000 → 640,000 figure counted rows, inheriting the 2× inflation; corpus = 640,000 rows / 320,000 distinct. | Corrected: run reports raw, distinct, duplicate and excluded counts with an asserted invariant (§5). |
| Latency mislabel | (evidence class D) | `inference_speed_ms_per_sample` recorded as a single timing, never re-measured as a distribution; it is why `worst_evidence_class = D`. | Out of scope for this sprint (no latency re-measurement was permitted); remains a declared limitation — see §15–§16. |
| Pooled 6-format figures unreproducible | — | Win32 train and ELF corpora are absent from this checkout, so the 1,212,000-row pooled test cannot be rebuilt. | Declared as scope (§2); corrected evidence covers four formats only. |

**What survives untouched:** the class-A apk/pdf per-format point estimates
(APK AUC 0.9532965442708333 / MCC 0.7579709196157741, PDF AUC
0.9801176388888889 / MCC 0.8868629431063326) were verified
deduplication-invariant by M9 and are quoted below as the historical
per-format reference — with the caveat that they were computed on the full
12-week raw test rows, while the corrected test is a different, strictly
earlier-time, deduplicated slice (§14).

## 5. Dataset reconstruction and corrected cardinality

**Source.** `datasets/ember2024/{apk,pdf,pe}/raw/` — 256 weekly JSONL files:
52 provider `*_train` + 12 `*_test` weeks for each of APK, PDF, Dot_Net,
Win64. Every physical row read exactly once (full corpus; `max_rows_per_file
= null`, i.e. no smoke truncation).

**Ledger (machine values):** `raw_count = 2560000`,
`deduplicated_count = 1276555`, `duplicate_rows = 1280054`,
`excluded_count = 3391`, `label_conflict_samples = 0`,
`cross_split_duplicate_rows = 0`, `identity_fallback_rows = 0` — and the
invariant `raw = deduplicated + duplicate_rows + excluded`
(2560000 = 1276555 + 1280054 + 3391) **holds**.

| Format | Raw rows | Distinct | Multiplicity (raw/distinct) | Excluded breakdown |
| --- | ---: | ---: | ---: | --- |
| APK | 512,000 | 256,000 | 2.000 | 0 |
| PDF | 128,000 | 64,000 | 2.000 | 0 |
| Dot_Net | 640,000 | 319,317 | 2.004 | see below |
| Win64 | 1,280,000 | 637,238 | 2.009 | see below |
| **Total** | **2,560,000** | **1,276,555** | **2.005** | **3,391** |

**Documented vs measured cardinality.** `DATASET_CARDINALITY_CORRECTION.md`
and M9-LEAK-001 document the APK+PDF corpus as 640,000 raw rows / 320,000
distinct (multiplicity exactly 2.0). The run measures APK+PDF = 512,000 +
128,000 = **640,000 raw** and 256,000 + 64,000 = **320,000 distinct** — an
exact match, while additionally covering the two PE corpora the documents
never cardinally stated.

**Exclusions — all counted, none imputed.** `excluded_count = 3391`, 100% of
which are `feature_extraction_failed`: PE records flagged `is_pe` whose
section/data-directory tables are missing, refused by the supported training
path's contract (`TrainingSchemaError`: "a PE record with no section or
data-directory table is malformed, not sparse"). Zero rows were excluded for
missing labels, missing SHA-256 identity, format mismatch or malformed JSON;
zero rows needed the `sample_digest` identity fallback — every row carried a
valid `sha256`.

**Label conflicts: 0** across all four formats (each sample's two rows carry
identical labels). This extends M9's apk/pdf "checked and clean" finding to
Dot_Net and Win64 with a measured value rather than an assumption.

**Multiplicity > 2.000 on PE only.** Against a strict 2.0 expectation the PE
formats are short 3,445 distinct slots (683 Dot_Net + 2,762 Win64): 3,391 are
the excluded malformed rows above, and ≥54 are identity slots whose extra
copies span more than one PE file (kept exactly once by global dedup, counted
in `duplicate_rows`). No row was silently dropped — every row lands in
exactly one ledger bucket and the invariant is asserted before any decision.

**Temporal coverage** (from embedded `first_submission_date`, per split):

| Split | Weeks | Week labels | `first_submission_date` range |
| --- | --- | --- | --- |
| train | 46 | 2023-09-24 → 2024-08-04 | 2023-09-24T00:01:40Z → 2024-08-10T23:59:42Z |
| validation | 6 | 2024-08-11 → 2024-09-15 | 2024-08-11T00:00:21Z → 2024-09-21T23:59:53Z |
| test | 6 | 2024-09-22 → 2024-10-27 | 2024-09-22T00:00:10Z → 2024-11-02T23:59:36Z |
| external_holdout | 6 | 2024-11-03 → 2024-12-08 | 2024-11-02T00:01:54Z → 2024-12-14T23:59:37Z |

## 6. Deduplication method and verification

**Identity.** The sample identity is the record's own `sha256` field — a
content hash of the underlying binary — deduplicated **globally, before any
split is drawn**. Rows without a valid 64-hex `sha256` fall back to
`malguard.ml.splits.sample_digest` (a SHA-256 over the canonical record) and
the fallback count is reported (`identity_fallback_rows = 0` here), never
silently absorbed.

**Ordering.** Files are processed in a fixed deterministic order (format →
`train`/`test` kind → week); the first occurrence of an identity is the one
kept. Consequences:

- A sample appearing in two different weeks/splits is retained at its earliest
  occurrence and every later occurrence counts as a duplicate — so
  **cross-split identity overlap is 0 by construction**, and the number of
  such cross-split duplicates removed is reported
  (`ledger.cross_split_duplicate_rows = 0`: no duplicate straddles the
  provider train/test boundary, matching M9's apk/pdf finding for all four
  formats).
- A **label conflict** (same identity, different label) excludes *all* rows of
  that sample — the kept row is revoked from the feature matrix and counted —
  because training on an ambiguous label is worse than losing one sample.
  Conflicts are counted separately (`ledger.label_conflict_samples = 0`).

**Accounting invariant.** Every physical row ends in exactly one bucket, and
the run asserts before deciding anything:

```
raw_count == deduplicated_count + duplicate_rows + excluded_count
2560000   == 1276555            + 1280054        + 3391          (holds: true)
```

`excluded_count` is broken down by reason: `malformed_json`,
`missing_or_invalid_label`, `missing_sha256_identity`, `format_mismatch`,
`feature_extraction_failed`, `label_conflict_row` — only the fifth fired.

**The zero-fill refusal is honored.** Featurization goes through the supported
training path `training_entrypoint.build_feature_row`, which runs
`check_record_coverage`. PE records flagged `is_pe` but missing their
section/data-directory table raise `TrainingSchemaError`; those rows are
**excluded and counted**, never imputed with zeros. This is the same contract
the production training entrypoint enforces.

**Feature schema.** All rows are flattened by
`malguard.ml.universal_features.flatten_features` into the 231-key sorted
contract `malguard.ml.universal_schema.FEATURE_NAMES` — identical to the
sidecar's `feature_names` — so the corrected model trains and scores in the
exact feature space of the active artifact. No feature was added, removed or
redesigned.

## 7. Temporal split design, fingerprint and distributions

**Design.** Splits are assigned by provider week, never by RNG:

| Split | Provider weeks | Files | Rows (raw read) | Distinct |
| --- | --- | ---: | ---: | ---: |
| train | `*_train` weeks 1–46 (→2024-08-10) | 184 | 1,840,000 | 917,674 |
| validation | `*_train` weeks 47–52 (2024-08-11 → 2024-09-21) | 24 | 240,000 | 119,606 |
| test | `*_test` weeks 1–6 (2024-09-22 → 2024-11-02) | 24 | 240,000 | 119,519 |
| external_holdout | `*_test` weeks 7–12 (2024-11-03 → 2024-12-14) | 24 | 240,000 | 119,756 |

Machine values: `train = 917674`, `validation = 119606`, `test = 119519`,
`external_holdout = 119756`; `split_seed = 42` (recorded and reused for model
`random_state`; the split itself consumes no randomness — it is fully
determined by the week boundaries above).

**Class distribution** (negative / positive): train 459,109 / 458,565 ·
validation 59,886 / 59,720 · test 59,744 / 59,775 · external 59,824 / 59,932 —
balanced by construction, per split.

**Format distribution** (APK / PDF / Dot_Net / Win64): train 184,000 / 46,000
/ 229,707 / 457,967 · validation 24,000 / 6,000 / 29,942 / 59,664 · test
24,000 / 6,000 / 29,808 / 59,711 · external 24,000 / 6,000 / 29,860 / 59,896.

**Membership fingerprints** (SHA-256 over sorted identity/label/format/week
tuples per split):

| Split | Fingerprint |
| --- | --- |
| train | `dcb54062b6e5b01aa89eb49e7451f20df042485190316b1d360d7c574151401d` |
| validation | `b339933a63a7a80fcdf3424c261c36b34fa1c7ad9bcf57c7d3df28c7e042549d` |
| test | `745d2d30ff054a439bc863251d97d812217e638d75c0b5b78da737061666d89d` |
| external_holdout | `76388659678bd6f2c17328e6363c0a68f2f639389ff1dcedf0c6de6365e86fb6` |
| **combined** | `51c98e4a40d61cf70f27d625f9ac4bd299697dd30f71c68e595483e0fb842dde` |

**Temporal order — verified** (`temporal_order.verified = true`, all three
boundaries strictly later): train last week 2024-08-04 → validation first
2024-08-11; validation last 2024-09-15 → test first 2024-09-22; test last
2024-10-27 → external first 2024-11-03. The ordering claims are made on
provider **week labels**, which is what defines the partition. Disclosed
honesty note: the embedded `first_submission_date` stamps show a sub-24-hour
overlap at the test→external boundary (test max 2024-11-02T23:59:36Z vs
external min 2024-11-02T00:01:54Z) — a provider bucketing artifact reported
here rather than smoothed over; train/validation and validation/test stamp
boundaries do not overlap at all.

**Cross-split identity overlap = 0** (`split.cross_split_identity_overlap`):
global dedup assigns each identity to exactly one split before any scoring;
the 0 cross-split duplicate count in §6 confirms no provider-week duplicate
straddles a boundary either.

## 8. Configuration selection — validation only

Three configurations of the active model's family (XGBoost), fixed before the
run — capacity/learning-rate variants only, **no search** — all trained with
early stopping (30 rounds) on the validation split, `random_state = 42`,
`subsample = colsample_bytree = 0.8`, `tree_method = hist`:

| Configuration | n_estimators / depth / lr | Val AUC | Val MCC @ chosen thr. | Threshold | Val MCC @ 0.5 | best_iteration | Fit (s) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **xgboost_depth8_lr010** (historical hyper-parameters) | 300 / 8 / 0.1 | 0.993237 | **0.918623** | 0.46 | 0.917530 | 299 | 47.8 |
| xgboost_depth6_lr010 | 300 / 6 / 0.1 | 0.990029 | 0.897970 | 0.50 | 0.897970 | 299 | 37.6 |
| xgboost_depth8_lr005 | 500 / 8 / 0.05 | 0.992817 | 0.915607 | 0.41 | 0.914616 | 499 | 74.1 |

**Selected: `xgboost_depth8_lr010`** — highest validation MCC (0.918623),
primary metric as declared. The structural guard is in the code itself:
`select_config` rejects any record carrying a key containing `test` or
`external`, so held-out evidence cannot enter selection even by accident (a
unit test proves the rejection). Selection order is declaration order on ties.

Observed, not tuned: `best_iteration` landed on the final tree for all three
configurations — early stopping never fired within the pre-declared budgets.
The budgets were fixed before the run and were **not** enlarged afterwards.

## 9. Threshold selection — validation only

The threshold is the argmax-MCC point over the grid **0.01 … 0.99 step 0.01**
on the validation split, ties broken toward the value closest to 0.5, then the
smaller value. **Chosen: 0.46** (`selection.threshold.source = "validation
argmax MCC"`). Validation metrics at 0.46 (n = 119,606):

| Metric | Value |
| --- | ---: |
| MCC | 0.918623 |
| AUC-ROC | 0.993237 |
| Accuracy | 0.959308 |
| F1 | 0.959169 |
| Precision | 0.961112 |
| Recall | 0.957234 |
| TP / FP / FN / TN | 57,166 / 2,313 / 2,554 / 57,573 |

At 0.5 the same validation rows give MCC 0.917530 — the tuned threshold is
worth +0.001093 MCC on validation. The held-out test and external split were
never read for this decision (and the active artifact keeps its untouched
library default 0.5 — the sidecar has no threshold field). As a reproducibility
cross-check, every configuration's grid MCC was recomputed independently by
`sklearn`'s MCC and agrees to < 1e-9 (`threshold_crosscheck.agree = true` for
all three).

## 10. Held-out test — pooled results (exactly one access)

**Access.** `heldout_test.test_access_count = 1`, enforced by
`SplitAccessCounter` (a second scoring pass raises). Definition: provider
`*_test.jsonl` weeks 1–6 (2024-09-22 → 2024-11-02), globally deduplicated —
never used for training, early stopping, configuration selection or threshold
selection. n = 119,519 (59,744 negative / 59,775 positive). Both models were
scored in that single pass; no metric was undefined for either
(`undefined_metrics = {}`).

**Selected configuration** (threshold 0.46, from validation):

| Metric | Value |
| --- | ---: |
| Accuracy | 0.956919 |
| AUC-ROC | 0.992563 |
| F1 | 0.956697 |
| Precision | 0.961914 |
| Recall | 0.951535 |
| **MCC** | **0.913891** |
| FPR / FNR | 0.037694 / 0.048465 |
| TPR / TNR | 0.951535 / 0.962306 |
| TP / FP / FN / TN | 56,878 / 2,252 / 2,897 / 57,492 |

Secondary slice from the *same* pass (threshold 0.5, descriptive only): MCC
0.913002, accuracy 0.956417, TP/FP/FN/TN 56,598 / 2,032 / 3,177 / 57,712 —
i.e. the validation-chosen 0.46 is worth +0.000890 test MCC over 0.5; the
choice itself was made on validation regardless.

**Active artifact** (threshold 0.5, `threshold_source =
library_default_sidecar_has_no_threshold`), same pass, same rows:

| Metric | Value |
| --- | ---: |
| Accuracy | 0.921519 |
| AUC-ROC | 0.985426 |
| F1 | 0.917009 |
| Precision | 0.973201 |
| Recall | 0.866951 |
| **MCC** | **0.848114** |
| FPR / FNR | 0.023885 / 0.133049 |
| TPR / TNR | 0.866951 / 0.976115 |
| TP / FP / FN / TN | 51,822 / 1,427 / 7,953 / 58,317 |

## 11. Held-out test — per-format results

Every format is reported; none is pooled away.

**Selected configuration** (threshold 0.46), n per format = APK 24,000 ·
PDF 6,000 · Dot_Net 29,808 · Win64 59,711:

| Format | MCC | AUC-ROC | Accuracy | F1 | Precision | Recall | TP / FP / FN / TN |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| APK | **0.790944** | 0.963511 | 0.895000 | 0.892372 | 0.915279 | 0.870583 | 10,447 / 967 / 1,553 / 11,033 |
| PDF | 0.894500 | 0.987284 | 0.946333 | 0.944559 | 0.976852 | 0.914333 | 2,743 / 65 / 257 / 2,935 |
| Dot_Net | 0.940109 | 0.995931 | 0.970008 | 0.970409 | 0.963457 | 0.977462 | 14,659 / 556 / 338 / 14,255 |
| Win64 | 0.952675 | 0.997181 | 0.976336 | 0.976241 | 0.977638 | 0.974847 | 29,029 / 664 / 749 / 29,269 |

**Active artifact** (threshold 0.5), same rows:

| Format | MCC | AUC-ROC | Accuracy | F1 | Precision | Recall | TP / FP / FN / TN |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| APK | **0.773521** | 0.957952 | 0.886333 | 0.883598 | 0.905386 | 0.862833 | 10,354 / 1,082 / 1,646 / 10,918 |
| PDF | 0.896707 | 0.986645 | 0.947500 | 0.945830 | 0.976909 | 0.916667 | 2,750 / 65 / 250 / 2,935 |
| Dot_Net | 0.884523 | 0.991997 | 0.940586 | 0.938312 | 0.982278 | 0.898113 | 13,469 / 243 / 1,528 / 14,568 |
| Win64 | 0.856763 | 0.996701 | 0.923532 | 0.917078 | 0.998537 | 0.847908 | 25,249 / 37 / 4,529 / 29,896 |

**Worst format: APK for both models** (0.790944 selected / 0.773521 active) —
above both the review floor (0.50) and the limitation floor (0.70), but it is
the honest weak point of the model and stays the one to watch. The active
artifact's Win64 behavior is the classic conservative-threshold signature:
precision 0.998537 with recall 0.847908 at 0.5 (4,529 false negatives).

## 12. External temporal holdout

**Status: `AVAILABLE`** (`external_holdout.status`), computed from the actual
file plan — had weeks 7–12 been absent the recorded status would have been
`EXTERNAL_HOLDOUT_NOT_AVAILABLE`, never fabricated. Definition: provider
`*_test.jsonl` weeks 7–12 (2024-11-03 → 2024-12-14), globally deduplicated,
**strictly later than every week used for training, selection, early stopping
and thresholding**. `external_holdout.external_access_count = 1` (same
one-pass guard). n = 119,756 (59,824 negative / 59,932 positive).

**Pooled results:**

| Metric | Selected config @ 0.46 | Active artifact @ 0.5 |
| --- | ---: | ---: |
| Accuracy | 0.953656 | 0.926951 |
| AUC-ROC | 0.991677 | 0.984966 |
| F1 | 0.953744 | 0.923871 |
| Precision | 0.952791 | 0.965495 |
| Recall | 0.954699 | 0.885687 |
| **MCC** | **0.907313** | **0.856851** |
| FPR / FNR | 0.047389 / 0.045301 | 0.031710 / 0.114313 |
| TP / FP / FN / TN | 57,217 / 2,835 / 2,715 / 56,989 | 53,081 / 1,897 / 6,851 / 57,927 |

**Per-format MCC / AUC-ROC:**

| Format | Selected config | Active artifact |
| --- | ---: | ---: |
| APK (n = 24,000) | 0.777628 / 0.959407 | 0.742650 / 0.948595 |
| PDF (n = 6,000) | 0.875305 / 0.975202 | 0.877075 / 0.973663 |
| Dot_Net (n = 29,860) | 0.932820 / 0.995365 | 0.880460 / 0.991097 |
| Win64 (n = 59,896) | 0.950198 / 0.997302 | 0.890291 / 0.997026 |

**Generalization gap (test → external), descriptive:** selected configuration
MCC 0.913891 → 0.907313 (−0.006578, policy gate 0.03 — pass); active artifact
0.848114 → 0.856851 (+0.008737, i.e. slightly *higher* on the later window).
APK remains the weakest format externally (0.777628). No configuration,
threshold or hyper-parameter was chosen with any knowledge of these rows.

## 13. Active artifact scored under the corrected protocol

The shipped artifact was scored in the same two single passes, at its
library-default 0.5:

| Split | MCC | AUC-ROC | Accuracy | F1 | Precision | Recall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Corrected test (weeks 1–6) | 0.848114 | 0.985426 | 0.921519 | 0.917009 | 0.973201 | 0.866951 |
| External holdout (weeks 7–12) | 0.856851 | 0.984966 | 0.926951 | 0.923871 | 0.965495 | 0.885687 |

**Why these numbers are diagnostic, not clean evidence.** The historical
training pool was the provider **train** files (52 weeks × 6 formats), so the
artifact never trained on provider-test rows — but its *winner selection*
consumed all 12 provider test weeks (M9-LEAK-002), and both corrected splits
(test weeks 1–6 and external weeks 7–12) sit inside that selection window.
The winner's-curse contamination of the shipped artifact therefore **cannot be
removed by any re-scoring**; it can only be declared. The corrected numbers
above are (a) computed on deduplicated, contract-validated rows, (b) compared
against a selected configuration that never saw these rows at all, and (c)
still subject to the irreducible caveat that this artifact's hyper-parameter
family was picked using data overlapping this window.

Two further asymmetries, stated so no reader over-reads the comparison: the
active artifact trained on train weeks 1–52 (which include the corrected
*validation* weeks), while the corrected selected configuration trained only
on weeks 1–46; and the active artifact's training pool included the two
formats (Win32, ELF) absent from this checkout. Consequently the 0.848114 vs
0.913891 MCC gap on identical test rows is **descriptive of this run, not a
claim that a newly trained model is production-superior** — no model was
activated, no threshold changed, and no replacement was trained for serving.
The measured AUC gap between the artifact's corrected-test AUC and its
published pooled AUC is 0.009042 (policy gate 0.03 — pass).

## 14. Historical vs corrected comparison

| | Historical (published sidecar) | Corrected — selected config | Corrected — active artifact |
| --- | --- | --- | --- |
| Protocol | pooled 6-format, per-split dedup, random 90/10, selection = `max(test AUC)` | global dedup, temporal split, selection = validation MCC | same corrected rows, artifact as shipped |
| Test rows | 1,212,000 (2× duplicated, 6 formats) | 119,519 (deduplicated, 4 formats, weeks 1–6) | 119,519 (same) |
| Threshold | 0.5 (library default) | 0.46 (validation argmax MCC) | 0.5 (library default) |
| AUC-ROC | 0.994469 | 0.992563 | 0.985426 |
| MCC | 0.924455 | 0.913891 | 0.848114 |
| Accuracy | 0.962185 | 0.956919 | 0.921519 |
| F1 | 0.961926 | 0.956697 | 0.917009 |
| Precision | 0.968553 | 0.961914 | 0.973201 |
| Recall | 0.955389 | 0.951535 | 0.866951 |
| Evidence class | C (pooled), A (apk/pdf), D (latency) | corrected protocol, this run | diagnostic (§13) |

**Descriptive deltas** (`historical_vs_corrected.deltas_descriptive_only`):
selected-config test AUC − published pooled AUC = **−0.001906**; active-artifact
test AUC − published pooled AUC = **−0.009042**. Different corpora (4 vs 6
formats), different split rules (strictly temporal vs random pooled), row
cardinality (1,212,000 duplicated vs 119,519 deduplicated) and different
selection rules — the deltas describe the two numbers, they do not measure a
change in model quality.

**M3 class-A reproduction reference** (historical, all 12 test weeks, raw
2× rows, artifact `a763c06f…`): APK AUC 0.953297 / MCC 0.757971 / acc 0.878813
(n = 96,000); PDF AUC 0.980118 / MCC 0.886863 / acc 0.942333 (n = 24,000).
Against the corrected test (weeks 1–6, deduplicated): selected config APK
0.963511 / 0.790944, PDF 0.987284 / 0.894500; active artifact APK 0.957952 /
0.773521, PDF 0.986645 / 0.896707. Same ballpark, different windows and
cardinality — quoted as reference points, **not** as an improvement.

**Explicitly not claimed** (mirrored in the JSON as
`production_decision.not_claimed`):

1. the corrected metrics prove the model is production-ready;
2. the corrected protocol improves on the historical model (different data
   handling and split, so the numbers are not comparable as a gain);
3. the historical pooled test numbers were computed incorrectly (they were
   computed as written; the defect is the selection procedure around them);
4. a hyperparameter search or feature redesign was performed;
5. the historical 6-format pooled corpus was reproduced (Win32 train and ELF
   corpora are absent from this checkout).

## 15. Production decision

**Decision: `KEEP_ACTIVE_WITH_CORRECTED_EVIDENCE`** — exactly one of the four
allowed values. Review reasons: *none*. Limitation reasons: *none*. Integrity
errors: *none*. `active_model_modified = false`.

The decision is produced by policy gates **fixed in source before the run**
(`POLICY_GATES` in `scripts/ml/rebaseline_universal.py`, mirrored in the JSON
as `production_decision.policy_gates`) — policy thresholds, not statistical
claims, printed here so a reader can see the decision did not move to fit the
results:

| Gate (a priori policy) | Threshold | Observed | Result |
| --- | --- | --- | --- |
| Selected pooled test MCC ≥ review floor | 0.70 | 0.913891 | pass |
| Every test-format MCC ≥ review floor | 0.50 | min 0.790944 (APK) | pass |
| Selected external MCC ≥ review floor | 0.60 | 0.907313 | pass |
| Active-artifact external MCC ≥ review floor | 0.50 | 0.856851 | pass |
| Every external-format MCC ≥ review floor | 0.50 | min 0.777628 (APK) | pass |
| Worst test-format MCC ≥ limitation floor | 0.70 | 0.790944 (APK) | pass |
| \|active test AUC − published 0.994469\| ≤ gap | 0.03 | 0.009042 | pass |
| Test → external MCC drop ≤ gate | 0.03 | 0.006578 | pass |
| Selected test AUC ≥ floor | 0.95 | 0.992563 | pass |
| External holdout available | required | `AVAILABLE` | pass |
| Integrity: invariant holds, train/validation/test non-empty, temporal order verified, `test_access_count = 1`, `external_access_count = 1`, artifact byte-identical | all must hold | all hold | pass |

What this decision **means**: the served model `universal.xgboost v1.0`
stays exactly as it is, byte-identical and unmodified, while its evidence slot
is replaced by the corrected, reproducible numbers in this report and JSON.

What it **does not mean**: no model was retrained, activated, swapped or
re-thresholded; the corrected figures are not a "production-ready"
endorsement; the shipped artifact's *published* metrics remain
selection-contaminated (§13) and that cannot be undone for an already-shipped
artifact; the latency evidence remains class D (`worst_evidence_class = D`,
unchanged sidecar), which no part of this sprint re-measured; and the four
formats here are not the historical six (§2).

## 16. Reproducibility, verification and limitations

**Reproduce this run:**

```powershell
.venv\Scripts\python.exe -m scripts.ml.rebaseline_universal
.venv\Scripts\python.exe -m pytest tests/unit/test_ml/test_universal_model_rebaseline.py -q
.venv\Scripts\python.exe -m ruff check scripts/ml/rebaseline_universal.py tests/unit/test_ml/test_universal_model_rebaseline.py
```

| Item | Value |
| --- | --- |
| Runner | `scripts/ml/rebaseline_universal.py` (deterministic; `split_seed = 42`, early-stopping and threshold rules fixed in source; no randomness in split assignment) |
| Run metadata | `generated_utc = 2026-10-07T13:17:27Z`, wall time 917.7 s, exit code 0, full corpus (`max_rows_per_file = null`) |
| Artifacts | `experiments/universal_model_rebaseline.json` (machine-readable), this report |
| Model hash | `a763c06f3bc03798d6916c335422baa17e650c7a3889a110cf706e7fc58c7ab8` (unchanged before/after) |
| Sidecar hash | `77ada6cbeb4d92f0dd4c21d572f990c38d819a95c3b53f68538a3a61f4780769` (unchanged before/after) |
| Schema ID | `d0382dd831d6348a`, 231 features |
| Tests | 12 focused tests in `tests/unit/test_ml/test_universal_model_rebaseline.py`: dedup determinism, label-conflict exclusion, invalid-row reasons, fingerprint determinism/sensitivity, temporal boundaries, validation-only selection, validation-only threshold, single-pass guard, metric reproducibility, external-holdout availability, production-artifact bytes, report↔JSON agreement |
| Lint | Ruff 0.16.9 on the two touched Python files only (full suite deliberately not run — D: budget and scope) |
| Metric reproducibility | grid-MCC vs sklearn-MCC agree < 1e-9 for all three configurations; `metrics_report` is deterministic on fixed input (unit-tested) |

**Limitations (declared, not hidden):**

1. Four formats, not six — Win32 train and ELF corpora are absent; the pooled
   1,212,000-row historical figures remain unreproducible in-repo.
2. The shipped artifact's *published* test metrics stay selection-contaminated
   (M9-LEAK-002 cannot be undone for an already-activated model); this sprint
   adds corrected evidence beside them, it does not rewrite them. The active
   artifact's corrected scores are diagnostic for the same reason (§13).
3. Latency evidence (class D) was not re-measured — out of scope here; the
   sidecar's `worst_evidence_class = D` stands.
4. No hyperparameter search: three fixed configurations of the active model's
   family, no feature work, no synthetic data, no new downloads.
5. Temporal ordering is defined and verified on provider week labels; the
   embedded submission stamps show a sub-24-hour overlap at the test→external
   boundary (§7), disclosed rather than smoothed over.
6. `3,391` malformed-PE rows are excluded (contract refusal), which makes the
   PE multiplicity 2.004/2.009 rather than exactly 2.000 (§5) — counted, not
   imputed.

**Report ↔ JSON consistency:** `test_report_and_artifact_agree` pins the
decision, ledger counts, split counts, combined fingerprint, model hash, git
commit and both access counts across the two deliverables; the full test file
is the verification checklist for the protocol itself (§16 test list above).
