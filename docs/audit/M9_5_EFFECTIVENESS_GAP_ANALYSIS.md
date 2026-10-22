# M9.5 — Detection Effectiveness Gap Analysis

**Date:** 2026-10-22
**Baseline:** branch `main`, HEAD `4c12614` (M9_4_DETECTION_BOUNDARY_HARDENING), clean
tree, 36 commits ahead of origin/main, nothing pushed. Read-only sprint: no
production code changed, no test changed, no model/schema/threshold touched.

**One-line conclusion:** the pipeline's *correctness* is well verified; its
*effectiveness* is measured only at the ML level on feature rows for two
formats (class A, provenance-bound). Everything beyond that — raw-file
end-to-end behavior, calibration, false-refusal risk, malformed-real-file
behavior — is **UNMEASURED and BLOCKED** on the same small set of owner
decisions. The highest-value next action is therefore an owner decision, not a
code sprint.

---

## 1. Evidence inventory (Workstream A)

| # | Artifact (path) | Date/version | Level | Data type | Authorization for reuse | Directly supports | Does **not** support | Status |
| - | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `docs/ml/METRIC_PROVENANCE.md` | 2026-09-27/28 (M8/M9) | ML | metadata (per-metric evidence classes A–D) | documentation only | classification of every sidecar metric; digest binding; recorded defects | any deployment-performance claim; PE/other-format discrimination | current |
| 2 | `models/xgboost_v1.0.json` (+ `lightgbm_v1.0.json`, `random_forest_v1.0.json`) | provenance-stamped M8 | ML | model sidecar metadata | metadata only | per-format class-A keys; `split_description`; defect block; artifact digests | calibration; raw-file behavior; latency (class-D throughput) | current; re-verified this sprint |
| 3 | `docs/audit/evidence/m3/heldout_split_metrics.json` + `evidence/m3/MANIFEST.md` | M3 (2026-09) | ML | feature rows (held-out split), class-A | **authorized for split reproduction only** | pdf 24,000 rows / apk 96,000 rows: accuracy/AUC/F1/MCC, confusion cells | anything about raw files or end-to-end behavior | current, CI-re-verified |
| 4 | `docs/audit/evidence/m9/pdf_evaluation.json`, `apk_evaluation*.json` | M9 (2026-09-27) | ML | reproduction artifacts (recorded vs reproduced, Δ=0.0) | metadata only | bit-identical reproduction of class-A metrics from digest-bound artifact | nothing beyond what artifact 3 covers | current |
| 5 | `docs/audit/M9_COMPLETION_REPORT.md` | 2026-09-27 | audit | metadata | documentation | G9 closed; 2× row duplication; selection-leak source line; P-1 training-entrypoint defect | — | current |
| 6 | `docs/ml/DATA_LEAKAGE_AUDIT.md`, `docs/ml/DATASET_CARDINALITY_CORRECTION.md` | M9/M9.1 | ML/audit | metadata + row-level scans | documentation | deduplication Δ=0.0; distinct n = 320,000 (pdf test 12,000 / apk test 48,000) | new CIs/power claims (effective n changed; none recomputed) | current |
| 7 | `docs/audit/M9_1_COMPLETION_REPORT.md`; `malguard/eval/*`; `tests/unit/test_eval/*` | 2026-10 (M9.1) | component/eval | synthetic + split-reproduction harness | class-A split harness only | benchmark-manifest honesty; unresolved≠TN; synthetic≠real | new real-data runs | current |
| 8 | `docs/audit/evidence/m9/synthetic_fixtures/*`, `tests/fixtures/*`, `docs/ml/FABRICATED_VECTOR_CHARACTERIZATION.md` | M9.2 (2026-10) | component (synthetic) | synthetic fixtures | synthetic characterization only | which poisoned inputs produce contract-shaped vectors that reach inference; no raw corpus anywhere | any real-world detection rate | current |
| 9 | `docs/evaluation/FABRICATED_VECTOR_EVALUATION_AUTHORIZATION.md` | M9.2 | governance | metadata | the authorization record itself | no authorized real-data evaluation; §4 prerequisites 1–4 | — | current |
| 10 | `docs/evaluation/REFUSAL_GATE_DECISION_MEMO.md` | M9.2/M9.3 | governance | metadata | — | "more authorized evaluation required; no production change"; open questions (structural validation, false-refusal risk, labels) | — | current |
| 11 | `docs/evaluation/DATASET_READINESS_CONTRACT.md` v1.0.0; `malguard/eval/readiness.py` + 16 tests | M9.3 | component | enforced gate (synthetic tests) | — | fail-closed readiness metadata enforcement | grants any permission to run a real experiment | current |
| 12 | `docs/evaluation/LABELING_AND_DERIVATIVE_POLICY.md` | M9.3 | governance | **PROPOSED, not approved** | — | vocabulary the readiness gate anticipates | any labeling action | current, explicitly unapproved |
| 13 | `docs/evaluation/PRE_EVALUATION_PLAN.md` | M9.3 | governance | plan + P1–P10 checklist | — | experiment cannot run with current resources; owner dependencies | — | current |
| 14 | `docs/audit/M9_4_COMPLETION_REPORT.md`; `tests/unit/test_ml/test_schema_guard.py` | 2026-10-22 (M9.4) | component | synthetic tests | — | schema gate refuses all non-representable values; boundary integrity | detection accuracy | current |
| 15 | `docs/ml/CALIBRATION_STATUS.md` | 2026-10-21 | ML/audit | statement of absence | — | no calibration procedure or metric exists anywhere | any confidence-as-probability reading | current |
| 16 | `malguard/ml/compatibility.py`; `malguard/ml/routing.py` + routing tests | current | component | code + tests | — | which model may answer which format; documented fallbacks | — | current |
| 17 | `tests/integration/*` (honest verdicts, supported types, analysis status), `tests/unit/test_common/test_verdict.py` | current | end-to-end (synthetic) | synthetic | — | four-state verdict consistency; refused≠clean; unsupported formats refused | detection accuracy | current |

**Runtime model deployment (verified this sprint):** one active universal
`xgboost_v1.0.joblib` (digest `a763c06f…8c7ab8`); PE uploads routed per-subtype
via capability records, with the documented `NO_PE_CAPABILITY`→universal
fallback; LightGBM/RF registered but inactive; Win32/Win64 and document-format
candidate models exist only as experimental, explicitly inactive (verified by
`test_win32_model_routing.py`, `test_routing_validation.py`).

## 2. Five dimensions of effectiveness (Workstream B)

**A. Pipeline correctness — VERIFIED.** Analyzer routing (content-first
detector; unknown refused), the feature-schema gate (required keys; refusals
for non-numeric, non-finite and out-of-range values; optional zero-fill
recorded and not misrepresented as observed), model-compatibility and PE
subtype routing + deployment (`is_active`) gates, four-state verdict semantics
(single source on `AnalysisResult.verdict`), persistence transitions and
refused/failure accounting, and analysis-store/API consistency are each pinned
by current tests (M9.4 report §2; M7/M10 suites; 51+29 focused test results in
M9.4). Scope note: *correctness of behavior contracts*, not accuracy.

**B. Feature quality and coverage — VERIFIED (mechanics) / PARTIALLY MEASURED (coverage).**
- Mechanics: the universal contract (v1.0.0, 231 features, 55 required / 176
  optional zero-filled) is pinned by tests; observed vs defaulted values are
  distinguished (`zero_filled` in the compatibility report; the vector gate
  refuses missing required keys).
- Coverage: APK/PDF corpora carry 193 of 231 keys (38 PE-only keys absent,
  documented in M9); flat `extract` coverage is asserted by the feature-parity
  tests. What is *not* measured: how often real-world PDFs/APKs parse
  sufficiently vs truncate; that needs raw files (BLOCKED).
- The M9.2 fabricated-vector characterization stands: a partial signature
  match yields contract-plausible vectors *at the runtime gate today* — a
  documented, deliberate limitation (the manufactured-vectors-from-workbooks
  case and its family; not addressed by thresholds/`is_pe` handling by
  explicit constraint).

**C. Model discrimination — MEASURED (pdf/apk, ML level, feature rows) / UNMEASURED (other formats) / with a recorded bias caveat.**
- Class A (authorized, digest-bound): PDF test accuracy 0.94233, ROC-AUC
  0.98012, MCC 0.88686 (24,000 rows; 12,000 distinct); APK test accuracy
  0.87881, ROC-AUC 0.95330, MCC 0.75797 (96,000 rows; 48,000 distinct) —
  reproduced bit-identically in-repo and re-asserted by the test suite
  (`test_m8_provenance.py`).
- Bias caveats recorded on the artifact and standing: the chosen model was
  selected by `max(auc_roc)` **on the test set**, so these are the maximum of
  three optimistic estimates (cannot be fixed without retraining — out of
  scope); pooled six-format figures (e.g. accuracy 0.96218, AUC 0.99447) are
  class C (not reproducible; four of six formats absent) and withheld from
  display by the `metric_display` policy.
- These metrics are **ML-level on feature rows**. They say *nothing* about raw
  file parsing, malformed-file behavior, or the end-to-end verdict a user
  receives for a real file (that path includes the fabricable-vector case and
  the PE fallback, both UNMEASURED).

**D. Confidence reliability — UNMEASURED / BLOCKED (for any policy use).**
Correctness-verified ingredients only: raw positive-class `predict_proba`
flows unchanged to the UI and bounds exactly one risk-engine term (explicitly
not a severity). No calibration subset, procedure, reliability curve, ECE or
Brier score has ever been measured (CALIBRATION_STATUS, re-verified this
sprint). Measuring it would be a *new metric* on the held-out split rows; the
current protocol authorizes those rows for discrimination-metric reproduction
only, so any calibration measurement requires a protocol amendment.

**E. End-to-end operational effectiveness — PARTIALLY MEASURED / the rest UNMEASURED & BLOCKED.**
Component-level: verdict/persistence/API consistency, refusal handling,
unsupported-format refusal, analyzer failure handling — VERIFIED (synthetic,
end-to-end integration). Outcome rates on *real* files — real detection
coverage, FP/FN behavior, refusal rates on legitimate files, inconclusive and
failure rates — **UNMEASURED**: no authorized raw-sample corpus exists in the
repository. This is the exact finding M9.2 recorded; it is unchanged.

## 3. Metric interpretation table (Workstream C)

| Figure | Value | Source / provenance | Class | Level | Data type | Supports | Does **not** support | Known limitations | Superseded? |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| PDF test accuracy | 0.9423333333333334 | sidecar `provenance.metrics.pdf_test_accuracy`; evidence `evidence/m3/heldout_split_metrics.json`; reproduced Δ=0.0 (`evidence/m9/pdf_evaluation.json`, `test_suite/test_m8_provenance.py`) | **A** | ML (feature rows) | EMBER2024 labeled feature rows, held-out test split | "the shipped artifact separates labeled feature-row pdf samples at this rate on this split" | end-to-end detection for a real PDF file; calibration; current deployment guarantees | evaluation on 24,000 rows (12,000 distinct); selected-by-test-split bias recorded | No — re-verified current |
| PDF test ROC-AUC | 0.9801176388888889 | same | **A** | ML | rows | ranking separation on the split | a calibrated probability; an FP-rate claim | same bias; ROC-AUC is threshold-free | No |
| PDF test MCC | 0.8868629431063326 | same | **A** | ML | rows | imbalance-robust agreement | — | same bias | No |
| APK test accuracy | 0.8788125 | analogous APK entries | **A** | ML | rows (96,000; 48,000 distinct) | same as PDF | same | same | No |
| APK test ROC-AUC | 0.9532965442708333 | same | **A** | ML | rows | ranking separation | calibration / FP-rate claims | same | No |
| APK test MCC | 0.7579709196157741 | same | **A** | ML | rows | class-imbalance-robust agreement | — | same | No |
| FP/FN cells (from documented confusion matrices, `evidence/m3/MANIFEST.md`) | PDF: TP 10,886 / FP 270 / TN 11,730 / FN 1,114. APK: TP 41,458 / FP 5,092 / TN 42,908 / FN 6,542 (= published F1) | documented artifact | A-derived (arithmetic on published cells; **no new evaluation executed**) | ML | rows | rate-level reading (deduplication is uniform, so rates are invariant; Δ=0.0 verified separately) | raw-file FP/FN behavior | identical bias caveat to the headline metrics | No |
| Pooled accuracy 0.96218 / AUC 0.99447 (6 formats, 1,212,000 rows) | sidecar top-level `metrics` | **C** | ML | rows | attribution to the historical training run only | any per-format or current claim | training pipeline no longer runnable; 4 of 6 formats absent; withheld from display | not overridden — retained, class-labeled |
| `inference_speed_ms_per_sample` | sidecar | **D** | ML | rows | batch-amortised throughput only | latency | mislabeled; rendered samples/s with qualifier | unchanged by design |

**What the repository establishes about the historically quoted figures:**
dataset and split = EMBER2024 `*_test.jsonl` held-out splits, hash-verified,
never trained on; evaluation level = ML only, per format, on feature rows;
n = 24,000/96,000 rows (12,000/48,000 distinct samples), balanced classes;
labels = EMBER native provenance via the authorized split-reproduction use;
malformed raw files = **not covered** (row corpora, no raw samples);
deployment claims = **not supported** (selection bias recorded at class level);
calibration = **not measured** (figures are discrimination metrics);
supersession = the class-A per-format values remain the quoted ones and are
CI-re-verified; pooled figures remain class C; both caveats travel with every
opportunistic display via `metric_display`.

## 4. Gap register (Workstream D)

Ranked by information gain per owner decision, dependency order, and
feasibility. Candidate gaps were merged where one dependency blocks several
questions; no invented scores.

| # | Gap (merged) | Missing evidence | Type | Dependencies | Safest next action | Acceptance criteria | Restricted-data-free? | Owner approval? |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **GAP-1** | **Governance cluster: authorized labeled raw-sample corpus + approved labeling/derivative policy + protocol amendment + validation/final split separation** (candidates 1, 2, 3, 4 — one dependency set, not four sprints) | any raw-sample evidence at all; an approved labeling rule; an amended protocol; declared split roles | governance (+ engineering for ingest) | none external except the owner | resolve P1 (corpus), P2 (adopt the proposed policy), P6 (protocol amendment) per `PRE_EVALUATION_PLAN.md` | P1–P10 pass; readiness gate accepts a real record set | no (P1 inherently needs authorized data) | **yes — this is the blocking decision** |
| **GAP-2** | **Confidence calibration measurement** (candidate 8) | any calibration metric; a calibration-authorized use of held-out rows | measurement + governance | GAP-1 not required; blocked only on a protocol amendment naming calibration as authorized use, since the rows exist in-repo | owner adds calibration (reliability/ECE/Brier per model) to the authorized-use list; then a harness run in the existing evaluation style | documented ECE/reliability per model enables a UI-wording decision (the current wording is verified-safe because nothing is claimed) | measurement yes (rows exist; reuse occurs only after authorization) | **yes (protocol amendment)** |
| **GAP-3** | **Per-format structural-validation reliability** (candidate 10) | a documented, evidence-bearing validator per format; its FP-on-valid and TP-on-invalid rates | engineering for the mechanism; measurement BLOCKED | GAP-1 for measurement; no gate implementation (M9.2 memo stands) | design the validator + `structural_evidence` conventions the readiness gate can accept (already anticipated by the M9.3 contract) | mechanism documented and unit-tested on synthetic files; measurement awaits GAP-1 | partially (mechanism yes, reliability no) | mechanism: no; reliability: yes (via GAP-1) |
| **GAP-4** | **Raw-file end-to-end effectiveness + fabricated-vector impact** (candidates 5, 7 merged) | real-file verdict/outcome distributions; how fabricable vectors behave in practice vs characterization | measurement | GAP-1 (+ GAP-3 for honest stratification) | run the P1–P10-gated experiment once GAP-1 resolves | the eight measurement lanes of `PRE_EVALUATION_PLAN.md` | no | via GAP-1 |
| **GAP-5** | **False-refusal risk for legitimate inputs** (candidate 6) | labeled valid-file evidence + measured refusal rates | measurement | GAP-1 + GAP-3 | same experiment, pre-registered acceptance criteria (no zero-false-refusal claims from finite samples) | named per-format acceptance targets chosen with the owner | no | via GAP-1 |
| **GAP-6** | **Training-entrypoint P-1** (part of candidate 12 going forward): `train_universal.py` cannot be re-run safely (schema inferred from first record; would build a 193-feature model; writes `models/` in place) | a durable replacement entrypoint bound to `universal_schema.FEATURE_NAMES` | engineering + governance (the script currently creates a *dangerous reproducibility dead-end*, which blocks any future retrain) | documented owner decision (changing "what the script produces relative to the artifacts it explains" was deliberately deferred in M9.1) | owner approves the replacement entrypoint as a contract-safe rebuild path | a safe, schema-bound retrain path exists and is exercised without touching active artifacts | yes | **yes** |
| **GAP-7** | **Feature default/imputation provenance** (candidate 9) | none material — documented as designed: missing-value policy pinned in the contract, zero-fill matches the training pipeline, required keys hard-enforced at inference | documentation-level | none | none (record as VERIFIED) | n/a | yes | no |
| **GAP-8** | **Reproducibility of historical metrics** (candidate 12) | **resolved** — class A bit-identical, CI-gated | resolved | — | none | achieved | — | — |
| **GAP-9** | **Model coverage vs analyzer coverage** (candidate 11) | none material: 8 of 11 analyzer families are static-only *by documented design*, refusals are honest and tested; candidates exist but stay inactive | documented design | owner decision when activating any candidate (M9.1/M12 activation rules) | none until the owner requests activation | n/a | yes | only if activation desired |

## 5. Primary next action (Workstream E)

**Outcome: GOVERNANCE-BLOCKED.** No engineering-ready defect is outstanding
(M9.4 closed the one demonstrated one), no evaluation is authorized beyond the
already-completed class-A reproduction, and no material evidence
inconsistency exists to reconcile (the known deltas — deduplication Δ=0.0,
scope-string 2× inflation, pooled-figure class C — are already documented and
CI-enforced). **No M9.6 implementation sprint is recommended** until an owner
dependency resolves.

### Owner-dependency checklist (actionable)

1. **[blocks GAP-1 → 4, 5]** Decide the authorized raw-source path: identify an
   authorized labeled raw PDF/APK corpus (or license one) and approve its
   acquisition/ingestion into the readiness gate (P1).
2. **[unblocks labeling]** Approve or amend `LABELING_AND_DERIVATIVE_POLICY.md`
   (currently PROPOSED, explicitly unapproved) — P2.
3. **[blocks GAP-1 and GAP-2 separately]** Approve the protocol amendment
   (P6). Two separate authorizations travel in it: (a) the raw-file end-to-end
   evaluation, (b) — if wanted — **calibration measurement on the existing
   held-out split rows** (GAP-2), which is the only blocked measurement that
   needs *no* new data.
4. **[unblocks GAP-6]** Decide whether to fund/approve the contract-safe
   replacement training entrypoint (P-1).
5. **[optional]** Decide whether any experimental candidate (Win32 document
   models, ELF/script/document candidates) should be activated — all refusals
   currently honor documented design.

### Work that can safely continue while blocked

* Synthetic-fixture characterization (no real-data claims).
* GAP-3's validator *mechanism*: design + synthetic unit tests for per-format
  structural validation conventions that feed the readiness gate — explicitly
  not a gate, and no reliability claims.
* Further hardening strictly on demonstrated-correction evidence (M9.4 style).
* Keeping the evaluation/readiness suite green; documentation.

### Objective criteria for re-entering an implementation/evaluation phase

* GAP-1 resolved → execute the P1–P10-gated evaluation plan as written.
* GAP-2 authorization granted → a calibration harness run under the existing
  evaluation protocol style (rows, parity-checked, digest-bound artifact; no
  new framework).
* A newly demonstrated correctness defect with a reproduction → engineering
  per M9.4 discipline (narrow fix + regression test).

Everything above is label-consistent: no accuracy, false-positive-rate or
calibration claim is made beyond the class-A figures' documented scope, and no
number on this page was recomputed from held-out data (the FP/FN cells are
arithmetic on documents already published in-repo).
