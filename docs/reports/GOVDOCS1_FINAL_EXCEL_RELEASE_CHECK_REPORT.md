# Govdocs1 Final Excel Release Check — Locked Candidate `excel_macro_benign_included` (repair_v3)

**Date:** 2026-11-12
**Scope:** Narrow release check of the single locked validation-selected legacy Excel candidate, followed by a production activation recommendation.
**Evidence:** `experiments/govdocs1_macro_robustness/audit/final_excel_release_check_2026-11-12/`
**Scope honored:** no retraining, no threshold changes, no additional datasets, no candidate comparison on the holdout, no activation during the check, no Office launches or macro execution, no uploads, no commits. All historical artifacts read-only (integrity verified before/after).

---

## FINAL DECISION: **CONDITIONAL PASS — proceed to production activation of this Excel candidate only, with the stated operational limitations.**

Rationale in brief: every technical check passed — the frozen artifact is verified byte-for-byte against its freeze checksums, the schema/preprocessing/inference path is correct, the 4,218-file macro holdout is disjoint from all training/validation data, and fresh extraction reproduces the repair-era cached vectors exactly. The sole limitation is the label quality of the holdout population: it is *provisional benign-candidate*, not independently confirmed benign ground truth. That limitation does not block activation of this candidate (see §5), but it bounds the claim that can be attached to the 3.34% figure.

---

## 1. Frozen Candidate Verification — PASS

`candidate_verification.json`; artifact `experiments/govdocs1_macro_robustness/repair_v3_validation_selected_2026-11-12/model/govdocs1_repair_v3_excel_macro_benign_included_candidate.joblib`:

| Check | Result |
|---|---|
| SHA-256 matches `model_checksums.json` **and** `training_manifest.json` | ✅ |
| Algorithm | LightGBM (`LGBMClassifier`), config `lightgbm_binary` — matches locked selection ✅ |
| Validation MCC (declared, validation-selected) | 0.9846 |
| Frozen threshold | 0.0053278206903170314 (locked 0.0053; validation-selected, `selected_on="validation"`) ✅ |
| Feature schema | `document_malware_21ea8c11811f05a1`, exactly `FEATURE_NAMES[:88]`, canonical order, no duplicates ✅ |
| Preprocessing | name-based vector construction in canonical order (`repair_lib.vec_canonical`); no scaling/other transforms; inference remaps columns by `CANONICAL_LIST.index(name)` ✅ |
| Markers | `is_active=False`, `experimental=True` (unchanged during this check — no activation performed here) ✅ |

## 2. One-Time Macro Holdout Evaluation — PASS (with label caveat)

Population: the existing 4,218-file Govdocs1 macro-bearing `.xls` holdout (macro-benign follow-up screening), evaluated **only** for this locked candidate at the frozen threshold, unmodified.

- **Independence:** 0/4218 hashes appear in the excel or word train/validation split manifests; 0/4218 in the 2,000-file macro-train pool. Verified before inference.
- **Result:** **141 / 4,218 flagged = 3.34% FPR** against provisional benign-candidate labels.
- **Scores:** min 1e-06, median 2.4e-05, p75 9.9e-05, p95 0.001571, p99 0.2258, max 0.999262, mean 0.008055.
- **Distribution vs threshold (0.00533):** the bulk of the population sits far below the threshold — 95% of holdout scores ≤ 0.0016, i.e. ~3× below the decision boundary. Flagged samples are a distinct high-score tail (top scores 0.9993, 0.9989, 0.9975, 0.9968, 0.9961 …), consistent with genuinely macro-active/ambiguous files rather than a miscalibrated boundary.
- **Extraction failures / skipped files:** 0 in this evaluation. (The original repair-era extraction of the macro population recorded failures in `repair_v2/cache/fail_macro_benign.json`; those files were never part of the 4,218 holdout vectors. This check introduced no new failures or skips.)
- **Scope:** the other eight repair_v3 candidates were **not** evaluated on this holdout; no threshold or configuration change was made from these results.

**Label caveat (explicit):** the holdout labels are *provisional benign-candidate* labels from the macro-benign follow-up screening (hash-verified macro-bearing `.xls` files classified `benign_macro_candidate`). They are **not** independently confirmed benign ground truth. The 3.34% figure is an upper-bound FPR *estimate* under those labels; some flagged files may in truth be benign (false positives) and, in principle, mislabeled active content could exist in the "benign" pool. This is a labeling-quality limitation, not a model or pipeline defect, and it is the basis for the conditional (rather than unconditional) PASS.

## 3. Feature Extraction Sanity Check — PASS

`feature_extraction_sanity_check.json` — 5 fresh hash-verified extractions per group (15 files total), each re-extracted twice:

| Group | Extracted | Min nonzero features | Deterministic | Matches repair-era cached vector | Errors |
|---|---:|---:|---|---|---:|
| Macro-bearing benign-candidate `.xls` | 5/5 | 19 | ✅ bit-exact | ✅ | 0 |
| Macro-free `.xls` | 5/5 | 12 | ✅ bit-exact | ✅ | 0 |
| Malicious `.xls` | 5/5 | 15 | ✅ bit-exact | ✅ | 0 |

- Expected feature count (88) and canonical ordering verified per vector (name-based construction, schema `21ea8c11811f05a1`).
- No all-zero vectors (min 12 of 88 features nonzero), no NaN/Inf, no extraction exceptions, no missing values.
- Deterministic repeated extraction: bit-exact in all 15 cases.
- Fresh extraction equals the repair_v2 cache rows byte-for-byte for every sampled hash — confirming that the training/holdout cache and today's inference path use identical extraction semantics. (An initial false "cache mismatch" flag was a checker indexing defect in this audit's probe, corrected and re-run; no data or artifact was changed.)

Sample hashes, per-vector nonzero counts, top-feature values, and paths are recorded in the JSON.

## 4. Production & Artifact Integrity — CLEAN

`production_integrity_check.json`: production snapshot **UNCHANGED**; exp-011 present; the frozen v3 candidate's checksum is identical before and after the holdout evaluation; nothing committed or pushed.

## 5. Activation Recommendation

**CONDITIONAL PASS — recommend immediate production activation of this Excel candidate** (`govdocs1_repair_v3_excel_macro_benign_included`, LightGBM, threshold 0.0053278206903170314), subject to these operational limitations:

1. **Label provenance must travel with the metric.** Any published FPR for this model on the macro holdout must state "3.34% (141/4,218) against *provisional benign-candidate* labels, not independently confirmed ground truth."
2. **The flagged 141 files merit analyst triage as an operational step**, not as model tuning: they are the high-score tail of the holdout and likely contain genuinely macro-active or ambiguous documents. Triage results may inform a future, separately authorized label-quality review — they must not trigger threshold changes or retraining under this decision.
3. **Excel candidate only.** Word AI remains **inactive** — it has not received an equivalent release check, and no activation is recommended here.
4. Activation itself is a separate, explicitly authorized operation; this check deliberately did not activate anything.

No further optional experiments or additional datasets are requested. If activation is approved, the exact artifact, checksum, schema id, and threshold above are sufficient for a verifiable, reproducible deployment.
