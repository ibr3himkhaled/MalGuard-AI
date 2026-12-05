# Govdocs1 Final Held-Out Malicious Validation (550-Target) — Final Report

**Date:** 2026-11-12
**Scope:** Evaluation-only audit of the existing repaired Excel candidates on the existing Excel test split. Strictly read-only: no retraining, no threshold changes, no artifact modification, no activation, no commits.
**Evidence directory:** `experiments/govdocs1_macro_robustness/audit/final_heldout_malicious_validation_550_2026-11-12/`

---

## FINAL DECISION: **FAIL — TEST INDEPENDENCE OR MODEL VALIDATION FAILURE (scoped)**

The FAIL applies to one specific, code-verified finding: **the repaired training pipeline selected each variant's best configuration (1 of 3 fixed configs) using TEST-set MCC**, deviating from the original experiment's validation-based selection. Everything else requested by this mission is clean and reproduces exactly (§2–§7). This is an evaluation-methodology defect inherited from the repair run — not a model-quality or artifact-integrity problem — but under the decision framework ("Test data influenced threshold or model selection") a PASS cannot be issued, and the earlier audits (including the independent-validation audit) failed to flag it.

---

## 1. Population Reconstruction — Mission Premise Discrepancy (documented, not silently adopted)

The authoritative `split_manifest_excel.csv` shows the Excel test split contains:

| Mission statement | Authoritative split manifest |
|---|---|
| 550 malicious / 787 benign | **547 malicious / 790 benign** (macro_benign test rows: 0; total 1,337) |

Per the mission's own instruction, the count was investigated rather than silently adopted: the manifest, the repair's `retraining_manifest.json` test metrics (e.g., tp 538 + fn 9 = 547 malicious), and the previous audit's reproduction all agree on **547 malicious / 790 benign**. The 550/787 premise is incorrect; the manifest count is authoritative and was used without modifying any population. The deliverable `malicious_test_550_manifest.csv` therefore contains the 547 actual test malicious samples (all metadata per sample), and the discrepancy is recorded in `malicious_test_550_hash_verification.json`.

**Verification:** 547/547 files found on disk, 547/547 SHA-256 re-verified from file contents, 0 missing, 0 mismatches, 0 duplicate identities, 0 samples assigned to another split. Extraction determinism: bit-exact re-extraction of 20 spread samples.

## 2. Test Independence — CLEAN

All 547 hashes: **0** overlap with the Excel training split, **0** with the validation split (= the threshold-selection population), **0** with the macro-train pool or macro holdout, **0** with any Word pool (computed, not assumed), **0** govdocs-inventory cross-duplicates; 547/547 in the test split; 547/547 disjoint from training and validation.

## 3. Selection-Bias Audit — Category C (the FAIL finding)

Code-inspection evidence (`test_selection_bias_audit.json`):

- **Threshold selection: CLEAN.** `_select_threshold(y_va, prob_va)` (`retrain_repair.py:136–142, 455`) receives validation-split arrays only. Test never entered threshold selection.
- **Config selection: CONTAMINATED.** `retrain_repair.py:451–459`: for each variant, `met = _binary_metrics(y[te], …)` and `score = (met["mcc"], …)` drive the best-config choice. The original methodology (`scripts/ml/cic_trap4phish_train.py:326`, "stage 4 select on VALIDATION MCC") selects by validation MCC. **The repair deviated from the preserved-methodology requirement and let test performance choose the config.**
- Hyperparameters: 3 fixed configs defined a priori; no other test-driven tuning. No post-test sample removal (pools match original identities exactly).

Consequences: recorded test MCCs are a max-of-3-configs on test and are mildly optimistic; the test split cannot be described as fully untouched by model selection. This also means the previous independent audit's `heldout_test_metrics.json` inherited the contamination without flagging it — that audit's omission is hereby documented.

## 4. Malicious-Side Evaluation (n=547, fresh hash-verified extraction, declared canonical path)

| Candidate | Samples | TP | FN | Detection Rate | FNR | Threshold |
|---|---:|---:|---:|---:|---:|---:|
| pilot_repro_full | 547 | 541 | 6 | 98.90% | 1.10% | 0.9834 |
| pilot_repro_no_activex | 547 | 540 | 7 | 98.72% | 1.28% | 0.9842 |
| pilot_repro_no_macro_core | 547 | 541 | 6 | 98.90% | 1.10% | 0.9646 |
| macro_benign_included | 547 | 538 | 9 | 98.35% | 1.65% | 0.0341 |
| no_activex_plus_macro_benign | 547 | 540 | 7 | 98.72% | 1.28% | 0.0312 |
| no_macro_core_plus_macro_benign | 547 | 545 | 2 | 99.63% | 0.37% | 0.1488 |

Score distributions (min/median/p95/max and quartiles) per candidate in `candidate_550_score_distributions.json` (e.g., `pilot_repro_full`: min 0.9730, median 1.0000).

## 5. Full 1,337-Sample Test Reproduction — EXACT MATCH

Fresh hash-verified extraction of all 1,337 test samples (547 malicious from I:, 790 benign from E:). All six candidates reproduce the previous audit's `heldout_test_metrics.json` with **exact confusion-matrix match and metric differences ≤ 1e-9** (`previous_metrics_reconciliation.json`: `all_reproduced = true`):

| Candidate | TP | FP | TN | FN | MCC | FPR | FNR | ROC-AUC |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| pilot_repro_full | 541 | 3 | 787 | 6 | 0.9861 | 0.38% | 1.10% | 0.99893 |
| pilot_repro_no_activex | 540 | 3 | 787 | 7 | 0.9845 | 0.38% | 1.28% | 0.99898 |
| pilot_repro_no_macro_core | 541 | 4 | 786 | 6 | 0.9845 | 0.51% | 1.10% | 0.99922 |
| macro_benign_included | 538 | 8 | 782 | 9 | 0.9737 | 1.01% | 1.65% | 0.99917 |
| no_activex_plus_macro_benign | 540 | 8 | 782 | 7 | 0.9768 | 1.01% | 1.28% | 0.99911 |
| no_macro_core_plus_macro_benign | 545 | 17 | 773 | 2 | 0.9710 | 2.15% | 0.37% | 0.99913 |

## 6. Feature Schema & Inference Validation — PASS

- Schema `21ea8c11811f05a1`; extraction name-based over `FEATURE_NAMES[:88]`; no NaN/Inf.
- Full-feature variants: exactly canonical 88; ablated variants: canonical **subsequences** (87 = no_activex; 77 = no_macro_core), no reordering, no unknown names (`feature_schema_validation.json`).
- Inference determinism: 3× repeated full-batch predictions + row-shuffled batch-invariance probe → max |diff| = **2.22e-16** (single-ULP float division noise in one random-forest probability; bit-level `array_equal` on 547 rows flagged this, corrected by an explicit ULP-tolerance probe). Practically deterministic. The initial run's "canonical=False / determinism=FAIL" flags were checker defects (88-required for ablated variants; bit-exact equality demand), corrected with no artifact modification.

## 7. CIC/Dike Overlap Transparency

Of the 547 test malicious: 547 in CIC, **4 in Dike** (of the 11 excel-pool CIC∩Dike hashes overall; the other 7 fall in other splits), 543 exclusive to CIC, 0 exclusive to Dike, 0 neither. All Dike-side memberships are Dike **malware.csv** (label-consistent; no benign-label conflict).

Primary metrics preserve the original split exactly. Overlap-excluded secondary (reporting-only): removing the 4 Dike-overlapping malicious samples changes n to 1,333 and shifts only TPs (e.g., `pilot_repro_full` MCC 0.9861 → 0.9860) — **not material**. Cross-corpus overlap does not invalidate the internal held-out split but does limit independent cross-corpus generalization claims.

## 8. Production & Artifact Integrity — CLEAN

- Production snapshot: **UNCHANGED** (before/after evaluation identical); exp-011 present and in-snapshot.
- 11 original defective artifacts: **UNTOUCHED**. 9 repaired artifacts: SHA-256 **match** `retraining_manifest.json` exactly, all `is_active=false`, `experimental=true`, unchanged by this evaluation (`artifact_checksums.json`, `production_integrity_check.json`).
- Nothing committed or pushed. All evaluation outputs stored in the new audit directory only.

## 9. Decision Rationale and Path Forward

Everything quantitative requested by this mission passed: 547/547 verified, full independence from training/validation/threshold data at the sample level, exact reproduction of all previously reported test metrics, correct schema and inference path, and clean production integrity. The single disqualifying finding is the code-verified test-influenced config selection (§3), which the decision framework does not permit to be converted into a PASS.

Required remediation (evaluation-level, not necessarily retraining-level, to be decided by independent review):

1. Re-select each variant's configuration by **validation MCC** (as the original methodology prescribes) — this can be done by re-running the fixed-config comparison on validation data only; any resulting artifact updates must follow the established read-only/repair-directory protocol.
2. Re-state all test metrics as *post-validation-selection* results; the current test MCCs are max-of-3 on test and must be labeled as such wherever cited.
3. Amend the prior independent-validation audit with a dated addendum noting its `heldout_test_metrics.json` inherited this contamination.

**FINAL RULE honored: evaluation-only; nothing retrained, activated, deployed, or modified.**
