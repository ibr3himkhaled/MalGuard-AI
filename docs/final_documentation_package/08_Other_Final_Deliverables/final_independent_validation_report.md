# Govdocs1 Independent Validation & CIC-Dike Overlap Audit — Final Report

**Date:** 2026-11-12
**Scope:** Read-only audit. No retraining, no activation, no deployment, no threshold changes, no artifact modifications, no commits.
**Evidence directory:** `experiments/govdocs1_macro_robustness/audit/independent_validation_cic_dike_2026-11-12/`

---

## FINAL DECISION: **FAIL — INDEPENDENCE OR INTEGRITY VIOLATION (scoped)**

The FAIL applies **specifically to the 60-file malicious evaluation as an independence claim**: all 60 samples belong to the **training split**. It does **not** impugn the repaired artifacts themselves — the held-out test evaluation reproduces exactly and is genuine. Precise scoping in §2.4.

---

## 1. The 60-File Population: Reconstruction and Independence

Reconstructed identically to the repair run (first 60 sorted excel-malicious-pool hashes with `detected_file_type ∈ {ole_cfb, legacy_office}`, extension `.xls`), then **re-extracted fresh from disk with 60/60 SHA-256 verification** (`sixty_sample_membership.csv`).

| Membership check | Count (of 60) |
|---|---|
| Excel **training** split | **60** |
| Excel validation split (threshold-selection population) | 0 |
| Excel test split | 0 |
| Macro holdout / macro-train | 0 |
| Dike labels | 0 |
| Outside every development/evaluation population | 0 |

**Category: C. Contaminated Evaluation.** The sha-ordered union split places the 60 smallest malicious hashes wholly inside the training split. The 60/60 detection result therefore demonstrates detection of *training* samples through the canonical inference path — valuable as an end-to-end pipeline-correctness check, but **it is not independent generalization evidence and must not be cited as such**.

Reproduction fidelity: all six candidates re-scored fresh: **60/60 TP, medians match the repair-run records within ≤ 2.9e-7** (`independent_malicious_validation.json`).

## 2. What the Evidence Actually Supports

- **2.1 Held-out test evaluation (VALIDATED):** excel test split (n=1,337: 550 malicious / 787 benign), thresholds unchanged from `retraining_manifest.json`, threshold selection provably used validation data only (`retrain_repair.py::_select_threshold(y_va, …)`). Splits pairwise disjoint (0 shared SHA-256). Reproduced metrics: MCC 0.9710–0.9861, FPR 0.38–2.15%, FNR 0.37–1.65%, ROC-AUC ≥ 0.999 (`heldout_test_metrics.json`). This is the legitimate malicious-side performance evidence.
- **2.2 CIC∩Dike reconciliation (RESOLVED):** intersection = **413 unique hashes**; the historical "549" is a **row-level** count (536 word-malicious + 13 excel-malicious manifest rows; 11 unique hashes in the excel pool, 383 in the word pool). **0 excluded, 394 retained** in the pools. Both historical exclusion claims are **FALSE** (see §3).
- **2.3 Label consistency:** all 413 intersecting hashes are in Dike **malware.csv** (0 in benign.csv) — malicious-labeled on both sides, **no benign-label conflict**.
- **2.4 Consequence for the prior repair verdict:** the repair's PASS was based on the 60/60 result as "primary acceptance." Under this audit that result is downgraded to a contaminated training-sample demonstration. The repair's other pillars (canonical order fixed, regression tests 8/8, benign recomputation, production integrity) are unaffected, and the held-out test metrics provide strong genuine evidence — but the independence claim fails, hence this audit's FAIL for the independence claim.

## 3. Historical Exclusion Claims — Verdict: NOT SUPPORTED

| Claim | Source | SHA-256 reality |
|---|---|---|
| "All 549 CIC∩Dike hashes excluded from the malicious pool" | `GOVDOCS1_FINAL_PRE_ACTIVATION_VALIDATION_REPORT.md` §3 (line 54); `GOVDOCS1_MACRO_ROBUSTNESS_AND_DATA_RECONCILIATION_REPORT.md` line 123 | **0 excluded**; 394 retained (11 excel + 383 word) |
| `dike_overlap_excluded_from_malicious_pool: 0` | `final_pre_activation_evidence.json` | **Correct** — matches actual membership |

The line-54 statement is also internally incoherent (claims removal while recording the unchanged 2,909 pool). The pools correctly match the original npz-derived identities; the error was in the *claims*, not in sample handling. The repair preserved selection (no silent removal) — correct behavior; the historical reports must not be edited, and this audit documents the correction.

**Split placement of the 394 retained:** excel → 4 train / 4 val / 3 test; word → 4,781 train / 1,030 val / 1,037 test (`split_assignment_of_retained` in reconciliation JSON). No CIC∩Dike hash appears in any *benign* population.

**External-evaluation caveat:** any *external* evaluation drawn from Dike malware.csv containing those 394 hashes would be contaminated by CIC development data; cross-corpus generalization claims are invalid for those samples. This does not affect this experiment's benign populations (0 CIC membership).

## 4. Original vs Overlap-Excluded Held-Out Test Metrics

All 4 excel-pool overlapping test samples were malicious and correctly detected, so exclusion merely removes TPs (`overlap_excluded_test_metrics.json`):

| Candidate | n → n′ | MCC | FPR | FNR |
|---|---|---|---|---|
| pilot_repro_full | 1337 → 1333 | 0.9861 → 0.9860 | 0.38% → 0.38% | unchanged |
| pilot_repro_no_activex | 1337 → 1333 | 0.9845 → 0.9845 | unchanged | unchanged |
| pilot_repro_no_macro_core | 1337 → 1333 | 0.9845 → 0.9845 | unchanged | unchanged |
| macro_benign_included | 1337 → 1333 | 0.9737 → 0.9736 | unchanged | unchanged |
| no_activex_plus_macro_benign | 1337 → 1333 | 0.9768 → 0.9767 | unchanged | unchanged |
| no_macro_core_plus_macro_benign | 1337 → 1333 | 0.9710 → 0.9709 | unchanged | unchanged |

**Conclusion: the CIC∩Dike overlap does not materially affect held-out excel test performance.**

## 5. Benign Populations (Provisional Flag Rates)

- VAL_A macro holdout: n=4,218; **0 CIC hashes**; 4 Dike files, all from Dike's **benign** repo (`benign.csv`) — by-design benign data, no conflict; 0 overlap with any training/validation/test/threshold population.
- VAL_B unresolved: n=839; 0 CIC, 0 Dike, 0 development-population membership.
- Macro-free probe: n=2,000; 0 CIC, 0 Dike, 0 development-population membership.
- **Label limitation:** no AV engine on host; all benign labels are provenance + static-evidence based. Reported flagged rates (2.04% / 11.3% / 1.00% for `macro_benign_included`) are **provisional flag rates, not confirmed FPR**. VAL_B files are unresolved suspicious-hit-bearing files, not established benign.
- 0 benign-population files appear in Dike malware.csv.

## 6. Production & Artifact Integrity

- Production snapshot: **UNCHANGED**; exp-011 present and in-snapshot.
- 11 original defective artifacts: **UNTOUCHED** (SHA-256 vs pre-repair baseline).
- 9 repaired artifacts: SHA-256 **match** `retraining_manifest.json` exactly; all `is_active=false`, `experimental=true`, canonical schema declared.
- Nothing committed or pushed. (`artifact_checksums.json`, `production_integrity_check.json`)

## 7. Required Follow-Ups Before Any Independent-Review Sign-Off

1. **Re-define the malicious-side acceptance population as a truly held-out sample** disjoint from training, validation, and threshold selection (e.g., a fixed reserved subset of the test split, or newly reserved files) and re-run the 60-file-style evaluation on it — this is a reporting/evaluation change, not a retraining obligation, but it must be done to establish independent-holdout evidence.
2. Correct the historical "549 excluded" claim via dated addenda only (this report serves as the audit addendum; underlying reports stay untouched).
3. AV screening of benign populations remains the prerequisite for converting provisional flag rates into confirmed FPR.

## 8. Deliverables Index

`sixty_sample_membership.csv`, `sixty_sample_independence_summary.json`, `cic_dike_overlap_hashes.csv`, `cic_dike_overlap_reconciliation.json`, `split_membership_audit.json`, `independent_malicious_validation.json`, `heldout_test_metrics.json`, `overlap_excluded_test_metrics.json`, `benign_population_membership.json`, `production_integrity_check.json`, `artifact_checksums.json`, `audit_execution.log`, this report, plus the four audit scripts for reproducibility.

**FINAL RULE honored: strictly read-only; nothing retrained, activated, deployed, or modified.**
