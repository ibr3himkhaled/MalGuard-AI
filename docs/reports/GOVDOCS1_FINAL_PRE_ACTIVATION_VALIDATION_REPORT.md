# Govdocs1 Final Pre-Activation Validation Report

**Date:** 2026-11-12 · **Candidate:** `govdocs1_macro_robustness_legacy_excel_macro_benign_included_candidate`
**Evidence:** `experiments/govdocs1_macro_robustness/audit/final_pre_activation_2026-11-12/`
**Scope:** read-only inspection; no retraining, no activation, no downloads; static analysis only.

---

## Decision: **FAIL**

A concrete technical defect prevents activation: **the training feature matrix mixed two different column orders**, so the model's declared feature order does not describe its malicious-side semantics. At inference with the declared order, real malicious documents score ~0 (near-100 % false-negative rate). Details below.

---

## 1. Feature extraction sanity check — extraction itself is VALID

Verified on 6 macro-free `.xls`, 6 benign macro-bearing `.xls` (quarantine), 6 CIC malicious excel files (SHA-256 matched to the CIC manifest on disk):

| Check | Result |
|---|---|
| Feature count | 88, identical to artifact `feature_names` (same name set) |
| NaN / Inf | 0 / 0 in all 18 samples |
| All-zero vectors | 0 (12–25 nonzero features per file; no all-zero sample occurred) |
| Repeated extraction identical | Yes, 18/18 byte-identical vectors |
| Macro-bearing vectors meaningful | Yes — e.g. `ole_macro_stream_count_log1p`, `ole_vba_marker`, `ole_mbd_stream_count_log1p` populated |
| No extraction exceptions | Yes |

**However**, the sanity scores exposed the defect: the 6 CIC malicious samples scored ≈ 2.05e-05 (below the 0.99998 threshold), same as benign samples. Root-cause analysis follows.

## 2. Root cause: column-order mismatch between benign and malicious training blocks

- The CIC feature file `document_malware_features.npz` stores `X` in **canonical schema order** (`malguard.ml.document_malware_schema.FEATURE_NAMES[:88]`, schema id `21ea8c11811f05a1`).
- Fresh extraction (used for the benign side) was assembled in **alphabetically sorted key order** (`sorted(features.keys())`), which differs from schema order in **85 of 88 positions**.
- `phase5_features_train.py` (original pilot) and `phase56_followup.py` (retrained candidates) both concatenated these two blocks without remapping the npz columns by feature name. The artifact's `feature_names` records the sorted order.

**Quantified impact (60 real CIC malicious CFB excel files, hashes verified):**

| Scoring direction | Flagged | Median score |
|---|---:|---:|
| Artifact declared order on fresh extraction (the inference-correct direction) | **0 / 60** | 1.6e-05 |
| Schema order (the accidental training-time malicious-block order) | 60 / 60 | 0.99998 |
| Training-time npz rows (same permutation) | 60 / 60 | 0.99998 |

The same defect is present in **all six excel variants and the pilot `legacy_excel` artifact** (pilot: 0/60 flagged in declared order, 60/60 on npz rows). The benign-side results reported previously remain valid — benign populations were scored consistently with the benign (sorted-order) block — but the models are **not deployable malware detectors in the declared-order inference path**: they would miss essentially all real malicious CFB excel documents. (The exp-011 production-lineage candidate is unaffected: it was trained wholly on npz-order data and remaps columns by name.)

Training-time test metrics (MCC 1.000) were internally self-consistent (test malicious rows used the same permuted order as training), which is why the defect was invisible until now.

## 3. Data leakage check — CLEAN

Recomputed with the identical deterministic pool/split code (not retrained):

- Benign pool 4,000 + macro-train pool 2,000 + malicious pool 2,909 → split 6,236 / 1,336 / 1,337; **train/val/test pairwise disjoint (0 shared SHA-256)**.
- **Macro holdout (4,218 recorded): 0 overlaps** with benign train pool, macro-train pool, malicious pool, or any train/val/test member. It was used for neither training nor threshold/model selection.
- All 549 CIC ∩ Dike hashes excluded from the malicious pool (excel-side overlap: 2,909 relevant hashes, 0 retained... i.e. all excel malicious hashes present in Dike were removed; the recorded pool size 2,909 matches the training run).
- No duplicate SHA-256 within any pool; 0 CIC↔Govdocs cross-corpus duplicates; 0 Govdocs duplicates across pools.
- Note: my independent reconstruction listed 4,217 holdout files because I omitted one quarantined macro-bearing `.doc` row when rebuilding the candidate list; the recorded 4,218 is correct (includes that row). Scoring 4,217/4,218 files gives identical results (FPR 0).

## 4. Reproduced inference metrics (artifact loaded read-only, threshold 0.9999838390528812)

| Population | n | FP | FPR | min | median | p95 | max |
|---|---:|---:|---:|---:|---:|---:|---:|
| Macro-benign holdout (provisional, static-evidence labels — **not AV-confirmed benign**) | 4,217* | 0 | 0.0000 | 1.6e-05 | 1.6e-05 | 1.6e-05 | 1.6e-05 |
| 839 unresolved macro-bearing `.xls` (≥1 suspicious-API static hit) | 839 | **0** | 0.0000 | 1.6e-05 | 1.6e-05 | 1.6e-05 | 0.99980 |
| Macro-free govdocs probe | 2,000 | 0 | 0.0000 | 1.6e-05 | 1.6e-05 | 1.6e-05 | 1.6e-05 |

\* see leakage-check note; recorded population is 4,218.

- **Flagged files in the 839 unresolved group: exactly 0** at the selected threshold (2 files exceed 0.5, max 0.99980 — far above threshold, consistent with the previous report).
- All figures reproduce the previous report exactly (no discrepancies; the earlier "2 flagged ≥0.5" observation reproduces).
- Score distribution note: the LightGBM ensemble is saturated — every benign-class file receives the constant 1.616e-05. The decision boundary effectively lives on the (permuted) malicious-block semantics.

## 5. Decision rationale

| Criterion | Verdict |
|---|---|
| Feature extraction valid, deterministic, meaningful | PASS |
| Splits clean, no leakage, holdout untouched, Dike overlap excluded | PASS |
| Existing benign-side metrics reproducible | PASS |
| **Model behaves correctly on real malicious documents in the declared inference path** | **FAIL (0/60 flagged)** |

**FAIL — do not activate.** The candidate would operate as a near-perfect benign classifier and a near-total miss detector for malicious CFB excel documents. The defect is a one-line class of bug (order alignment) with a precise, already-identified fix: assemble both training blocks in canonical schema order (`FEATURE_NAMES[:88]`) or remap npz columns by name, retrain the candidates (still experimental), and re-run this validation. No production artifact is affected: all govdocs pilot/robustness models are inactive, and the production lineage (exp-011 and the 14 production artifacts) verified unchanged.

No further optional experiments are requested; the fix is a deterministic re-alignment and retrain of the existing, already-justified configuration.
