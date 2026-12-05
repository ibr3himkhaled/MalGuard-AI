# Final PDF Pipeline Closure — Evidence Reconciliation Audit

**Date:** 2026-11-13
**Task type:** Read-only evidence verification and documentation/metadata corrections only. No retraining, no threshold change, no model/artifact/routing change.

---

## 1. Dataset count reconciliation outcome

**Authoritative CIC PDF unique sample count: 17,824 unique SHA-256** (9,981 benign + 7,843 malicious unique), from 19,997 successfully extracted rows (0 failures).

**Explanation of the 17,821 vs 17,824 three-sample discrepancy (resolved by SHA set algebra):**

- 17,821 = the **prior mission's** PDF vector coverage (`experiments/cic_trap4phish_2025/features/document_malware_features.npz` ∩ PDF manifest SHAs), which excluded 2 benign manifest-`ok` files its extractor never vectorized (`02106393…`, `b6ea601a…`) and 1 benign file its validator rejected as HTML-text (`a35999da…`), while *including* the 3 benign `extension_mismatch` files.
- 17,824 = **this mission's** fresh production-path extraction, which succeeded on **every** PDF file — a strict superset: `fresh − prior = {02106393, a35999da, b6ea601a}` (all benign), `prior − fresh = ∅`.
- The 3-sample gap = the 2 previously-unvectorized benign `ok` files + 1 previously HTML-text-rejected benign file. Phase 1's "17,821" was a historical-coverage figure quoted as this mission's inventory; the integrated dataset contains exactly **17,824**.

Full accounting table and traceability: `audit/FINAL_DATASET_COUNT_RECONCILIATION.md`.

## 2. Conflicting-hash accounting

- The **5 historical cross-label conflict hashes are HTML-format only** (benign↔malicious duplicate clusters inside the CIC HTML directories). None belongs to PDF, Word, or Excel.
- **PDF-subset conflicting-label hashes: 0** (verified: no SHA carries both labels in the PDF npz).
- None of the 5 appears in the fresh PDF npz or in the integrated split manifest; nothing was excluded twice, nothing relabelled, nothing accidentally counted.
- Earlier wording implying "5 conflict hashes excluded from the PDF integration" is corrected: they were never part of it.

## 3. Final integrated dataset and split totals (SHA-verified)

Total 81,824 rows = 81,824 unique SHA-256 = 64,000 EMBER unique + 17,824 CIC unique; **all cross-split SHA intersections empty**; no omission, no double count.

| Split | Rows | Benign | Malicious | EMBER | CIC |
|---|---:|---:|---:|---:|---:|
| train | 58,014 | 29,982 | 28,032 | 46,000 | 12,014 |
| validation | 8,853 | 4,499 | 4,354 | 6,000 | 2,853 |
| test | 8,957 | 4,500 | 4,457 | 6,000 | 2,957 |
| EMBER temporal holdout (eval-only) | 6,000 | 3,000 | 3,000 | 6,000 | 0 |

## 4. Exact evaluation metrics (recomputed from saved evidence at frozen threshold 0.03)

Method: inference re-run with the existing candidate artifact over the stored feature matrices/labels (documented recomputation; threshold never re-tuned). Every figure matches the previously recorded sidecar/training-summary values exactly; the new content is the confusion matrices and FPR/FNR/specificity.

**Test (n=8,957):** TN 4,387 · FP 113 · FN 173 · TP 4,284 · MCC 0.936218 · Acc 0.968070 · F1 0.967698 · ROC-AUC 0.993825 · PR-AUC 0.994788 · **FPR 0.025111** · **FNR 0.038815**
**Test EMBER-only (n=6,000):** TN 2,898 · FP 102 · FN 150 · TP 2,850 · MCC 0.916117 · **FPR 0.034000** · **FNR 0.050000**
**Test CIC-only (n=2,957):** TN 1,489 · FP 11 · FN 23 · TP 1,434 · MCC 0.977028 · **FPR 0.007333** · **FNR 0.015786**
**EMBER temporal holdout (n=6,000, eval-only):** TN 2,882 · FP 118 · FN 187 · TP 2,813 · MCC 0.898571 · Acc 0.949167 · F1 0.948575 · ROC-AUC 0.978702 · PR-AUC 0.982229 · **FPR 0.039333** · **FNR 0.062333**

**Universal baseline (read-only, same test split):** at recorded threshold 0.46 → TN 4,281 · FP 219 · FN 363 · TP 4,094 · MCC 0.870473 · FPR 0.048667 · FNR 0.081445; at served boundary 0.50 → TN 4,334 · FP 166 · FN 439 · TP 4,018 · MCC 0.866480 · FPR 0.036889 · FNR 0.098497. Universal's configuration is unchanged.

Details: `audit/FINAL_PDF_METRICS_RECONCILIATION.md`; recomputed probabilities archived at `audit/recomputed_probabilities.npz`, source mask `audit/test_source_mask.npy`, source metrics `audit/recomputed_source_metrics.json`.

## 5. Holdout terminology correction

- The group is **EMBER2024 test weeks 7–12 — an EMBER Temporal Holdout (Evaluation Only)**: same dataset source as training, held out in time. It is **not** an independent external dataset and must not be cited as independent cross-dataset generalization evidence.
- The storage/manifest key `external_holdout` (and the npz key `X_external_holdout`) is **retained for backward compatibility** (dataset-manifest split names are schema constants); no code reads a sidecar key of that name. All human-facing text now uses the corrected term.
- Corrections applied to: the main report (exec summary, §3 split table + terminology note, §4 metrics table, §5 sidecar description, §11 conclusion), and the production sidecar (see §6).

## 6. Production sidecar corrections (metadata-only)

`models/pdf_malware_candidate_v0.3.0.json` — the `.joblib` artifact was **not touched**:

| Item | Before | After |
|---|---|---|
| Sidecar SHA-256 | `a748cb36fe95653a…76df20a` | `7ab4ef30a81ca80b…8bad6d6` (metadata-only) |
| Name / version | pdf_malware_candidate / 0.3.0 | **unchanged** |
| Threshold / objective | 0.03 / validation MCC | **unchanged** |
| Activation / status | active / production_candidate | **unchanged** |
| Schema id / feature count | d0382dd831d6348a / 231 | **unchanged** |
| Provenance (artifact SHA etc.) | — | **unchanged** |

Corrections made:
1. `test_metrics.external_holdout`: added `group = "ember_temporal_holdout_evaluation_only"` and an explicit `description` stating it is a same-source temporal holdout, not an independent external dataset. **Key name kept** for backward compatibility; existing metric values untouched (verified field-by-field).
2. `training_population.test_population`: reworded "external holdout" → "EMBER temporal holdout (test weeks 7–12, evaluation-only, same source as training, held out in time)".
3. `baseline_comparison`: added `threshold_note` clarifying that the universal baseline figures are historical-context thresholds (0.46 recorded / 0.50 served) unrelated to the pdf candidate's frozen 0.03.

## 7. Artifact integrity verification

- `models/pdf_malware_candidate_v0.3.0.joblib`: SHA `b628f7aa63f39420…` — **byte-identical** to the staging copy and to the sidecar's recorded `provenance.artifact_sha256`. Unchanged by this task.
- All **21 non-PDF production artifacts** (universal `xgboost_v1.0.joblib` SHA still `a763c06f…c7ab8`, Office pair, ELF, Win32/Win64, SCRIPT): **zero changed, zero removed** vs `production_hashes_before.json`.
- `models/` additions remain exactly the two `pdf_malware_candidate_v0.3.0.*` files.
- `production_hashes_after.json` refreshed to reflect the metadata-only sidecar correction (explicitly annotated).
- No production source code, feature extraction, routing, analyzer, API, or GUI file was modified by this reconciliation task (git working-tree changes are the pre-existing uncommitted diff from prior missions, untouched).

## 8. Focused regression results

- `tests/unit/test_execution/test_pdf_routing.py` + `tests/integration/test_dedicated_pdf_pipeline_e2e.py` + `tests/unit/test_ml/test_compatibility_matrix.py`: **20 passed**.
- Sidecar/artifact identity assertions (name, version, threshold 0.03, activation, schema id, feature count, model type, corrected terminology key): **OK**.
- PDF artifact integrity vs staging + provenance SHA: **OK**.
- No broad repair operations run; no unrelated tests touched.

## 9. Unresolved discrepancies

**None.** Every questioned figure was resolved from existing evidence:
- 17,821 vs 17,824 → resolved (extraction-coverage difference, 3 benign files, SHA-proven).
- 5 conflict hashes → resolved (HTML-only, zero PDF impact).
- Split totals → reconcile exactly; cross-split disjointness verified.
- All recorded metrics → reproduce exactly; confusion matrices and FPR/FNR now computed from raw predictions.

## 10. Final closure recommendation

**CLOSE — mission remains PASS.** The dedicated PDF pipeline stands as delivered: production-active `pdf_malware_candidate v0.3.0` (LightGBM, 231 features, frozen threshold 0.03, sidecar threshold applied post-hoc, fail-closed routing), with test MCC 0.9362 (FPR 0.0251 / FNR 0.0388) and EMBER temporal holdout MCC 0.8986 (FPR 0.0393 / FNR 0.0623), correctly labeled as a same-source temporal holdout. Dataset accounting is now exact and SHA-traceable; documentation and sidecar metadata are consistent; model artifact, threshold, activation, Universal PE, and all unrelated production pipelines are verified unchanged. No further development is warranted from this evidence; the CIC CC BY-NC 4.0 non-commercial restriction and benchmark-label limitations remain attached to all derived artifacts.
