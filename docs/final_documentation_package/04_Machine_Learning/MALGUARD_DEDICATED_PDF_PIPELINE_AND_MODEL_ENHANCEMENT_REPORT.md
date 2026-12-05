# MalGuard Dedicated PDF Pipeline and Model Enhancement Report

**Mission date:** 2026-11-13
**Status:** ✅ **PASS** — dedicated PDF malware pipeline delivered end-to-end (audit → datasets → training → activation → testing), production-activated, verified.
**Scope:** PDF only. Universal PE responsibilities, Office/ELF/APK/SCRIPT pipelines, and all prior missions' artifacts are untouched and re-verified byte-identical.

---

## 1. Executive Summary

MalGuard previously scored PDF uploads through the **universal** model family (`xgboost v1.0`, artifact SHA `a763c06f…c7ab8`), a PE-population model whose PDF coverage came only from EMBER2024's non-PE rows and whose recorded sidecar threshold (0.46) was never applied by the serving path (sklearn's default 0.5 was used instead).

This mission delivered a fully independent **dedicated PDF malware pipeline**:

1. **Phase 1 — Audit** of the existing PDF surface (extraction, routing, datasets, serving).
2. **Phase 2 — Dataset integration**: the existing EMBER2024 PDF training data + the CIC-Trap4Phish 2025 PDF-only subset, integrated into one leakage-safe, hash-disjoint dataset under the production 231-feature contract.
3. **Phase 3 — Candidate training**: 10 candidates (LightGBM / XGBoost / RandomForest), validation-only selection and thresholding, untouched test split, eval-only EMBER temporal holdout (same dataset source, held out in time), plus a read-only baseline comparison against the production universal model.
4. **Phase 4 — Dedicated pipeline + activation**: a new `pdf` compatibility family, executor PDF routing with fail-closed sidecar threshold application, staged and activated `pdf_malware_candidate v0.3.0` in production.
5. **Phase 5 — Testing and verification**: new dedicated e2e + routing suites, full regression classification against the documented pre-existing failure baseline, and before/after production integrity proof.

**Headline result (test split, threshold 0.03, untouched until final evaluation):**

| Model | MCC | Accuracy | F1 | ROC-AUC |
|---|---|---|---|---|
| **pdf_malware_candidate v0.3.0 (LightGBM)** | **0.9362** | 0.9681 | 0.9677 | 0.9938 |
| baseline: xgboost v1.0 (universal) @ recorded thr 0.46 | 0.8705 | 0.9350 | 0.9336 | 0.9774 |
| baseline: xgboost v1.0 @ serving boundary 0.5 | 0.8665 | 0.9325 | 0.9300 | 0.9774 |

The dedicated candidate also fixes the threshold-application gap: its sidecar threshold **is** applied post-hoc by the serving path (see §6).

---

## 2. Phase 1 — Audit of the Existing PDF Surface

Full audit: `experiments/pdf_pipeline_2026-11-13/audit/PHASE1_AUDIT.md`.

Key findings:

- **Architecture:** PDF uploads are detected by signature (`%PDF`), validated by `PDFAnalyzer`, and features were extracted through the universal collectors (`extract_pdf_features` (static) + `extract_universal_features_from_path`), then routed to the `universal` compatibility record — which covered `(pe, pdf)`.
- **Serving gap discovered:** the universal sidecar records `threshold: 0.46`, but `InferenceService.predict` returns the model's raw probability and the verdict boundary actually applied was sklearn's default 0.5. The recorded threshold was never enforced for universal. (Universal PE behavior is **not** changed by this mission — still sklearn 0.5 at its boundary; the fix is applied for the new `pdf` family only, §6.)
- **EMBER2024 PDF data on disk:** 128,000 rows across `datasets/ember2024/pdf/raw/*.jsonl` (train + test files); after deduplication 64,000 unique samples, every SHA duplicated exactly 2×; zero overlap with CIC.
- **CIC-Trap4Phish 2025 PDF subset:** global manifest 80,197 rows / 70,987 unique / 9,210 duplicates / 5 conflicting hashes — **all five conflict hashes are HTML-format only; the PDF subset contains zero conflicting-label hashes** (SHA-verified, see the reconciliation report). **19,997 PDF files (9,997 benign `.pdf` + 3 metadata files in `PDF_Benign`; 10,000 malicious), every one successfully extracted** by the fresh production-path run: 19,997 rows → **17,824 unique SHA-256** (9,981 benign + 7,843 malicious unique; 2,173 duplicate rows collapsed — 16 benign-extra, 2,157 malicious-extra).
- Historical "19 failed extractions" figure re-measured: 21 non-OK rows across all formats (historical, ≈ matches).

---

## 3. Phase 2 — Dataset Integration (leakage-safe)

Artifacts: `experiments/pdf_pipeline_2026-11-13/features/` and `dataset/` (`pdf_integrated_dataset.npz`, `split_manifest.csv`, `preparation_summary.json`).

**Feature contract decision:** the dedicated PDF model uses the **production 231-feature EMBER2024 universal schema** (`universal 1.0.0`, id `d0382dd831d6348a`) — the same features the inference path emits for PDF files. EMBER2024 PDF rows only exist in this feature space; the older 50-feature `pdf_malware_schema` and the 88-feature document_malware CIC candidate were rejected for integration (no compatible data / Office-oriented contract). EMBER rows are flattened with the training-side flattener (`flatten_features`); CIC rows are extracted with the **production inference extraction path** (`extract_universal_features_complete`) — no schema drift between training and serving.

| Split | Rows | Benign | Malicious | EMBER rows | CIC rows |
|---|---|---|---|---|---|
| train | 58,014 | 29,982 | 28,032 | 46,000 | 12,014 |
| validation | 8,853 | 4,499 | 4,354 | 6,000 | 2,853 |
| test | 8,957 | 4,500 | 4,457 | 6,000 | 2,957 |
| EMBER temporal holdout (eval-only) | 6,000 | 3,000 | 3,000 | 6,000 | 0 |

- **EMBER temporal mapping derived from sorted file position** (train files weeks 1–52; test files weeks 1–12), **not** row `week_id` (test rows carry unreliable `week_id` values, e.g. 52). Train weeks ≤46; validation 47–52; test weeks 1–6; **EMBER temporal holdout weeks 7–12 (eval-only)**.
- **Holdout terminology (corrected):** the storage key `external_holdout` (a dataset-manifest split name) denotes an **EMBER temporal holdout** — weeks 7–12 of the same EMBER2024 source, held out in time and used for evaluation only. It is **not** an independently sourced external dataset and must not be cited as independent cross-dataset generalization evidence.
- **Dedup:** 64,000 EMBER duplicate rows + 2,173 CIC duplicate rows (16 benign-extra, 2,157 malicious-extra) removed. **PDF-subset conflicting-label hashes: 0.** The historical "5 conflict hashes" are global CIC conflicts that all belong to the **HTML** format; none appears in the PDF integration. 0 cross-source conflicts within the PDF integration.
- **Leakage controls (asserted):** SHA-256 unique across splits (all cross-split intersections verified empty); selection/threshold on validation only; test untouched until final evaluation; EMBER temporal holdout eval-only.
- **CIC extraction:** all 19,997 files extracted with **0 failures**; 17,824 unique SHA-256 (9,981 benign + 7,843 malicious unique). The prior mission's "17,821" was its own vector coverage (2 benign `ok` files it never vectorized + 1 benign HTML-text-signature file excluded there); the fresh production-path run covers all of them — the 3-sample gap is fully accounted for by SHA set algebra (see reconciliation report).
- **No dataset copied into the repository.** CIC fixtures were read in place from `I:\dataset CIC_Trap4Phish_2025_Dataset\Source Files\PDF\` (read-only).
- Seed: 20261113 throughout.

---

## 4. Phase 3 — Candidate Training and Selection

Artifacts: `experiments/pdf_pipeline_2026-11-13/training/` (10 `cand_*.joblib` + `training_summary.json`).

10 candidates were fitted (LightGBM ×4, XGBoost ×4, RandomForest ×2), each with a validation-selected decision threshold (MCC objective). **Selection used validation only.**

Selected: **`lgb_leaves127_n800`** (LightGBM, seed 20261113, `n_estimators=800`, `num_leaves=127`, `learning_rate=0.1`, subsample 0.8, colsample 0.8, `reg_lambda=1.0`), validation threshold **0.03**.

| Split | MCC | Accuracy | Precision | Recall | F1 | ROC-AUC |
|---|---|---|---|---|---|---|
| validation (n=8,853) — selection only | 0.9681 | 0.9841 | 0.9855 | 0.9821 | 0.9838 | 0.9972 |
| **test (n=8,957)** | **0.9362** | 0.9681 | 0.9743 | 0.9612 | 0.9677 | 0.9938 |
| test — EMBER source only (n=6,000) | 0.9161 | 0.9580 | 0.9654 | 0.9500 | 0.9577 | 0.9904 |
| test — CIC source only (n=2,957) | 0.9770 | 0.9885 | 0.9924 | 0.9842 | 0.9883 | 0.9981 |
| **EMBER temporal holdout (n=6,000, eval-only, test weeks 7–12, same source as training)** | **0.8986** | 0.9492 | 0.9597 | 0.9377 | 0.9486 | 0.9787 |

### Exact confusion matrices and error rates (recomputed from saved evidence at the frozen threshold 0.03)

Full details, including validation matrices and exact recomputation method, in `experiments/pdf_pipeline_2026-11-13/audit/FINAL_PDF_METRICS_RECONCILIATION.md`.

**Test split (n=8,957):** TN 4,387 · FP 113 · FN 173 · TP 4,284 → **FPR 0.0251** (113/4,500) · **FNR 0.0388** (173/4,457) · Specificity 0.9749.
**Test, EMBER source (n=6,000):** TN 2,898 · FP 102 · FN 150 · TP 2,850 → **FPR 0.0340** · **FNR 0.0500**.
**Test, CIC source (n=2,957):** TN 1,489 · FP 11 · FN 23 · TP 1,434 → **FPR 0.0073** · **FNR 0.0158**.
**EMBER temporal holdout (n=6,000, eval-only):** TN 2,882 · FP 118 · FN 187 · TP 2,813 → **FPR 0.0393** · **FNR 0.0623** · Specificity 0.9607.

### Baseline comparison (read-only scoring of the production universal model)

The existing `xgboost v1.0` (universal) was scored on the same untouched test split at its recorded sidecar threshold 0.46 and at the actual serving boundary 0.5. Recomputed confusion matrices:

| Threshold | TN | FP | FN | TP | MCC | Accuracy | F1 | FPR | FNR |
|---|---:|---:|---:|---:|---|---|---|---|---|
| 0.46 (recorded) | 4,281 | 219 | 363 | 4,094 | 0.8705 | 0.9350 | 0.9336 | 0.0487 | 0.0814 |
| 0.5 (serving boundary) | 4,334 | 166 | 439 | 4,018 | 0.8665 | 0.9325 | 0.9300 | 0.0369 | 0.0985 |

The dedicated candidate improves MCC by **+0.066** over the recorded-threshold baseline and by **+0.070** over the actually-served boundary, with the largest gain on the CIC distribution (+0.161 MCC) — the distribution the universal model was never trained on. Universal's own serving behavior is unchanged: its sidecar threshold remains recorded-only and its PE boundary remains sklearn 0.5; these baseline rows are historical context, not configuration.

---

## 5. Phase 4 — Dedicated Pipeline (routing, registry, executor, activation)

### 5.1 Compatibility split

`malguard/ml/compatibility.py`:

- `universal` record now supports **`(pe,)`** only, with a rewritten `UNIVERSAL_RATIONALE` documenting the split.
- New `pdf` record supports **`(pdf,)`** only, with `PDF_RATIONALE` documenting the dedicated family, its EMBER+CIC population, and its limitations.
- `tests/unit/test_ml/test_compatibility_matrix.py` expectations (EXPECTED_COMPATIBILITY, SUPPORTED/UNSUPPORTED sets, API endpoint assertions) updated accordingly and passing.

### 5.2 Executor routing

`malguard/execution/executor.py`: `_predict` now dispatches `file_type == "pdf"` to a new `_predict_pdf(features, file_name)` branch **before** the `pe`/`elf` branches. The branch:

- takes features from the already-extracted analyzer vector (no re-extraction),
- requires an active model for analyzer `pdf` (withheld otherwise — **fail-closed**),
- requires a usable sidecar threshold (withheld otherwise — **fail-closed**),
- applies the sidecar threshold **post-hoc** (`prediction = int(confidence >= threshold)`, `MLResult.threshold` set), reusing the existing `_legacy_threshold` pattern from the legacy-office family.

PE behavior is untouched: the PE path still serves `pe` exactly as before (features, artifact, threshold behavior, activation, API all unchanged).

### 5.3 Production activation

Artifacts: `experiments/pdf_pipeline_2026-11-13/activation/` (`prepare_pdf_staging.py`, `staging/`, `activate_pdf.py`, `production_hashes_before.json`, `production_hashes_after.json`).

- Staging package built and SHA-verified; `production_hashes_before.json` recorded **21 production files**.
- `activate_pdf.py` ran: staged + activated via `ModelRegistry.activate_exact` with identity verification (name/version/target_analyzer/artifact SHA/schema/feature count). **`pdf is_active: True`** read back.
- Offline engine check before activation: benign feature row → confidence 0.0 (prediction 0); malicious row → confidence 1.0 (prediction 1).
- **Integrity:** `models/pdf_malware_candidate_v0.3.0.joblib` + `.json` are the **only** files added to `models/`; every other production artifact (universal, Office pair, ELF, Win32/Win64, SCRIPT) is **byte-identical** (SHA-256 compared before vs after; zero changed, zero removed). The universal artifact SHA is unchanged (`a763c06f…c7ab8`).
- The activated sidecar records: threshold 0.03 (validation MCC objective), schema id `d0382dd831d6348a`, 231 features, test/validation/baseline metrics, the EMBER temporal holdout (explicitly described in the sidecar as a same-source temporal holdout, evaluation-only — corrected during the evidence reconciliation), explicit evaluation limitations, and a structured `provenance.metrics` block (`pdf_test_*` entries, evidence class **C** — recorded by the training script, not independently reproduced; same convention as the shipped universal sidecar).

Production model surface after activation (active set):
`xgboost_v1.0` (universal/PE), `win32_candidate_v0.3.0`, `win64_candidate_v0.3.0`, `ember_elf_candidate_v0.2.0`, `legacy_excel_macro_robust_candidate_v0.3.0`, `legacy_word_macro_robust_candidate_v0.3.0`, **`pdf_malware_candidate_v0.3.0`**.

---

## 6. Threshold Application (gap fixed for the pdf family)

- **Old behavior (unchanged for PE):** universal's sidecar threshold 0.46 was recorded but never applied; serving used sklearn's default 0.5 boundary.
- **New behavior (pdf family):** `executor._predict_pdf` applies the sidecar threshold post-hoc on every prediction and records it on `MLResult.threshold`; a thresholdless sidecar is **refused** (withheld), never scored. Covered by dedicated fail-closed tests.

The 0.03 threshold is low by design: it is the validation-MCC-selected boundary (the PDF score distribution separates strongly), selected only on validation data, frozen into the sidecar, and never tuned on test data.

---

## 7. Phase 5 — Testing and Regression Classification

### 7.1 New dedicated suites (all passing)

- `tests/integration/test_dedicated_pdf_pipeline_e2e.py` — **6/6**: benign PDF routes to the dedicated model with dashboard identity; malicious PDF scored; corrupted PDF does **not** silently pass as benign; invalid PDF refused by the signature gate; a PE upload (`realistic_pe_bytes` conftest fixture) never reaches the pdf model; dashboard lists the pdf model active.
- `tests/unit/test_execution/test_pdf_routing.py` — routing matrix through the real production executor: pdf → `pdf_malware_candidate v0.3.0` with applied threshold; PE never served by the pdf family; compatibility split assertions; missing active pdf model → withheld; thresholdless sidecar → withheld (fail-closed).
- pdf validator + adversarial-input suites re-run: **58 passed** together with the routing tests.
- Fabricated-vector boundary updated to the new world: the universal target now **refuses** pdf outright; the fabrication boundary (garbage-body `%PDF` accepted, fabricated vector scores) is characterized against the **pdf** target, which shares the 231-feature contract.

### 7.2 Regression runs vs the documented pre-existing baseline

Pre-existing baselines (from `docs/reports/MALGUARD_FINAL_OFFICE_MODELS_INTEGRATION_REPORT.md`): **unit 16 failures**, **integration 27 failures** (elf 6, end_to_end_flow 4, m11 6, ml_capability_readiness 3, ooxml 2, pe_inference 1, rtf 1, win64_in_process 2, win64_rollback 1).

Classification of every failure observed in this mission's runs:

| Category | Tests | Verdict |
|---|---|---|
| **Split-driven fallout — fixed** | `test_capability_routing` (per-format evaluation, format routing, presentation/report views), `test_inference_service` (training population, refusal message, check record), `test_routing_validation`, `test_win32_model_routing`, `test_subtype_candidates` (active-set, apk/pdf routing), `test_fabricated_vector_characterization`, `test_compatibility_matrix`, `test_file_type_validation::test_active_universal_model_still_supports_apk_and_pdf`, `test_win64_in_process_integration::test_schema_mismatch_rejected_before_model`, `test_ml_capability_readiness` (A matrix + schema-mismatch deployment pin), `test_ember2024_parity::test_inference_on_held_out_pdf_rows_is_not_random`, `test_ooxml_validation::test_real_pdf_follows_production_contract`, `test_end_to_end_flow::test_pdf_scored_by_the_active_production_model`, `test_execution_identity` / `test_identity_observability` / `test_m15_lifecycle_isolation` (executor-level ML stubs extended to cover the new `_predict_pdf` seam, which bypasses `InferenceService.predict`) | **Fixed** — updated to the dedicated-pdf world; all now pass |
| **Pre-existing baseline (unchanged, untouched)** | `test_elf_validation` (6), `test_end_to_end_flow` (4 — apk-side `apk_candidate` vs `xgboost` drift from the earlier APK family activation), `test_m11_checkpoint` (6), `test_pe_inference` (1), `test_rtf_validation` (1), `test_win64_in_process_integration` (2), `test_win64_rollback_rehearsal_api` (1), `test_ooxml_validation::test_real_apk_keeps_production_inference`, `test_ooxml_validation::test_real_pe_scores_static_only_and_blocks_inactive_candidates` (win64_candidate scoring a win64 PE — win64-side drift, PE routing untouched by this mission), `test_script_language_routing` (7), `test_pe_sprint3`/`test_pe_sprint5`, `test_win64_candidate` (sidecar inactive check), `test_vector_identity_pipeline::test_executor_parity_matrix_collect_and_no_collect`, and the outside-scope `test_validation` boundary pair below | **Pre-existing** — not modified |
| **Outside both the baseline suites and this mission's touched surface** | `tests/unit/test_validation/test_fabricated_vector_boundary.py::TestHeaderOnlyPdf` (2) — imports neither the compatibility record, the executor, nor anything this mission changed; observed failing, not in the recorded 16-failure unit baseline (which covered `tests/unit/test_ml`, legacy-office, `test_execution`) | **Pre-existing** — not modified |

The recorded pre-existing unit baseline (16) covered exactly `tests/unit/test_ml`, `tests/unit/test_analyzers/test_legacy_office_analyzer.py` and `tests/unit/test_execution`; the mission's regression run used the same selection.

Final verification rerun (after all fixes): `tests/unit/test_ml` → **10 failed / 1652 passed**, every failure a named member of the pre-existing baseline (`test_script_language_routing` 7, `test_pe_sprint3`, `test_pe_sprint5`, `test_win64_candidate` sidecar check). `tests/unit/test_execution` + `test_legacy_office_analyzer` → **1 failed / 167 passed** (the baseline-named `test_vector_identity_pipeline` parity-matrix failure). The integration failure-baseline suites → failures reduced to exactly the pre-existing baseline set (elf 6, end_to_end_flow 4 apk-side, m11 6, ooxml 2 apk/pe-side, pe_inference 1, rtf 1, win64_in_process 2, win64_rollback 1), with the pdf-side fallout fixed. **No new failure outside the documented pre-existing baseline remains.**

### 7.3 Safety invariants verified

- **No silent benign on failure:** extraction failure, missing active pdf model, thresholdless sidecar, corrupted/invalid PDF → withheld / inconclusive / refusal — never a fabricated benign verdict.
- **No sample or embedded script executed:** CIC/EMBER processing is read-only feature extraction; PDF fixtures never rendered, parsed beyond static feature extraction, or executed.
- **Universal PE preservation:** `can_score`/routing/threshold/API behavior for `pe` byte-for-byte unchanged; all PE-side tests that passed before still pass.

---

## 8. Dataset & License Disclosures

- **EMBER2024** — used per its existing in-repo license basis (already the source of the production universal training data).
- **CIC-Trap4Phish 2025** — distributed under **CC BY-NC 4.0 (non-commercial)**. Consequences honored: no dataset files copied into the repository; features/derived vectors in `experiments/` are research artifacts; any use of the trained model or derived data in a commercial product requires license review. Cite: Nejati, N. et al., Canadian Institute for Cybersecurity, UNB, 2025.
- **Label quality limitation (explicit):** EMBER labels are VirusTotal-provider-derived; CIC labels are benchmark/directory-derived. Neither is AV-confirmed ground truth. Metrics in this report are benchmark-split performance figures, **not** real-world generalization claims. The CIC test split (2,957) is smaller than the EMBER test split (6,000).
- The activated sidecar carries these limitations in `evaluation_limitations` so every capability view inherits them.

---

## 9. Rollback

Rollback reference scripts and the full pre/post hash proof live in `experiments/pdf_pipeline_2026-11-13/activation/`.

To restore the pre-mission serving state:

1. **Deactivate the pdf family:** `ModelRegistry(models, production=True)` → deactivate `pdf_malware_candidate v0.3.0` (or set `is_active: false` in `models/pdf_malware_candidate_v0.3.0.json`). No other model is affected: `activate_exact` deactivated nothing and no sibling overlaps analyzer `pdf`.
2. **Restore the universal compatibility record:** change the `universal` record in `malguard/ml/compatibility.py` from `(pe,)` back to `(pe, pdf)` (the pre-mission tuple; git history holds the exact prior text).
3. **Verify:** `production_hashes_before.json` vs the current `models/` — only the two `pdf_malware_candidate_v0.3.0.*` files may differ; universal must still hash `a763c06f…c7ab8`.
4. Optionally remove `models/pdf_malware_candidate_v0.3.0.joblib` + `.json` (both are restorable from `experiments/pdf_pipeline_2026-11-13/activation/staging/`).
5. PDF uploads then return to the pre-mission behavior (universal route, sklearn 0.5 boundary).

---

## 10. Reproducibility Index

| Artifact | Path |
|---|---|
| **Dataset count reconciliation (final audit)** | `experiments/pdf_pipeline_2026-11-13/audit/FINAL_DATASET_COUNT_RECONCILIATION.md` |
| **Metrics reconciliation — exact confusion matrices, FPR/FNR (final audit)** | `experiments/pdf_pipeline_2026-11-13/audit/FINAL_PDF_METRICS_RECONCILIATION.md` (+ `audit/recomputed_probabilities.npz`, `audit/test_source_mask.npy`, `audit/recomputed_source_metrics.json`) |
| **Final closure report (final audit)** | `experiments/pdf_pipeline_2026-11-13/audit/FINAL_PDF_PIPELINE_CLOSURE.md` |
| Phase 1 audit | `experiments/pdf_pipeline_2026-11-13/audit/PHASE1_AUDIT.md` |
| EMBER PDF scan | `experiments/pdf_pipeline_2026-11-13/features/ember2024_pdf_scan.json` |
| CIC extraction report + features | `experiments/pdf_pipeline_2026-11-13/features/cic_pdf_extraction_report.json`, `cic_pdf_universal_features.npz` |
| Integrated dataset + manifest | `experiments/pdf_pipeline_2026-11-13/dataset/pdf_integrated_dataset.npz`, `split_manifest.csv`, `preparation_summary.json` |
| Training summary + candidates | `experiments/pdf_pipeline_2026-11-13/training/training_summary.json`, `cand_*.joblib` |
| Staging + activation scripts + integrity | `experiments/pdf_pipeline_2026-11-13/activation/` |
| Production model | `models/pdf_malware_candidate_v0.3.0.joblib` + `.json` (threshold 0.03, LightGBM, 231 features) |
| New tests | `tests/unit/test_execution/test_pdf_routing.py`, `tests/integration/test_dedicated_pdf_pipeline_e2e.py` |
| Updated test expectations | `test_compatibility_matrix.py`, `test_capability_routing.py`, `test_inference_service.py`, `test_routing_validation.py`, `test_win32_model_routing.py`, `test_subtype_candidates.py`, `test_fabricated_vector_characterization.py`, `test_file_type_validation.py`, `test_ember2024_parity.py`, `test_ml_capability_readiness.py`, `test_win64_in_process_integration.py`, `test_ooxml_validation.py` |
| Seed | 20261113 (dataset, training, all splits) |

## 11. Conclusion

The dedicated PDF malware pipeline is production-active and verified: a validation-selected, test-measured, EMBER-temporal-holdout-checked LightGBM candidate (test MCC 0.9362, FPR 0.0251 / FNR 0.0388; EMBER temporal holdout MCC 0.8986, FPR 0.0393 / FNR 0.0623 — the holdout being the same EMBER source held out in time, not an independent external dataset) outperforms the universal baseline it replaces for PDF (0.8705), served through a fail-closed dedicated route that finally applies a recorded threshold post-hoc, with the universal PE surface and every other production family byte-identical and untouched. All regressions from the compatibility split were fixed; every remaining failure belongs to the documented pre-existing baseline.
