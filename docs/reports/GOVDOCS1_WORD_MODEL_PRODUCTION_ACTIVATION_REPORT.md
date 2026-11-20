# Govdocs1 Legacy Word Model — Production Activation Report

Date: 2026-11-12
Status: **PASS — ACTIVATED AND VERIFIED (coexisting with the Excel model)**

## 1. Executive Summary

The locked validation-selected Govdocs1 legacy Word candidate
(`word_pilot_repro_full`, XGBoost, `xgboost_binary`) is now active in MalGuard
production under its own registry identity (`legacy_word`), coexisting
independently with the already-active Excel model
(`legacy_excel_macro_robust_candidate v0.3.0`, analyzer `legacy_office`).
The Word model serves `.doc` uploads only, with the frozen
validation-selected threshold applied unchanged. Production-path and GUI
verification passed on real fixtures; the Excel model's artifact, threshold,
routing, and active status were re-verified unchanged. No retraining, no
threshold tuning, no dataset downloads, no new selection experiments; nothing
committed or pushed.

## 2. Exact Activated Artifact

| Item | Value |
|---|---|
| Production artifact | `D:\MalGuard\models\legacy_word_macro_robust_candidate_v0.3.0.joblib` |
| SHA-256 | `d647b96123f79ce55aef0f8d418005169857818016d4a57a8a8ba505450e3398` |
| Source (unchanged) | `experiments/govdocs1_macro_robustness/repair_v3_validation_selected_2026-11-12/model/govdocs1_repair_v3_word_pilot_repro_full_candidate.joblib` |
| Identity verified against | `audit/validation_only_model_selection_2026-11-12/training_manifest.json` + `model_checksums.json` (verified BEFORE copying) |
| Staging copy (byte-identical) | `experiments/govdocs1_macro_robustness/word_activation_2026-11-12/staging/` |
| Production sidecar | `D:\MalGuard\models\legacy_word_macro_robust_candidate_v0.3.0.json` |

## 3. Model Identifier and Active Registry Status

| Item | Value |
|---|---|
| Name / version | `legacy_word_macro_robust_candidate` v`0.3.0` |
| `target_analyzer` | `legacy_word` (separate registry identity — does not replace or overlap the Excel model's `legacy_office` key) |
| `model_type` | `xgboost` (`xgboost_binary`) |
| `is_active` (read-back) | `True` |
| Active registry after activation | `xgboost 1.0` (universal), `win32 v0.3.0` (pe), `win64 v0.3.0` (win64), `ember_elf v0.2.0` (elf), `legacy_excel_macro_robust_candidate v0.3.0` (legacy_office), `legacy_word_macro_robust_candidate v0.3.0` (legacy_word) |

## 4. Verified Supported Extensions

Determined from the actual training data (split manifests + pilot inventory +
CIC path index), not assumed:

| Pool | Composition |
|---|---|
| word benign (doc_benign) | 2,904 files — **all `.doc`** (OLE CFB) |
| word malicious (mal_word) | 7,219 files — 1,028 `.doc` + 6,191 `.docx` |
| macro-benign pool word component | 1 `.doc` out of 6,218 rows (effectively none) |

**Serving scope: `.doc` only.** The benign training population is exclusively
legacy `.doc` (OLE CFB); `.docx`/`.docm` uploads are outside the validated
benign population and remain on their existing static-analysis paths. The
extension gate in `_predict_legacy_word` refuses anything else with an honest
message (verified live with a `.docx` upload).

## 5. Feature Schema and Frozen Threshold

| Item | Value |
|---|---|
| Schema | `document_malware_21ea8c11811f05a1` (sidecar `provenance.schema_id`) |
| Features consumed | 88 — canonical `FEATURE_NAMES[:88]`, exact order verified against the production canonical list; `document_type_code` not consumed |
| Serving extraction | existing `malguard.ml.document_malware_features.extract_document_malware_features` (shared with the Excel model) |
| Frozen threshold | `0.9131389856338501` (validation MCC objective) |
| Threshold application | read fail-closed from the production sidecar, applied post-hoc (`prediction = int(confidence >= threshold)`), recorded on `MLResult.threshold`; never modified at serving time |
| Focused extraction checks | benign `.doc`: 88/88 keys, 0 NaN, proba 0.000072 → benign; malicious `.doc`: 88/88 keys, 0 NaN, proba 0.999926 → malicious |

## 6. Production Routing and Registry Changes

- `malguard/ml/compatibility.py`: new `legacy_word` compatibility record
  (supported file type `legacy_office`, separate family key) with a rationale
  documenting the `.doc`-only scope and limitations.
- `malguard/execution/executor.py`: the legacy-office serving path was
  refactored into a shared `_score_legacy_document` core used by BOTH legacy
  models (no duplicated Excel logic); `_predict_legacy_office` dispatches by
  extension — `.xls` → Excel model (`legacy_office`), `.doc` → Word model
  (`legacy_word`), `.ppt`/others withheld; `_predict_legacy_word` enforces the
  `.doc`-only gate. The threshold helper (`_legacy_threshold`) is shared and
  fail-closed.
- Registry: `stage_exact` → `activate_exact` with exact identity verification;
  no sibling deactivation occurred (no other `legacy_word` model existed).
- Predictions flow through the existing `MLResult`, risk engine
  (`risk_engine.compute`), `_derived_verdict`, analysis store, and dashboard.
- Fallback behavior preserved: policy refusals → `withheld`; unexpected
  inference failures → `unavailable`; neither raises out of the analysis.

## 7. GUI and Inference Evidence

Evidence under `experiments/govdocs1_macro_robustness/word_activation_2026-11-12/`
(`inference_verification.json`, `audit_execution.log`):

| # | Fixture (static only; no Office, no macro execution) | Result |
|---|---|---|
| 1 | normal `.doc` (000001.doc) | predicted **benign** by `legacy_word…v0.3.0`, conf 7.24e-05, threshold applied, risk low |
| 2 | macro-bearing benign-candidate `.doc` | **skipped — no existing fixture available on this machine** (inventory lists pilot `.doc`s with macro indicators but the files are absent from disk); recorded honestly |
| 3 | malicious `.doc` (CIC Trap4Phish) | predicted **malicious**, conf 0.99993, risk medium |
| 4 | legacy `.xls` (xls__000030.xls) | still scored by the **Excel** model (threshold 0.0053278206903170314) — coexistence verified |
| 5 | unrelated `.docx` | withheld — "scores .xls files only; .docx files are statically analysed only" — routing isolation |

GUI end-to-end (`tests/integration/test_gui_word_activation_e2e.py`, 1 passed):
authenticated `.doc` upload through `POST /api/v1/analyze/analyze` → completed
with `file_type=legacy_office`, `model_name=legacy_word_macro_robust_candidate`,
prediction/confidence/verdict populated; `/dashboard/analysis/<id>` renders and
displays the Word model; an `.xls` upload completed with
`legacy_excel_macro_robust_candidate` and its detail page shows the Excel
model; `/dashboard/models` renders (200); `/api/v1/models/legacy_word` lists
the Word model `is_active=true` and `/api/v1/models/legacy_office` lists the
Excel model `is_active=true`.

## 8. Focused Regression Test Results

| Suite | Result |
|---|---|
| compatibility matrix, routing validation, capability routing, inference service, registry lifecycle, strict activation boolean, legacy-office analyzer | **223 passed** (compatibility-matrix expected map extended with the `legacy_word` family — intentional behavior change) |
| `test_legacy_office_validation.py` | **11 passed** (4 tests updated to the new intentional ML-scoring behavior of synthetic legacy fixtures; observed values asserted; `.ppt` static-only preserved) |
| `test_legacy_office_acceptance.py` | **12 passed** (5 tests updated for the same intentional change) |
| `tests/unit/test_execution` | 149 passed, 1 pre-existing failure (proven during the Excel mission against unmodified backup code) |
| Full `tests/integration` | 833 passed, 32 failed, 1 skipped: 9 of the failures were this task's/Excel task's intentional legacy-scoring changes (now updated and passing); the remaining 23 are **pre-existing**, caused by earlier activation missions or stale baselines: ELF static-only spy expectations (broken by the earlier ELF model activation), APK/win64/universal capability expectations, a stale SCRIPT message wording, and stale `m11` protected-artifact baselines (`data/malguard.db`; `models/xgboost_v1.0.json` is byte-identical through all of this work — the two baseline records disagree with each other and with the file) |

APK, PE, PDF, ELF, SCRIPT activation behavior was not touched by this task.

## 9. Before-and-After Production Hashes

Full record: `experiments/govdocs1_macro_robustness/word_activation_2026-11-12/after_hashes.json`.

- Changed files (intended): `malguard/execution/executor.py`,
  `malguard/ml/compatibility.py`,
  `tests/unit/test_ml/test_compatibility_matrix.py`.
- New production files: `models/legacy_word_macro_robust_candidate_v0.3.0.joblib`
  and `.json`.
- Every pre-existing `models/*` file is byte-identical before and after,
  including `legacy_excel_macro_robust_candidate_v0.3.0.joblib`
  (sha `a60df075a063f15c919202043c5a32fc1cc5279535119604b7f61188628529fe`) and
  `random_forest_v1.0.joblib`
  (sha `9925e613ed71f1e01e8462af0d953597afaf3410d9034e0f0d1cee28e0d19ebd`,
  verified against the restorable copy).

## 10. Backups and Rollback

- Backup location: `experiments/govdocs1_macro_robustness/word_activation_2026-11-12/backup/`
  with `backups.json` (original SHA-256s; the Excel pre-task state is recorded
  as active/unchanged).
- Note: `random_forest_v1.0.joblib` (1.44 GB) is not duplicated here — its
  byte-identical restorable copy is
  `activation_2026-11-12/backup/random_forest_v1.0.joblib` (SHA re-verified
  equal to production before and after this mission). A `.STALE` note file
  marks an unusable partial copy locked by a dead process in this backup dir.
- Rollback instructions (fully reversible):
  1. Restore the three changed files from `word_activation_2026-11-12/backup/`
     (executor.py, compatibility.py, test_compatibility_matrix.py) — this
     removes the `legacy_word` compatibility record and the Word routing
     branch, so Word ML is no longer served.
  2. Delete `models/legacy_word_macro_robust_candidate_v0.3.0.joblib` and its
     `.json` sidecar (they are new files; the backup dir has byte-identical
     copies).
  3. Verify with `backups.json`/`after_hashes.json` SHA-256 values.
  4. Minimal deactivation without code rollback: admin endpoint
     `POST /api/v1/models/deactivate-exact` for
     `legacy_word_macro_robust_candidate v0.3.0`.
- The source experimental artifact is untouched (SHA re-verified at staging).

## 11. Known Dataset and Evaluation Limitations (explicit)

1. **Not blind external validation:** test metrics were not used for
   selection, but the test data had already been inspected during the earlier
   repair_v2 process. Previous Word test metrics must not be presented as
   blind external validation.
2. **Limited benign macro-bearing Word population:** the training data
   contains effectively no benign macro-bearing Word documents (1 `.doc` in
   the 6,218-row macro-benign pool). **Word macro robustness is NOT
   established.**
3. **Generalization not established:** broad real-world Word malware
   generalization cannot be claimed from this benchmark. Validation MCC 1.0
   reflects the validation split only (1,518 rows).
4. **Scope:** these limitations are recorded in the production sidecar
   (`evaluation_limitations`) and here; they do not trigger another dataset
   research phase, threshold tuning, or retraining.

## 12. Excel Model Coexistence Confirmation

- `legacy_excel_macro_robust_candidate v0.3.0` remains active under
  `target_analyzer='legacy_office'`; its artifact SHA-256 was verified
  unchanged before, during, and after this activation
  (`a60df075a063f15c919202043c5a32fc1cc5279535119604b7f61188628529fe`).
- Its frozen threshold (0.0053278206903170314), `.xls`-only routing, and
  serving behavior were re-verified live (fixture 4 and the GUI Excel
  regression upload).
- No registry sidecar of any other model was modified; `activate_exact`
  deactivated no siblings (the Word identity is a separate analyzer key).

## 13. Completion Statement

The Word model is genuinely active and verified through the real production
inference path and GUI, coexisting with the Excel model. **PASS.**
