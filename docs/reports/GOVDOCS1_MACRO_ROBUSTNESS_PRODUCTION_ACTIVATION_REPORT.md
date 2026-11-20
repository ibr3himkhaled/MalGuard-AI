# Govdocs1 Macro-Robust Legacy Excel Model — Production Activation Report

Date: 2026-11-12
Status: **ACTIVATED AND VERIFIED**

## 1. Executive Summary

The approved Govdocs1 validation-selected macro-robust legacy Excel candidate
(`excel_macro_benign_included`, LightGBM, `lightgbm_binary`) is now active in
MalGuard production through the existing model registry, inference engine, and
analysis pipeline. It scores legacy Excel (`.xls`) uploads with the exact
canonical 88-feature document-malware schema and the frozen
validation-selected threshold, unchanged from the release check. GUI and
production-path verification passed on four safe fixtures; focused regression
tests pass; PE, PDF, APK, ELF, SCRIPT, Word and all unrelated families are
unchanged. Nothing was committed or pushed.

Key facts:

1. Activated artifact is byte-identical (SHA-256 verified) to the approved
   repair_v3 candidate; no retraining, no candidate substitution, no threshold
   change.
2. Registered and activated via the existing `ModelRegistry`
   (`stage_exact` → `activate_exact`), the same procedure as the Win64 v0.3.0
   activation — no separate inference pipeline and no duplicated
   functionality.
3. Routing: `legacy_office` file type, `.xls` extension only. `.doc`, `.ppt`
   and every non-Excel format are withheld from ML (static analysis only) and
   can never reach this model.
4. Features: existing production extractor
   (`malguard.ml.document_malware_features.extract_document_malware_features`),
   canonical `FEATURE_NAMES[:88]` of the document_malware schema
   (`document_malware_21ea8c11811f05a1`), exact verified preprocessing.
5. Frozen threshold `0.0053278206903170314` is read fail-closed from the
   model's own production sidecar and applied unchanged, post-hoc, to derive
   the prediction; it is recorded on each `MLResult` via the new optional
   `threshold` field.
6. Verdict/risk integration unchanged: prediction flows through the existing
   risk engine and `_derived_verdict` into analysis results and the dashboard.
7. Graceful fallback preserved: any load/inference failure degrades to
   `withheld` (policy refusal) or `unavailable` (unexpected failure) outcomes;
   failures never raise out of the analysis and never fabricate a verdict.
8. Before/after integrity: every pre-existing `models/*` production file is
   byte-identical to its pre-activation backup; only the three intentionally
   edited code files changed; the only new production files are this model's
   artifact + sidecar.
9. GUI end-to-end verified through the real upload API and dashboard pages.
10. Focused regression suites pass; one failing execution-suite test was
    proven pre-existing by reproducing it against the unmodified backup code.
11. Word AI remains inactive; PowerShell SCRIPT AI remains inactive; the APK
    model and routing are unchanged; all unrelated production model families
    are unchanged.
12. **Label-provenance limitation (must be preserved):** the release-check
    holdout result (141/4,218 = 3.34%) was measured against PROVISIONAL
    benign-candidate labels from macro-benign follow-up screening — NOT
    independently AV-confirmed benign ground truth. It must not be presented
    as an unconditional real-world FPR. The 141 flagged holdout samples remain
    documented for analyst triage only; their results must not trigger
    automatic threshold changes or retraining.

## 2. Activated Artifact

| Item | Value |
|---|---|
| Production artifact | `D:\MalGuard\models\legacy_excel_macro_robust_candidate_v0.3.0.joblib` |
| SHA-256 | `a60df075a063f15c919202043c5a32fc1cc5279535119604b7f61188628529fe` |
| Source (unchanged) | `experiments/govdocs1_macro_robustness/repair_v3_validation_selected_2026-11-12/model/govdocs1_repair_v3_excel_macro_benign_included_candidate.joblib` |
| Identity verified against | training manifest + `model_checksums.json` + release-check `candidate_verification.json` (all agree; verified BEFORE copying) |
| Staging copy (byte-identical) | `experiments/govdocs1_macro_robustness/activation_2026-11-12/staging/legacy_excel_macro_robust_candidate_v0.3.0.joblib` |
| Production sidecar | `D:\MalGuard\models\legacy_excel_macro_robust_candidate_v0.3.0.json` |

## 3. Production Model Identity and Active Status

| Item | Value |
|---|---|
| Name / version | `legacy_excel_macro_robust_candidate` v`0.3.0` |
| `target_analyzer` | `legacy_office` |
| `model_type` | `lightgbm` |
| `is_active` (read-back after activation) | `True` |
| `registry.get_active_for_analyzer("legacy_office")` | loads this model (88 features, hash-verified) |
| Other active models | `xgboost_v1.0` (universal), `win32_candidate v0.3.0` (pe), `win64_candidate v0.3.0` (win64), `ember_elf_candidate v0.2.0` (elf) — unchanged |

Activation log: `experiments/govdocs1_macro_robustness/activation_2026-11-12/audit_execution.log`
(staged → activated → read-back `is_active=True`).

## 4. Supported Extensions and Routing Behavior

- File type `legacy_office` is routed, in `AnalysisExecutor._predict`, to
  `_predict_legacy_office`.
- Inside that path the serving gate is **extension-strict: `.xls` only**.
  `.doc`, `.ppt`, `.docx`, or any other suffix returns
  `(None, "legacy Excel model scores .xls files only; ...", "withheld")` —
  verified live with a `.docx` fixture.
- The compatibility record (`malguard/ml/compatibility.py`, `legacy_office`)
  enforces the same scope at the `InferenceService.check` gate; all other file
  types remain refused for this family.
- No model exists for Word (`word`/`doc`) — Word AI remains inactive; the
  `universal`, `pe`, `win64`, `elf`, `apk` and `script` routing behavior is
  untouched (verified by the routing/capability suites).

## 5. Schema, Feature Count, Threshold

| Item | Value |
|---|---|
| Training schema ID | `document_malware_21ea8c11811f05a1` (recorded in sidecar `provenance.schema_id`) |
| Feature count consumed by the model | 88 (canonical `FEATURE_NAMES[:88]`; `document_type_code` is NOT consumed) |
| Serving feature extraction | `malguard.ml.document_malware_features.extract_document_malware_features` (bytes), exact release-check preprocessing |
| Schema binding at serving | `DOCUMENT_MALWARE_SCHEMA` binds models by exact name-tuple; the 88-name model does not match the 89-name contract, so `MLEngine` falls back to the deterministic unregistered-contract validation (all 88 names required, `schema_id` derived from the exact 88-name set). This was a known, accepted property of the candidate and is recorded in the sidecar. |
| Frozen threshold | `0.0053278206903170314` (validation MCC objective) |
| Threshold application | Read fail-closed from the production sidecar by `AnalysisExecutor._legacy_excel_threshold`; `prediction = int(confidence >= threshold)` post-hoc; recorded on `MLResult.threshold`. Never modified at serving time. A model without a usable declared threshold is withheld (fail closed). |
| Validation MCC (selection) | 0.9846 (`lightgbm_binary`, validation-only selection) |

## 6. Inference and GUI Verification (evidence)

Evidence files under `experiments/govdocs1_macro_robustness/activation_2026-11-12/`:

- `inference_verification.json` — production-path results for 4 safe fixtures
  (static analysis only; no Office launch, no macro execution):

| Fixture | Outcome | Prediction | Confidence | Threshold | Risk |
|---|---|---|---|---|---|
| normal `.xls` (xls__000030.xls) | predicted | 0 (benign) | 6.307e-05 | applied | low |
| macro-bearing benign-candidate `.xls` (quarantine/00013d89c9aa51f1.xls) | predicted | 0 (benign) | 2.629e-05 | applied | low |
| malicious `.xls` (CIC Trap4Phish, static bytes) | predicted | 1 (malicious) | 0.99994 | applied | medium |
| non-Excel `.docx` | withheld ("scores .xls files only") | — | — | — | — |

- `test_gui_activation_e2e.py` + `gui_e2e_pytest_result.txt` — real GUI/API
  end-to-end: authenticated upload of a normal `.xls` through
  `POST /api/v1/analyze/analyze` → analysis completed with
  `file_type=legacy_office`, `model_name=legacy_excel_macro_robust_candidate`,
  `ml_prediction`/`ml_confidence`/verdict populated; `/dashboard/analysis/<id>`
  renders (HTTP 200) and displays the model name; `/dashboard/models` renders
  (200); `/api/v1/models/legacy_office` lists the model with
  `is_active=True`. **Result: 1 passed, 0 failed — no GUI errors.**

## 7. Focused Regression Test Results

| Suite | Result |
|---|---|
| `tests/unit/test_ml/test_compatibility_matrix.py` + `test_routing_validation.py` + `test_capability_routing.py` + `test_inference_service.py` | 118 passed (2 initial failures were the compatibility-matrix expected-policy table lacking a `legacy_office` entry; updated for the intentional activation behavior change only) |
| `tests/unit/test_ml/test_registry_lifecycle_identity.py` + `test_strict_activation_boolean.py` + `tests/unit/test_analyzers/test_legacy_office_analyzer.py` | 114 passed |
| `tests/integration/test_dashboard_rendering.py` | 28 passed |
| `tests/unit/test_execution` | 149 passed, 1 failed (`test_vector_identity_pipeline.py::test_executor_parity_matrix_collect_and_no_collect`) — **pre-existing**, reproduced identically with the unmodified backup code swapped in; unrelated to this activation |
| `tests/integration/test_supported_types_contract.py` + `test_analysis_workflow.py` | 44 passed |

PE, PDF, APK, ELF, SCRIPT and Word workflows are unaffected (covered by the
routing/capability/execution suites above).

## 8. Backups and Rollback

- Backup location: `experiments/govdocs1_macro_robustness/activation_2026-11-12/backup/`
- Contents: all 14 pre-activation `models/*` files, plus
  `malguard/execution/executor.py`, `malguard/ml/compatibility.py`,
  `malguard/common/types.py`, and `backups.json` recording every file's
  original SHA-256 (`sha256_before`).
- Before/after comparison: `after_hashes.json` — only the three code files
  differ from the pre-activation state; every `models/*` file is
  byte-identical; the only new production files are this model's
  `.joblib`/`.json` pair.
- Source experimental artifact: untouched (SHA re-verified at staging).

**Rollback instructions (fully reversible):**

1. Copy every file from `activation_2026-11-12/backup/` back to its original
   location (model files → `D:\MalGuard\models\`, code files → their recorded
   repo-relative paths) — this restores the exact pre-activation state and
   removes the legacy Excel model from the production registry, making
   `legacy_office` ML refused again (`get_compatibility("legacy_office")` gone
   with the reverted `compatibility.py`), and reverts the executor routing and
   `MLResult.threshold` field.
2. Verify with `backups.json` SHA-256 values after restoring.
3. Alternatively, a minimal deactivation without code rollback is possible via
   the existing admin endpoint `POST /api/v1/models/deactivate-exact` for
   `legacy_excel_macro_robust_candidate v0.3.0`.

## 9. Label-Provenance Limitation (explicit)

The release-check holdout evaluation flagged 141 of 4,218 macro-bearing `.xls`
holdout files (3.34%). These labels are **provisional benign-candidate
labels** produced by macro-benign follow-up screening — they are **not**
independently AV-confirmed benign ground truth. The 3.34% figure must never be
presented as an unconditional real-world false-positive rate.

The 141 flagged samples remain documented in
`experiments/govdocs1_macro_robustness/audit/final_excel_release_check_2026-11-12/`
(macro_holdout_evaluation.json) for **analyst triage only**. Their results must
not trigger automatic threshold changes or retraining. This limitation is also
recorded in the production sidecar (`holdout_evaluation.label_provenance`,
`triage_policy`).

## 10. Unchanged Systems Confirmation

- **Legacy Word AI: inactive** — no active `word`/doc model exists in the
  production registry before or after activation.
- **PowerShell SCRIPT AI: inactive** — no active `script` model in the
  production registry (script uploads remain static-only; unchanged).
- **APK model and routing: unchanged** (dedicated experimental service, not
  touched).
- **All unrelated production model families: unchanged** — `after_hashes.json`
  proves every pre-existing `models/*` artifact/sidecar is byte-identical; the
  universal/pe/win64/elf active set is identical before and after.
- Nothing was committed or pushed; no datasets downloaded; no retraining; no
  threshold changes; no further model-selection experiments.

## 11. Completion Statement

The approved legacy Excel model is genuinely active and verified end-to-end
through MalGuard's production inference path (registry → executor routing →
88-feature extraction → engine inference → frozen threshold → risk engine →
analysis result → dashboard). All completion criteria of the activation brief
are met.
