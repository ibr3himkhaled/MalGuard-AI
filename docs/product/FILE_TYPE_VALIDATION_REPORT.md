# FILE_TYPE_VALIDATION Report

Signature-first file-type detection and pre-inference compatibility gating.

---

## 1. Decision

**`FILE_TYPE_VALIDATION_FIXED`**

The defect identified by the REAL_FILE_VALIDATION sprint — plain text named
`notreally.pdf` receiving a benign universal-XGBoost prediction, and a zero-byte
`empty.pdf` reaching the analysis workflow — is corrected. Every case in the
extension-mismatch matrix now behaves as specified, the compatible production
routes (PDF, PE, APK, archive, script) are preserved, and an experimental
candidate remains inactive.

## 2. Revision and scope

| Item | Value |
| --- | --- |
| Branch | `main` |
| Base commit | `d675b3cd31af690818a60bc2927f26b12f1d718c` |
| Pushed | No — all changes are local |
| Source files changed | 3 |
| Test files changed | 7 (6 modified, 1 new) |
| Deliverables | `docs/product/FILE_TYPE_VALIDATION_REPORT.md`, `experiments/file_type_validation.json` |

Out of scope and deliberately untouched: model training, tuning, and
activation; feature-schema changes to the universal contract; risk-engine,
UI, Docker, and CI changes; unrelated analyzer refactors.

## 3. Original defect

Observed in the REAL_FILE_VALIDATION harness (cases S07 and S08):

| Case | File | Content | Old detected type | Old outcome |
| --- | --- | --- | --- | --- |
| S08 | `notreally.pdf` | 220 bytes of plain text (`This is not a PDF...`) | `pdf` | HTTP 200, queued, completed, `verdict=benign`, `ml_confidence=0.0`, inference ran |
| S07 | `empty.pdf` | 0 bytes | `pdf` | HTTP 200, queued, completed, `verdict=inconclusive`; ML withheld only incidentally by a feature-count mismatch, not by any integrity check |

## 4. Root cause

`FileTypeDetector.detect` / `detect_from_bytes` preferred the filename
extension whenever a content signature was absent, and treated that
extension-only result as a valid classification.

1. `ValidationResult.valid` returned `True` for any recognised extension even
   when no content signature was present, so `notreally.pdf` was a `pdf`.
2. The upload route persisted and queued the file on the strength of that
   extension-only type, creating an analysis job for content the model was
   never measured on. The model was then reached with a vector built from
   non-PDF bytes.
3. No zero-length rejection existed, so `empty.pdf` passed every size check
   and reached feature extraction; ML was refused only later because 16 of
   231 expected features were present.

## 5. Scope and constraints applied

- Targeted correctness/security fix; no architecture rewrite.
- Actual file contents determine the analysis family; an extension is a hint
  and never overrides a contradictory or absent signature.
- Existing families preserved: PDF, PE, APK, generic archive,
  PowerShell/script, unknown/unsupported.
- No model was trained, tuned, activated, or replaced; no feature vector was
  fabricated to force a route.

## 6. Detection policy

Classification order (see `malguard/core/file_type_detector.py`):

1. Offset-0 `%PDF` → `pdf`, regardless of extension.
2. Offset-0 `MZ` → `pe`, regardless of extension.
3. Offset-0 ZIP magic (`PK\x03\x04` / `PK\x05\x06` / `PK\x07\x08`) → `archive`,
   upgraded to `apk` **only** if the ZIP central directory contains
   `AndroidManifest.xml`.
4. Offset-0 RAR / 7z / gzip magic → `archive`.
5. No signature, and extension in `{.pdf, .exe, .dll, .sys, .scr, .ocx, .cpl,
   .com, .msi, .apk}` → `unknown` / `valid=false` (refused).
6. No signature, and extension in `SCRIPT_EXTENSIONS` → `script`. Scripts have
   no offset-0 signature, so for that family the extension remains the
   contract — an empty `.ps1` still classifies as a script, preserving the
   pre-existing behaviour.
7. No signature, and extension in `ARCHIVE_EXTENSIONS` → `archive`. This
   preserves `.tar` / `.gz` recognition, which have no offset-0 signature.
8. Otherwise → `unknown` / `valid=false`.

**APK recognition** reads the ZIP central directory only. Nothing is extracted
and no DEX bytecode, manifest component, or embedded payload is executed.

**PDF recognition** is the pre-existing offset-0 `%PDF` prefix check. A header
is sufficient; successful rendering is not required, so malformed or truncated
PDFs remain recognisable for static analysis. The pre-existing code contained
no documented leading-bytes policy, so offset-0 is preserved rather than
silently widened.

## 7. Extension-mismatch behaviour

| Case | Input | Detected | HTTP | Route | Model reachable |
| --- | --- | --- | --- | --- | --- |
| A | valid PDF, `.pdf` | `pdf` | 200 | pdf analyzer | yes |
| B | empty file, `.pdf` | `unknown` | 422 | none | **no** |
| C | plain text, `.pdf` | `unknown` | 422 | none | **no** |
| D | ZIP archive, `.pdf` | `archive` | 200 | archive analyzer | **no** |
| E | valid PDF, `.zip` (misleading) | `pdf` | 200 | pdf analyzer | yes |
| E | valid PDF, no extension | rejected by upload allow-list | 422 | none | **no** |
| F | valid PE (MZ), `.exe` | `pe` | 200 | pe analyzer | subtype-gated (inconclusive when unmeasured) |
| G | non-PE bytes, `.exe` | `unknown` | 422 | none | **no** |
| H | valid APK, `.apk` | `apk` | 200 | apk → universal model | yes |
| I | generic ZIP, `.apk` | `archive` | 200 | archive analyzer | **no** |
| J | unsupported (`.md`/`.xyz`) | `unknown` | 422 | none | **no** |
| K | malformed/truncated PDF | `pdf` | 200 | pdf analyzer, ML schema-gated | never forced |
| L | feature-vector dimension mismatch | n/a | engine | none | **no** |
| M | non-finite features (`nan`/`inf`) | n/a | engine | none | **no** |
| N | inactive experimental PE candidate | `pe` | routing | refused: `ExperimentalCandidateInactive` | **no** |
| O | valid APK end-to-end | `apk` | 200 | apk → active universal model | yes |

## 8. Invalid, empty, and ambiguous input behaviour

`malguard.api.routes.analyze._persist` now classifies **before** writing the
file or queueing a job. An invalid detection raises
`core.exceptions.FileTypeNotSupported`, which the server maps to HTTP 422 with
`error=file_type_not_supported`.

Properties:

- The upload is not written to the upload directory.
- **No analysis record is created and no worker job is scheduled**, so no model
  can be invoked — the strongest available proof, rather than an
  "inconclusive" label that would not by itself show inference never ran.
- `validation.error` carries the machine-readable reason (empty content,
  missing `%PDF` header, missing `MZ` header, non-Android ZIP container,
  unrecognised signature).
- The 422 envelope is the pre-existing contract, byte-identical to the
  behaviour for an unsupported extension (case S06).

## 9. Pre-inference compatibility gate

Entry point: `malguard.ml.inference.InferenceService.predict` / `predict_pe` →
`malguard.ml.engine.MLEngine.predict`.

| # | Condition | Enforced by | Status |
| --- | --- | --- | --- |
| 1 | Actual input type is known | `FileTypeDetector` + upload rejection | added |
| 2 | Type-specific validation passed | `%PDF` prefix, `MZ` prefix, APK `AndroidManifest.xml` structural check | added |
| 3 | Selected capability supports the type | `InferenceService.check` via `ml.compatibility` | pre-existing, unchanged |
| 4 | Model is active | registry `is_active` gate (`ExperimentalCandidateInactive`) | pre-existing, unchanged |
| 5 | Feature vector satisfies the schema contract | `ml.schema.check_feature_schema` required-key coverage | pre-existing, unchanged |
| 6 | Feature vector contains finite measurements | `ml.schema.check_feature_schema` non-finite rejection | **added** |
| 7 | Model/schema identity compatible | `ml.engine._schema_for` / `feature_schema_id` | pre-existing, unchanged |

On any failure the model is not invoked, no prediction is fabricated, and no
probability is displayed; the response carries an absent `ml_prediction` and a
recorded `ml_error`. Static findings and the honest `inconclusive` verdict are
preserved.

**No silent zero-fill.** Missing required keys are refused; only keys the
schema declares optional retain the training-time zero-fill contract. Non-finite
values (`nan`, `inf`) are rejected rather than coerced — previously they passed
the coercion check and would have reached the model.

## 10. Active model identity and experimental candidate status

| Field | Value |
| --- | --- |
| Active model | `xgboost v1.0` |
| Model type / target | `xgboost` / `universal` |
| `is_active` | `true` |
| Features | 231 |
| `feature_schema_id` | `d0382dd831d6348a` |
| Artifact `models/xgboost_v1.0.joblib` sha256 | `a763c06f3bc03798d6916c335422baa17e650c7a3889a110cf706e7fc58c7ab8` |
| Artifact changed by this sprint | **No** |

All experimental candidates remain inactive and unchanged:
`dotnet_candidate v0.1.0`, `elf_malware_candidate v0.1.0`,
`win32_candidate v0.1.0`, `win64_candidate v0.1.0`,
`apk_candidate v0.1.0`, `apk_candidate v0.2.0`,
`script_candidate v0.1.0`, `document_type_candidate v0.1.0`,
`document_malware_candidate v0.1.0`.

`git status` shows no change under `models/` or `experiments/`. The PE
inactive-candidate gate is asserted directly by
`test_win32_model_routing.py::TestWin32Routing::test_a_win32_upload_does_not_invoke_the_inactive_win32_candidate`.

## 11. Focused regression results

**181 focused tests passed, 0 failed** across 14 files; Ruff clean.

| File | Tests |
| --- | --- |
| `tests/unit/test_analyzers/test_file_type_detector.py` (new contract) | 18 |
| `tests/unit/test_ml/test_schema_guard.py` | 11 |
| `tests/unit/test_ml/test_inference_service.py` | 10 |
| `tests/unit/test_analyzers/test_analyzer_router.py` | 6 |
| `tests/unit/test_analyzers/test_apk_analyzer.py` | 7 |
| `tests/unit/test_analyzers/test_pdf_analyzer.py` | 9 |
| `tests/unit/test_analyzers/test_pe_analyzer.py` | 9 |
| `tests/integration/test_file_type_validation.py` (**new**, matrix A–O) | 14 |
| `tests/integration/test_all_analyzers_api.py` | 12 |
| `tests/integration/test_analyze_endpoint.py` | 6 |
| `tests/integration/test_analysis_workflow.py` | 6 |
| `tests/integration/test_analysis_status.py` | 7 |
| `tests/integration/test_end_to_end_flow.py` | 12 |
| `tests/unit/test_ml/test_win32_model_routing.py` | 54 |

**Tests that prove the model was *not* invoked** (rather than merely reporting
`inconclusive`):

- `test_file_type_validation.py::TestRejectedBeforeAnyJob::test_plain_text_named_pdf_is_rejected`
- `test_file_type_validation.py::TestRejectedBeforeAnyJob::test_empty_file_named_pdf_is_rejected`
- `test_file_type_validation.py::TestRejectedBeforeAnyJob::test_non_pe_bytes_named_exe_are_rejected`
- `test_file_type_validation.py::TestInferenceGate::test_archive_is_refused_before_the_model`
- `test_schema_guard.py::test_engine_predict_refuses_nonfinite_features_without_calling_model`
- `test_schema_guard.py::test_predict_raises_for_incompatible_features`
- `test_schema_guard.py::test_check_compatibility_never_runs_inference`
- `test_win32_model_routing.py::TestWin32Routing::test_a_win32_upload_does_not_invoke_the_inactive_win32_candidate`

Proof mechanisms: HTTP rejection (422 with no `analysis_id` and an unchanged
history total, so no job exists), an engine spy asserting
`predict_calls == 0`, a recording engine asserting `recorded == []`, and the
inactive-candidate refusal.

Valid production routes re-verified: `test_valid_pdf_is_routed_to_pdf` (200),
`test_valid_pe_is_routed_to_pe` (200), `test_valid_apk_is_routed_to_apk` (200),
and `test_apk_scored_by_the_active_production_model` (completed, `apk`,
`ml_prediction` in {0,1}, `ml_confidence` in [0,1], `model_name=xgboost`,
`model_version=1.0`).

## 12. Files changed and verification commands

| File | Change |
| --- | --- |
| `malguard/core/file_type_detector.py` | Signature-first classification, APK structural recognition, reason strings |
| `malguard/api/routes/analyze.py` | `_persist` classifies before writing and raises `FileTypeNotSupported` on invalid content |
| `malguard/ml/schema.py` | Non-finite feature rejection added to the pre-inference gate |
| `tests/conftest.py` | `sample_apk_bytes` now returns a structurally valid Android package |
| `tests/unit/test_analyzers/test_file_type_detector.py` | Detection contract rewritten to the signature-first matrix |
| `tests/unit/test_ml/test_schema_guard.py` | Non-finite rejection tests (2 added) |
| `tests/integration/test_file_type_validation.py` | New API/gate regression matrix |
| `tests/integration/test_all_analyzers_api.py` | Real APK fixture + generic-ZIP-as-APK negative case |
| `tests/integration/test_analyze_endpoint.py` | `test_analyze_apk` uses a structurally valid APK |
| `tests/integration/test_end_to_end_flow.py` | APK uploads use a structurally valid Android package (4 call sites) |
| `docs/product/FILE_TYPE_VALIDATION_REPORT.md` | This report |
| `experiments/file_type_validation.json` | Machine-readable record |

Verification performed:

- `python -m pytest <14 focused files> --junitxml=focused.xml -q` →
  `181 passed, 190 warnings in 47.84s`, 0 failures.
- `python -m ruff check <10 touched python files>` → `All checks passed!`
- Model artifact sha256 recomputed and compared against the recorded value;
  `is_active` and `feature_schema_id` re-read from the sidecar.

## 13. Remaining limitations and non-claims

Limitations:

1. PDF recognition is an offset-0 `%PDF` prefix check. The PDF specification
   tolerates a header within the first 1024 bytes, so a document with leading
   junk before `%PDF` is refused. This preserves the pre-existing contract and
   is documented rather than silently widened.
2. APK recognition requires an `AndroidManifest.xml` root entry; a
   resource-only or protected APK lacking it is classified as a generic
   archive.
3. The non-finite gate rejects `nan`/`inf`; it does not repair or impute them.
4. The live-server harness `scripts/verify_real_file_validation.py` was
   superseded for this sprint by deterministic in-process `TestClient` tests.
   It is not re-run here because it depends on a separately started server
   process; the focused tests exercise the same FastAPI route through the real
   application.

Non-claims:

- A valid signature does not prove a file is benign.
- Matching an extension does not prove file identity.
- A valid PDF is not necessarily harmless.
- High entropy is not evidence of malware.
- An `inconclusive` verdict does not mean a file is safe.
