# MalGuard — PE Model Separation & Universal Model Retirement Report

**Date:** 2026-11-14
**Scope:** PE routing only. No retraining, no threshold/schema/artifact changes, no activation of experimental candidates.
**Status: MISSION COMPLETE — all four acceptance-critical properties verified with evidence.**

---

## 1. Original PE Architecture (pre-change, audited)

Production inference path: `executor._score` (`malguard/execution/executor.py:676` — `file_type=="pe"` → `target="pe"`) → `InferenceService.predict` (`malguard/ml/inference.py`) → `predict_pe` → `route_pe` (`malguard/ml/pe_routing.py`) → central router `malguard/ml/routing.py` → `MLEngine.predict` with the PE-subtype gate (`malguard/ml/engine.py:_check_pe_subtype_capability`).

Universal touchpoints found (all PE-production dependencies):

| # | Location | Dependency | Action taken |
|---|---|---|---|
| 1 | `inference.py` `predict_pe` `NO_PE_CAPABILITY` branch | Fell through to `engine.predict(target_analyzer="universal")` | **Removed** — now refuses with `PESubtypeNotValidated` |
| 2 | `compatibility.py` `MODEL_COMPATIBILITY["universal"]` | `supported_file_types=("pe",)` | **Removed** — record kept with empty support + retirement rationale |
| 3 | `models/xgboost_v1.0.json` | `is_active=true` in production registry | **Deactivated** (retirement record embedded in sidecar) |
| 4 | `api/routes/health.py` `_check_model` | Hard-wired to `get_active_name("universal")` | Rewritten as registry-neutral active-inventory check |
| 5 | `core/capability_registry.py` PE entry | `ai_static_model: "xgboost v1.0 (universal)…"` | Updated to name the three dedicated models |
| 6 | `dashboard/routes.py` footer / about / models pages | `list_models("universal")` filters | Whole-registry scans; per-model compatibility in the models page |
| 7 | `ml/routing.py` `skip_reason` PE sentence | Stated "a universal contract does permit pe" | Reworded for the retired record |

The `NO_PE_CAPABILITY` fallback was **unreachable in practice** (win32/win64 sidecars carry subtype capability), so removing it changed no observed prediction.

### Universal dependency audit answers

- Did Universal handle any PE subtype? **No** — routing was already subtype-gated; universal had no subtype capability record.
- Was it a fallback? **Yes, in code** (`NO_PE_CAPABILITY` branch), but unreachable while win32/win64 sidecars were active. It is now removed.
- Did PE depend on Universal preprocessing? **No** — PE uses the PE contract (`pe_features`/`pe_schema`); the 231-feature universal layer is embedded inside the PE extractor's merged vector but PE models declare their own schema.
- Did PE registration/compatibility require Universal? **No** — `register` refuses PE models without subtypes; the universal compat record was the last declaration linking "pe" to universal.
- Did PE API/GUI expect Universal? Health check did (fixed); dashboard model pages did (fixed); prediction responses already name the routed model.

## 2. Final PE Architecture

| PE Subtype | Production model | Routing |
|---|---|---|
| Win32 | **win32_candidate v0.3.0** (xgboost, active) | subtype gate → capability `supported_pe_subtypes=("win32",)` |
| Win64 | **win64_candidate v0.3.0** (xgboost, active) | capability `supported_pe_subtypes=("win64",)` |
| .NET | **dotnet_candidate v0.1.0** (lightgbm, **inactive**) | capability validated; invocation blocked by `ExperimentalCandidateInactive` |
| Unknown subtype | none | `PESubtypeIndeterminate` refusal (static analysis stands) |
| No PE capability at all | none | `PESubtypeNotValidated` refusal — **no universal fallback** |

## 3–5. The Three Existing PE Models (unchanged artifacts)

| Property | Win32 | Win64 | .NET |
|---|---|---|---|
| Name / version | win32_candidate 0.3.0 | win64_candidate 0.3.0 | dotnet_candidate 0.1.0 |
| Framework | XGBoost | XGBoost | LightGBM |
| `target_analyzer` | `pe` | `win64` | `pe` |
| Active | true | true | **false** (preserved) |
| Threshold | 0.4173818315437171 | 0.468 | (sidecar value, unused while inactive) |
| Features | 373 | 2568 | 373 |
| Schema id (sidecar) | `4e90a866324b0758` | `b3c53a162dfdaeb7` | `92971803014c27c0` |
| Serving schema id | `112d6d7bb041e796` | `362aac2dd40866ec` | — |
| Artifact path | `models/win32_candidate_v0.3.0.joblib` | `models/win64_candidate_v0.3.0.joblib` | `experiments/dotnet_candidate_v0.1.0.joblib` |
| Artifact SHA-256 | `2b7faaf7e906d0d998230bfe006fd1d17f9edafb549499e87862502aa6f82292` | `8d9e49f03a5e3c8c457b92f8d4455c186a75271a06d6e6f2db5be892615ddafa` | `691e686b0790b067d5c861af8075cf9b0e9ea557d3fbac7766d473c33d88a2c` |
| Trained/evaluated subtypes | win32 | win64 | dotnet |
| Entry point | `InferenceService.predict_pe → _score_with` | same | same (refuses while inactive) |

**Special .NET note:** the dedicated .NET artifact exists and its capability record is validated for the `dotnet` subtype, but the candidate is explicitly inactive (`is_active=false`). The pre-change behavior — refuse with `ExperimentalCandidateInactive` while static analysis stands — was **preserved exactly**. Per the mission's blocker rule this is *not* a hidden dependency on Universal: .NET files were never scored by Universal and are not now.

## 6. Universal Model Retirement

- **Artifact preserved, never deleted.** `models/xgboost_v1.0.joblib` SHA-256 `a763c06f3bc03798d6916c335422baa17e650c7a3889a110cf706e7fc58c7ab8` — byte-identical before and after (asserted by a regression test).
- **Sidecar deactivated** (`models/xgboost_v1.0.json` `is_active: true → false`) with an embedded `retirement` record (reason, UTC date, pre-retirement digest, backup path).
- **Recoverable backup:** `experiments/pe_separation_2026-11-13/universal_retirement/backup/xgboost_v1.0.json.pre_retirement` — SHA-256 `4f7a9c02433d3c6b2c70ef7c58f01f4cc22b332f6c180f1fd9a5b7ebeba2248f` (identical to the pre-edit sidecar).

| Hash | Before | After |
|---|---|---|
| `models/xgboost_v1.0.joblib` | `a763c06f…58c7ab8` | `a763c06f…58c7ab8` (**unchanged**) |
| `models/xgboost_v1.0.json` | `4f7a9c02…eba2248f` | `207d654c…56caf3f6323e2` (intentional: activation + retirement record) |
| win32 / win64 / dotnet joblibs | `2b7faaf7…` / `8d9e49f0…` / `691e686b…` | identical (**unchanged**) |

## 7. Files Modified

**Source (8):** `malguard/ml/inference.py`, `malguard/ml/compatibility.py`, `malguard/ml/routing.py`, `malguard/ml/capability_view.py`, `malguard/api/routes/health.py`, `malguard/core/capability_registry.py`, `malguard/dashboard/routes.py`, `malguard/dashboard/templates/models.html`.
**Model state (1):** `models/xgboost_v1.0.json` (deactivation + retirement record only; artifact untouched).
**Tests (13):** `tests/unit/test_ml/{test_pe_universal_isolation.py (new), test_compatibility_matrix.py, test_capability_routing.py, test_inference_service.py, test_win32_model_routing.py, test_pe_sprint3.py, test_subtype_candidates.py, test_universal_model_rebaseline.py, test_cic_trap4phish_pipeline.py, test_fabricated_vector_characterization.py}`, `tests/integration/{test_pe_inference.py, test_win64_in_process_integration.py, test_supported_types_contract.py}`, `tests/unit/test_execution/test_pdf_routing.py`, `tests/integration/test_rtf_validation.py`.
**Evidence (new):** `experiments/pe_separation_2026-11-13/` — `baseline/probe_baseline.py`, `baseline/baseline_results.json` (pre-change), `baseline/post_change_results.json`, `baseline/samples/*.exe` (synthetic, never executed), `universal_retirement/backup/`.

## 8. Files Intentionally Left Untouched

All three PE artifacts and their joblibs; `dotnet_candidate_v0.1.0.json` (kept inactive); every PDF/Office/ELF/APK/script analyzer, model, threshold and route; `executor.py` (its PE branch already passed `target="pe"`); `engine.py`, `pe_routing.py`, `pe_schema.py`, `pe_features.py`, the registry; all historical experiment records and reports (`universal` mentions there are historical or contract-naming references).

## 9–11. Before/After Prediction Comparison (Phase 2/5 parity)

Identical synthetic PE samples (SHA-256 recorded in the baseline file), identical extraction path, exact-float comparison:

| Sample | Detected subtype | Outcome | Model | Prediction | Confidence | Schema | Verdict |
|---|---|---|---|---|---|---|---|
| win32 (1024 B) | win32 | predicted | win32_candidate 0.3.0 | 1 | 0.6988164782524109 | 112d6d7bb041e796 | **identical** |
| win64 (1024 B) | win64 | predicted | win64_candidate 0.3.0 | 1 | 0.9871600866317749 | b3c53a162dfdaeb7 | **identical** |
| dotnet (1024 B) | dotnet | refused | — (`ExperimentalCandidateInactive`) | — | — | — | **identical** |
| unknown_stub (66 B) | unknown | refused | — (`PESubtypeIndeterminate`) | — | — | — | **identical** |

Model identities were already subtype-specific pre-change (win32/win64 candidates existed and were active), so no model-identity migration occurred — the underlying models producing each subtype's results are the same before and after.

## 12. Universal Isolation Evidence (`tests/unit/test_ml/test_pe_universal_isolation.py`, 13 passed)

1. Active registry holds **no** universal model (`get_active_name("universal") is None`).
2. Universal compatibility record declares **no** file types (no `pe`).
3. Instrumented `MLEngine._resolve_model`: PE scoring loads **only** `win32_candidate:0.3.0` and `win64_candidate:0.3.0`; the universal artifact is never loaded for any PE subtype (predicted or refused routes).
4. With zero PE-capable models, a PE upload is **refused** (`NO_PE_CAPABILITY → PESubtypeNotValidated`), never answered by universal.
5. Artifact hashes of all four model files match the pre-change baseline byte-for-byte.

## 13. API and GUI Tests

- `tests/integration/test_analysis_status.py` — `/health` model check reports the active inventory (win32/win64/ELF/legacy/PDF families), healthy.
- `tests/unit/test_api` + `test_analysis_workflow.py` + GUI e2e (`test_gui_word_activation_e2e`, `test_frontend_script_order`) + `test_honest_verdicts` — **71 passed**, dashboards render, uploads work, refusals surface honestly.
- Dashboard models page now lists the whole registry with per-family compatibility ("Scores:"/("nothing — retired from scoring)").

## 14. Non-PE Regression Results

**Passed (unchanged behavior):** PDF routing + dedicated PDF e2e (43+23), ELF/legacy-office analyzers (78), legacy-office validation/acceptance + final office e2e, MSI/RTF/ODF/OOXML validation (45+9), APK analyzer, monitoring, M4 isolation (24), strict-activation boolean + PE training protocol + PE validator (235), registry/lifecycle/M8/M9 units (151).

**Pre-existing failures (verified not caused by this mission; stale expectations from earlier activation missions, left untouched per scope):**

| Test | Count | Stale expectation |
|---|---|---|
| `tests/integration/test_elf_validation.py` | 6 | expects ELF static-only verdicts; `ember_elf_candidate v0.2.0` is active (ELF activation mission) |
| `tests/integration/test_ooxml_validation.py` | 2 | expects APK scoring by `xgboost` and PE "static-only/inconclusive" — both predate the APK v0.3.0 and Win32/Win64 activations |
| `tests/unit/test_ml/test_script_language_routing.py` | 8 | expects script inference `completed`; script model is `model_inactive` (script mission state) |
| `tests/unit/test_ml/test_win64_candidate.py::TestCandidateArtifact` | 1 | asserts the win64 production artifact does not exist; it was deployed by the Win64 activation mission |
| `tests/unit/test_ml/test_pe_sprint5.py::TestSidecarDeclaresPeAndWin32::test_declared_fields_agree…` | 1 | `verify()` message-shape mismatch — reproduced identical **before** these changes (verified by temporarily restoring the pre-change compatibility record) |
| `tests/unit/test_m8_provenance.py::TestShippedSidecars` | 2 | iterates all `models/*.json` asserting every sidecar is the 231-feature universal contract; the models dir has held PE-subtype sidecars since the Win32/Win64 missions |
| `tests/unit/test_ml/test_pdf_malware_schema.py::test_report_matches_json_and_no_raw_pdfs_tracked` | 1 | a stray `test_source_mask.npy` in the PDF experiment dir (PDF-scope, out of mission) |

## 15. Universal Retirement & Backup Summary

| Item | Location / value |
|---|---|
| Artifact (preserved) | `models/xgboost_v1.0.joblib`, SHA `a763c06f3bc03798d6916c335422baa17e650c7a3889a110cf706e7fc58c7ab8` |
| Pre-retirement sidecar backup | `experiments/pe_separation_2026-11-13/universal_retirement/backup/xgboost_v1.0.json.pre_retirement`, SHA `4f7a9c02433d3c6b2c70ef7c58f01f4cc22b332f6c180f1fd9a5b7ebeba2248f` |
| Post-retirement sidecar | `models/xgboost_v1.0.json` SHA `207d654c0add1bbc335c00f11d12c56a1a6fa81c7505efd43de56caf3f6323e2` |
| Recovery of retirement | restore the backup file over `models/xgboost_v1.0.json` (sidecar only; artifact never moved) |

## 16. Limitations & Unresolved Items

1. **.NET remains activation-gated.** The dedicated .NET model is validated but inactive; .NET uploads get an honest refusal (`ExperimentalCandidateInactive`) exactly as before. Activating it was out of scope (would be a deployment decision, not a routing change).
2. **Real-file baseline scope.** The baseline uses the repository's synthetic, never-executed PE fixtures (the only safe static samples available); real sample `where.exe` is exercised through `test_ooxml_validation.py` (pre-existing stale expectations noted above).
3. **Pre-existing failures** listed in §14 were not fixed — they belong to other file types' missions and touching them would violate the PE-only scope.
4. The universal sidecar now embeds a `retirement` record; its digest changed by design (documented above, backed up, and whitelisted in the artifact-protection test with an in-sidecar provenance check).

## 17. Final Routing Table

| Input | Resolved production model | Behavior |
|---|---|---|
| Win32 PE | **win32_candidate v0.3.0** | predicts; confidence & threshold from sidecar-free sklearn boundary (unchanged) |
| Win64 PE | **win64_candidate v0.3.0** | predicts |
| .NET PE | dotnet_candidate v0.1.0 (named) | refuses: `ExperimentalCandidateInactive`; static analysis stands |
| Undetermined PE subtype | none | refuses: `PESubtypeIndeterminate` |
| PE with no capability-bearing model | none | refuses: `PESubtypeNotValidated` — **Universal can never answer PE** |
| PDF / APK / ELF / Office / scripts | their own dedicated families | unchanged |

**Acceptance criteria 1–11: met** (with criterion 4 satisfied via exact parity of the preserved .NET refusal gate; criterion 11 evidenced throughout this report).
