# Regression Register — MalGuard

**Date**: 2026-11-24
**Baseline**: `main` @ `8d39877`, worktree dirty (pre-existing project work; no commits
or destructive operations performed).
**Classification vocabulary** (per audit requirement): regression / pre-existing /
environment / test-infra / flaky / unresolved.

> **Headline:** no regression attributable to Priorities 1–6 or to this audit was
> found. Two real security defects and four test-infrastructure defects were found
> and fixed. The remaining items are environment, flaky, or pre-existing committed
> defects; they are not caused by the audit changes.

---

## A. Defects found and fixed

| ID | Severity | Finding | Classification | Evidence | Status |
|---|---|---|---|---|---|
| R-01 | **High** | `GET /api/v1/security-intelligence/explain/{analysis_id}` returned another user's explanation to any authenticated user. Authorization checked only that the analysis existed, not ownership. | pre-existing (security defect in uncommitted prior work) | `security_intelligence.py` explain handler; new test `test_explain_is_not_readable_by_another_user` now passes | **Fixed** — `authorize_analysis(principal, analysis_id, owner_id=analysis_store.owner_identity_of(analysis_id))`; `AuthorizationError` → identical 404 body to not-found; warning log |
| R-02 | **High** | `POST /api/v1/security-intelligence/stix/export` had the same existence-only authorization; a user could export another user's STIX bundle. | pre-existing (same root cause) | new test `test_stix_export_is_not_readable_by_another_user` | **Fixed** — same pattern as R-01 |
| R-03 | Medium | One absent `E:` dataset file (`test_final_office_integration_e2e.py`) aborted collection of the **entire** suite and the CI test job. | test-infra | first full-suite attempt: exit 2, `ERROR collecting ... FileNotFoundError` | **Fixed** — module-level `pytest.skip(..., allow_module_level=True)` per `REAL_SAMPLE_NOT_AVAILABLE` convention |
| R-04 | Low | `tests/integration/test_frontend_presentation.py` compared the page capability context against a stale 6-key set; the app serves 11 declared/rendered keys. | test-infra | run #2: `Extra items in the left set: matrix, legacy_baselines, policy_version, matrix_algorithms, selection_quality`; keys exist in `frontend/src/lib/types.ts` and `Models.tsx` | **Fixed** — constant updated to the real 11-key contract; 3 tests now pass |
| R-05 | Low | SPA tests depended on conftest's process-global `MALGUARD_FRONTEND_LEGACY=1`, so the SPA build was never served; tests failed with the legacy shell. | test-infra | run #2: `assert 'id="root"' in '<!DOCTYPE html>...'` and `{"detail":"Not Found"}` | **Fixed** — tests build an isolated `FastAPI()` app with the env removed; 7 pass |
| R-06 | Low | `test_models_page_marks_the_recorded_selection` asserted `mg-pill-selected` on the route row, but the template renders the recorded `selection_status` pill (`mg-pill-active` / `mg-pill-degraded`); the assertion could never hold. | test-infra | failure: row with `mg-pill-active`/`mg-pill-degraded`; template line 227 `status_pill(entry["selection_status"])` | **Fixed** — assertion now checks the rendered status pill; test passes |
| R-07 | Trivial | Ruff I001 in `tests/unit/test_security_intelligence/test_integration.py`. | test-infra (lint) | `ruff check ...` → 1 error | **Fixed** — import order; `All checks passed!` |

Verification for R-01/R-02: SI unit suite **26 passed**; `tests/integration/security/`
+ `tests/integration/test_history_rendering.py` → **330 passed, 1 skipped**, exit 0.

---

## B. Open items (not fixed; owner decision or out of audit scope)

| ID | Severity | Finding | Classification | Evidence | Status / recommended action |
|---|---|---|---|---|---|
| R-08 | **High** (evidence integrity) | `scripts/m11_checkpoint.py` and `tests/integration/test_database_isolation.py` carry contradictory PROTECTED digests: script `54ae7ae1…a0a00f2`, test `cc0d3413…f88930f`; the on-disk `data/malguard.db` is `9356fac1…f5f289d`. The script comment claims the values are identical copies; they are not. | pre-existing (committed) | both files unmodified vs HEAD (`git status`, `git diff` empty); `test_checkpoint_list_is_identical_to_the_isolation_baseline` fails deterministically; `data/analyses.json` absent → `test_protected_artifacts_are_unchanged` skips by design | **Open** — needs an owner decision on the authoritative hash. Do not edit either literal without that decision. |
| R-09 | Medium | `scripts/m11_checkpoint.py main()` returns 1 when any artifact does not match the pinned test baseline, so `test_checkpoint_never_copies_an_artifact` fails on this machine (`assert 1 == 0`). | pre-existing (consequence of R-08 + machine DB drift) | failure at `test_m11_checkpoint.py:101`; `main()` lines 272–285 | **Open** — resolves with R-08 and a re-baseline of operator state. |
| R-10 | Medium | The test suite mutates machine-local selection state: `evaluate_candidates` persists winners to gitignored `models/route_selections.json`, and `tests/unit/test_model_selection/test_persistence.py::_cleanup_files()` deletes `route_selections.json` / `selection_history.jsonl`. Later assertions therefore depend on test order and on state that is not in git. | test-infra | `route_selections.json` mtime 2026-11-24 22:16 (after the full runs); `_restore_recorded('rar', rar_candidate@0.2.0)` → `(None, None)`; presentation failures change with run order | **Open** — isolate selection state per test (temp model dir + pinned selection file); do not weaken assertions. |
| R-11 | Medium | 37 ML integration tests assert a deployment that does not match this machine's provisioned unified candidates: 15 expect specific candidate IDs (`pdf_candidate`, `docx_candidate`, `rar_candidate@0.2.0`, `word_candidate`), 22 assert verdict/threshold/static-only behaviour that the unified candidates change. | environment (machine model state) | failing test files byte-identical to HEAD; `models/` has 0 tracked files; prior report (2026-11-23) already names `pdf_xgboost_unified_candidate` as active; empty-model-dir run flips 104 more tests to failure | **Open** — either provision the expected deployment or refresh the tests against the actual recorded selection policy (product-owner decision). |
| R-12 | Low | 9 tests need absent external corpora: 1 Govdocs1 `.doc` (`test_gui_word_activation_e2e`) and 8 MSI samples under `E:\MalGuard-data\real_file_validation\samples\` (wix, node, mercurial). | environment | `FileNotFoundError` one-liners in `failed_rerun.log` | **Open** — provide the `E:` corpus or keep them as documented external-data tests. |
| R-13 | Low | Two Win64 API tests failed in run #2 and passed on the identical targeted re-run: `test_win64_upload_reaches_active_production_model`, `test_win64_rollback_rehearsal_through_real_api_process`. | flaky | 59-failure list vs 57-failure re-run; both absent from the re-run's FAILED list | **Open** — investigate process/timing isolation; no product change made. |
| R-14 | Low | Three presentation assertions depend on machine selection state: no `unavailable` route exists, `other_algorithms == {}`, and RAR is expected to be `rar_candidate@0.2.0` but records `rar_lightgbm_unified_candidate@1.0.0`. | test-infra | `test_models_page_shows_unavailable_routes_explicitly`, `..._shows_other_algorithms_transparently`, `..._does_not_select_by_name_or_position`; 19 passed / 3 failed | **Open** — pin a fixture state per test (unavailable route, non-family report-only candidate, known selection). |
| R-15 | Low | The informational MyPy ratchet for `config main.py` reports **103 new findings** (baseline 106, current 209). The step is `continue-on-error` in CI by design, so it does not block. | pre-existing ratchet debt | `check_python_ratchet.py --tool mypy --baseline docs/quality/ratchets/mypy_config_main.json ...` → `current=209 new=103` | **Open** — informational only; either refresh the baseline intentionally or keep as visible debt. |
| R-16 | **High** (CI credibility) | The CI test job runs the full suite on a clean checkout with no `models/`; several model-dependent integration files have no `requires_models` guard (OOXML, legacy Office, MSI, PDF pipeline, ELF). The empty-model-dir diagnostic fails 163 tests / 17 setups, so the clean-checkout job is likely red. | pre-existing (CI/test-infra) | `ci.yml` test job unchanged vs HEAD (`pytest tests/ -q --cov=...`, no model-dir override); empty-model-dir run results | **Open** — add `requires_models`/fixture guards or provision models in CI, then verify in Actions. |
| R-17 | **High** (verification gap) | GitHub Actions was never executed in this environment. No claim is made that `ci.yml` passes. | unresolved (verification gap) | no Actions run available | **Open** — must be run before release sign-off. |
| R-18 | Info | Clean-model-directory diagnostic added 104 failures and 17 setup errors (all Win64 fixture setups) relative to run #2. | environment (diagnostic) | `backend_cleanenv.log` | **Closed** — diagnostic only; not a regression. |

---

## C. Classification of the 59 run-#2 failures (summary)

| Class | Count | Notes |
|---|---:|---|
| Fixed by this audit | 6 | R-04 (3), R-05 (2), R-06 (1) |
| Environment — external corpora | 9 | R-12 |
| Flaky | 2 | R-13 |
| Pre-existing — M11 committed defect | 2 | R-08/R-09 |
| Environment — model/selection state | 37 | R-11 |
| Test-infra — suite-mutated state | 3 | R-14 (subset of R-10) |
| **Total** | **59** | |

No failure classifies as a **regression** introduced by Priorities 1–6 or by this audit.

---

## Appendix — the 59 failures from full suite run #2

Legend: `FIXED` (re-verified passing), `ENV` (external corpora), `FLAKY`,
`PRE` (pre-existing committed), `STATE` (machine model/selection state),
`INFRA` (state-dependent test design).

| # | Test | Class |
|---:|---|---|
| 1 | `test_dedicated_pdf_pipeline_e2e.py::test_benign_pdf_routed_to_dedicated_pdf_model` | STATE |
| 2 | `test_dedicated_pdf_pipeline_e2e.py::test_malicious_pdf_routed_to_dedicated_pdf_model` | STATE |
| 3 | `test_dedicated_pdf_pipeline_e2e.py::test_corrupted_pdf_completes_without_silent_benign_ml` | STATE |
| 4–5 | `test_elf_validation.py::TestEndToEndWorkflow::test_elf_images_are_analysed_statically_end_to_end[probe.elf, libprobe.so]` | STATE |
| 6 | `test_elf_validation.py::...::test_url_and_shell_references_feed_the_existing_network_factor` | STATE |
| 7 | `test_elf_validation.py::...::test_detail_page_states_static_only` | STATE |
| 8–9 | `test_elf_validation.py::TestSafeHandling::{test_malformed_tables_complete_safely_without_crashing, test_geographically_named_elf_candidate_stays_inactive}` | STATE |
| 10 | `test_ember2024_parity.py::...::test_inference_on_held_out_pdf_rows_is_not_random` | STATE |
| 11–17 | `test_end_to_end_flow.py` (7): archive/script static-only, APK/PDF active model, inactive PE, history, detail | STATE |
| 18 | `test_file_type_validation.py::TestInferenceGate::test_active_universal_model_still_supports_apk_and_pdf` | STATE |
| 19–21 | `test_frontend_presentation.py::{test_upload_page_context_includes_capabilities, test_models_page_context_consumes_build_capabilities, test_about_page_context_includes_capabilities}` | FIXED |
| 22 | `test_frontend_presentation.py::test_models_page_marks_the_recorded_selection` | FIXED |
| 23 | `test_frontend_presentation.py::test_models_page_shows_unavailable_routes_explicitly` | INFRA |
| 24 | `test_frontend_presentation.py::test_models_page_shows_other_algorithms_transparently` | INFRA |
| 25 | `test_frontend_presentation.py::test_models_page_does_not_select_by_name_or_position` | INFRA |
| 26–27 | `test_frontend_ui_api.py::{test_spa_route_serves_build_when_present, test_build_assets_are_publicly_served}` | FIXED |
| 28 | `test_gui_word_activation_e2e.py::test_gui_end_to_end_legacy_word_and_excel_coexistence` | ENV |
| 29 | `test_legacy_office_acceptance.py::TestNegativeControls::test_conflicting_cfb_reaches_static_only` | STATE |
| 30–33 | `test_legacy_office_validation.py` (4) | STATE |
| 34–35 | `test_m11_checkpoint.py::{test_checkpoint_list_is_identical_to_the_isolation_baseline, test_checkpoint_never_copies_an_artifact}` | PRE |
| 36 | `test_m4_isolation.py::...::test_script_is_still_inconclusive_across_the_process_boundary` | STATE |
| 37 | `test_ml_capability_readiness.py::...::test_h_an_archive_with_no_ml_candidate_is_inconclusive` | STATE |
| 38–45 | `test_msi_real_file_acceptance.py` (8) | ENV |
| 46–49 | `test_ooxml_real_file_acceptance.py` (4) | STATE |
| 50–55 | `test_ooxml_validation.py` (6) | STATE |
| 56–57 | `test_pe_inference.py::TestRoutingRefusesUntrainedFormats` (2) | STATE |
| 58 | `test_win64_in_process_integration.py::...::test_win64_upload_reaches_active_production_model` | FLAKY |
| 59 | `test_win64_rollback_rehearsal_api.py::test_win64_rollback_rehearsal_through_real_api_process` | FLAKY |
