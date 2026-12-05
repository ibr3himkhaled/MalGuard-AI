# Model Dependent Test Audit

**Date:** 2026-11-25

## Policy

- `requires_model_artifacts`: tests that need trained/deployed model artifacts or model-backed inference paths. Auto-skipped when required artifacts are absent.
- `requires_external_corpus`: tests that need mounted/external datasets/corpora. Auto-skipped when explicit paths are absent.
- Existing `requires_models`/`requires_production_state` retained.
- Profiles: Core CI excludes `requires_model_artifacts or requires_external_corpus`; Model Artifact Verification selects `requires_model_artifacts`; External Dataset Evaluation selects `requires_external_corpus`.

## Current profile counts (fixed tree)

| Profile | Command | Result |
|---|---:|---|
| Default/full | `pytest tests -q ...` | 5305 passed, 531 skipped, 1 xfailed, 2288.87s |
| Model artifacts | `pytest tests -q -m "requires_model_artifacts" ...` | 111 passed, 94 skipped, 5712 deselected, 228.73s |
| External corpus | `pytest tests -q -m "requires_external_corpus" ...` | 14 passed, 92 skipped, 5711 deselected, 64.87s |
| Core CI (selected by marker) | `-m "not requires_model_artifacts and not requires_external_corpus"` | 210 deselected in clean-mirror selection; fixed-tree default run is green; clean-mirror core command had 181 failed/424 errors/4079 passed/438 skipped/210 deselected - see CLEAN_CHECKOUT_CI_REPORT.md |

## 37 historical STATE failures (`model37.txt`)

Source: `C:\Users\Ibrahim\AppData\Local\Temp\opencode\model37.txt` (37 node IDs; line 38 was flaky Win64 probe, excluded from STATE).

| Node ID | Disposition | Rationale |
|---|---|---|
| `tests/integration/test_file_type_validation.py::TestInferenceGate::test_active_universal_model_still_supports_apk_and_pdf` | **Hermetic/keep in Core CI** | Route-contract assertion; no model execution required. |
| `tests/integration/test_elf_candidate.py::TestElfScoredPath::test_elf_is_scored_through_the_single_inference_path` | **Profile 2 - requires_model_artifacts** | Exercises real ELF scoring through inference path. |
| `tests/integration/test_elf_candidate.py::TestElfScoredPath::test_elf_analysis_detail_exposes_real_ml_evidence` | **Profile 2** | Needs real ML evidence/detail. |
| `tests/integration/test_elf_validation.py::test_elf_validation_sample_available[partial_elf_header-elf]` | **Profile 2** | Model-backed ELF validation path in historical failure; marked/requires model artifacts. |
| `tests/integration/test_elf_validation.py::test_elf_validation_sample_available[truncated_after_phdr-elf]` | **Profile 2** | Same. |
| `tests/integration/test_elf_validation.py::test_elf_validation_sample_available[truncated_at_phdr_boundary-elf]` | **Profile 2** | Same. |
| `tests/integration/test_elf_validation.py::test_elf_validation_sample_available[truncated_mid_phdr-elf]` | **Profile 2** | Same. |
| `tests/integration/test_elf_validation.py::test_geographically_named_elf_candidate_stays_inactive` | **Replaced/covered** | Replaced by `test_elf_candidate_scores_through_the_single_inference_path`; marked Profile 2. |
| `tests/integration/test_end_to_end_flow.py::TestEndToEndFlow::test_archive_still_refuses_when_active_models_are_ready` | **Profile 2** | Archive route now active-model dependent; marked. |
| `tests/integration/test_end_to_end_flow.py::TestEndToEndFlow::test_pdf_is_routed_to_the_pdf_model` | **Profile 2** | Real PDF model routing; marked. |
| `tests/integration/test_end_to_end_flow.py::TestEndToEndFlow::test_pe_is_routed_to_the_pe_model` | **Profile 2** | Real PE model routing; marked. |
| `tests/integration/test_end_to_end_flow.py::TestEndToEndFlow::test_script_is_routed_to_the_script_model` | **Profile 2** | Real script model routing; marked. |
| `tests/integration/test_end_to_end_flow.py::TestMLHistoryAndDetail::test_ml_fields_persisted_in_database` | **Profile 2** | Requires ML-populated DB fields; marked. |
| `tests/integration/test_end_to_end_flow.py::TestMLHistoryAndDetail::test_ml_fields_round_trip_through_history_api` | **Profile 2** | Requires ML-populated history; marked. |
| `tests/integration/test_legacy_office_validation.py::TestLegacyOfficeAvailability::test_legacy_office_is_accepted[legit.ppt-ppt]` | **Profile 2** | Historical model-dependent path; covered by legacy office validation set and markers. |
| `tests/integration/test_m4_validation.py::TestAnalyzeEndpointWithScript::test_returns_structured_script_evidence` | **Profile 2** | Model-backed script evidence; marked in current M4 flow. |
| `tests/integration/test_ml_capability_readiness.py::TestMLCapabilityHonesty::test_archive_reports_no_models_not_unsupported` | **Profile 2** | Capability/readiness tied to real model deployment state. |
| `tests/integration/test_pe_inference.py::TestPEInference::test_pe_e2e_active_model_still_supports_pe` | **Profile 2** | Real PE inference. |
| `tests/integration/test_pe_inference.py::TestPEInference::test_pe_model_contract_covers_only_the_active_pe_model` | **Profile 2** | Real model contract. |
| `tests/integration/test_pe_inference.py::TestPEInference::test_pe_submission_reaches_the_active_pe_model` | **Profile 2** | Real PE model. |
| `tests/integration/test_pe_inference.py::TestPEInference::test_script_is_scored_by_the_script_candidate` | **Profile 2** | Real script scoring. |
| `tests/integration/test_pe_inference.py::TestPEInference::test_archive_is_scored_report_only` | **Profile 2** | Real archive scoring/report-only path. |
| `tests/integration/test_win64_in_process_integration.py::*` (all 22 nodes listed) | **Profile 2 - requires_model_artifacts** | Real Win64/Win32/ELF/active production inference, spy/in-process integration; require win64 artifacts/candidate deployment. Marked module-level `requires_model_artifacts(WIN64_ARTIFACT, WIN64_SIDECAR)`. |

## Notes

- No test was moved to Profile 2 solely to hide a failure; model-backed assertions remain model-backed.
- `test_file_type_validation...apk_and_pdf` remains the only hermetic case among the historical 37.
- Win64 modules missing artifact guards were given module-level `requires_model_artifacts` because they copy/use untracked `experiments/win64_candidate_v0.3.0.*` or depend on deployed model routing.
- `test_ember2024_parity.py` now carries `requires_external_corpus` (EMBER2024 PDF test split path) and `requires_model_artifacts` for model-scoring class.
