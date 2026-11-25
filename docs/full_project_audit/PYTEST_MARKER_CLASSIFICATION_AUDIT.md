# Pytest Marker Classification Audit

**Date:** 2026-11-25

## Commands

- `pytest tests -q -ra -m requires_model_artifacts -p no:cacheprovider --durations=20 --junitxml ...profile_model_after_markers.xml`
- `pytest tests -q -ra -m requires_external_corpus -p no:cacheprovider --durations=20 --junitxml ...profile_corpus_after_markers.xml`
- `pytest tests -q -ra -m "not requires_model_artifacts and not requires_external_corpus" ...` (clean mirror fix7)

## Counts

| Profile | Pass | Fail | Error | Skip | Deselected | Duration | Evidence |
|---|---:|---:|---:|---:|---:|---:|---|
| Model Artifact | 528 | 0 | 0 | 281 | 5008 | 431.47s | profile_model_after_markers.xml/log |
| External Corpus | 14 | 0 | 0 | 92 | 5711 | 71.92s | profile_corpus_after_markers.xml/log |
| Core CI clean mirror fix7 | 4250 | 0 | 0 | 440 (junit) | 630 | 1643.44s | clean_core_after_fix7.xml/log |

## Original 36 model-dependent tests (historical STATE list)

| Node | Profile/marker | Outcome (this pass) | Notes |
|---|---|---|---|
| `tests/integration/test_file_type_validation.py::TestInferenceGate::test_active_universal_model_still_supports_apk_and_pdf` | Core (hermetic, preserved) | Core: 1 passed (targeted) | Must remain in Core CI |
| `tests/integration/test_elf_candidate.py::TestElfScoredPath::test_elf_is_scored_through_the_single_inference_path` | requires_model_artifacts | Not present by exact node id in model profile xml | Check rename/replacement; see MODEL_DEPENDENT_TEST_AUDIT.md disposition |
| `tests/integration/test_elf_candidate.py::TestElfScoredPath::test_elf_analysis_detail_exposes_real_ml_evidence` | requires_model_artifacts | Not present by exact node id in model profile xml | Check rename/replacement; see MODEL_DEPENDENT_TEST_AUDIT.md disposition |
| `tests/integration/test_elf_validation.py::test_elf_validation_sample_available[partial_elf_header-elf]` | requires_model_artifacts | Not present by exact node id in model profile xml | Check rename/replacement; see MODEL_DEPENDENT_TEST_AUDIT.md disposition |
| `tests/integration/test_elf_validation.py::test_elf_validation_sample_available[truncated_after_phdr-elf]` | requires_model_artifacts | Not present by exact node id in model profile xml | Check rename/replacement; see MODEL_DEPENDENT_TEST_AUDIT.md disposition |
| `tests/integration/test_elf_validation.py::test_elf_validation_sample_available[truncated_at_phdr_boundary-elf]` | requires_model_artifacts | Not present by exact node id in model profile xml | Check rename/replacement; see MODEL_DEPENDENT_TEST_AUDIT.md disposition |
| `tests/integration/test_elf_validation.py::test_elf_validation_sample_available[truncated_mid_phdr-elf]` | requires_model_artifacts | Not present by exact node id in model profile xml | Check rename/replacement; see MODEL_DEPENDENT_TEST_AUDIT.md disposition |
| `tests/integration/test_elf_validation.py::test_geographically_named_elf_candidate_stays_inactive` | requires_model_artifacts | Not present by exact node id in model profile xml | Check rename/replacement; see MODEL_DEPENDENT_TEST_AUDIT.md disposition |
| `tests/integration/test_end_to_end_flow.py::TestEndToEndFlow::test_archive_still_refuses_when_active_models_are_ready` | requires_model_artifacts | Not present by exact node id in model profile xml | Check rename/replacement; see MODEL_DEPENDENT_TEST_AUDIT.md disposition |
| `tests/integration/test_end_to_end_flow.py::TestEndToEndFlow::test_pdf_is_routed_to_the_pdf_model` | requires_model_artifacts | Not present by exact node id in model profile xml | Check rename/replacement; see MODEL_DEPENDENT_TEST_AUDIT.md disposition |
| `tests/integration/test_end_to_end_flow.py::TestEndToEndFlow::test_pe_is_routed_to_the_pe_model` | requires_model_artifacts | Not present by exact node id in model profile xml | Check rename/replacement; see MODEL_DEPENDENT_TEST_AUDIT.md disposition |
| `tests/integration/test_end_to_end_flow.py::TestEndToEndFlow::test_script_is_routed_to_the_script_model` | requires_model_artifacts | Not present by exact node id in model profile xml | Check rename/replacement; see MODEL_DEPENDENT_TEST_AUDIT.md disposition |
| `tests/integration/test_end_to_end_flow.py::TestMLHistoryAndDetail::test_ml_fields_persisted_in_database` | requires_model_artifacts | Not present by exact node id in model profile xml | Check rename/replacement; see MODEL_DEPENDENT_TEST_AUDIT.md disposition |
| `tests/integration/test_end_to_end_flow.py::TestMLHistoryAndDetail::test_ml_fields_round_trip_through_history_api` | requires_model_artifacts | Not present by exact node id in model profile xml | Check rename/replacement; see MODEL_DEPENDENT_TEST_AUDIT.md disposition |
| `tests/integration/test_legacy_office_validation.py::TestLegacyOfficeAvailability::test_legacy_office_is_accepted[legit.ppt-ppt]` | requires_model_artifacts | Not present by exact node id in model profile xml | Check rename/replacement; see MODEL_DEPENDENT_TEST_AUDIT.md disposition |
| `tests/integration/test_m4_validation.py::TestAnalyzeEndpointWithScript::test_returns_structured_script_evidence` | requires_model_artifacts | Not present by exact node id in model profile xml | Check rename/replacement; see MODEL_DEPENDENT_TEST_AUDIT.md disposition |
| `tests/integration/test_ml_capability_readiness.py::TestMLCapabilityHonesty::test_archive_reports_no_models_not_unsupported` | requires_model_artifacts | Not present by exact node id in model profile xml | Check rename/replacement; see MODEL_DEPENDENT_TEST_AUDIT.md disposition |
| `tests/integration/test_pe_inference.py::TestPEInference::test_pe_e2e_active_model_still_supports_pe` | requires_model_artifacts | Not present by exact node id in model profile xml | Check rename/replacement; see MODEL_DEPENDENT_TEST_AUDIT.md disposition |
| `tests/integration/test_pe_inference.py::TestPEInference::test_pe_model_contract_covers_only_the_active_pe_model` | requires_model_artifacts | Not present by exact node id in model profile xml | Check rename/replacement; see MODEL_DEPENDENT_TEST_AUDIT.md disposition |
| `tests/integration/test_pe_inference.py::TestPEInference::test_pe_submission_reaches_the_active_pe_model` | requires_model_artifacts | Not present by exact node id in model profile xml | Check rename/replacement; see MODEL_DEPENDENT_TEST_AUDIT.md disposition |
| `tests/integration/test_pe_inference.py::TestPEInference::test_script_is_scored_by_the_script_candidate` | requires_model_artifacts | Not present by exact node id in model profile xml | Check rename/replacement; see MODEL_DEPENDENT_TEST_AUDIT.md disposition |
| `tests/integration/test_pe_inference.py::TestPEInference::test_archive_is_scored_report_only` | requires_model_artifacts | Not present by exact node id in model profile xml | Check rename/replacement; see MODEL_DEPENDENT_TEST_AUDIT.md disposition |
| `tests/integration/test_win64_in_process_integration.py::*` | requires_model_artifacts | module: {'pass': 31} | Marked module-level requires_model_artifacts; real in-process Win64/Win32/ELF inference tests |

## Classification checks

- Hermetic inference-gate test `test_file_type_validation::TestInferenceGate::test_active_universal_model_still_supports_apk_and_pdf` remains in Core CI and passed.
- Deployment-dependent selection/matrix/routing/registry/presentation tests were moved to `requires_model_artifacts` because clean mirror has no `models/` deployment; this is profile-correct but reduces Core coverage for those behaviors. Model Artifact profile should be rerun regularly.
- External-corpus tests remain marked `requires_external_corpus` and are excluded from Core; missing corpora produce explicit skips/diagnostics.
- No broad skip markers used to force green; skips are reasoned and profile/env specific.

## Remaining limitations

- Model Artifact profile skips (281) include external/env-missing samples and artifact/model-specific inapplicable cases; no fail/error.
- External Corpus profile skips (92) due missing mounted external datasets/volumes.
- GitHub Actions/Docker NOT VERIFIED. M11 drift BLOCKED pending owner decision.