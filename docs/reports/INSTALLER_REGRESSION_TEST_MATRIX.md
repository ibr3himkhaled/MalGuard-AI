# Installer and CAPA Regression Test Matrix

Date: 2026-12-17

## 1. Inno Setup and overlay recognition

All rows are automated tests in
`tests/unit/test_analyzers/test_pe_inno_recognition.py` unless noted.

| Case | Fixture / test | Expected recognition | Actual recognition | Overlay behavior |
|------|----------------|---------------------|--------------------|------------------|
| Valid Inno Setup v2 structural fixture | `build_inno_setup_pe()`; `test_valid_inno_setup_structural_fixture_is_confirmed` | `inno` / confirmed | `inno` / confirmed; table v2, CRC valid, SetupID 6.7.0, EXE header valid, overlay offset matches, `zlb\x1a` present, reasons `[]` | offset 1536; offset/size/ratio/entropy preserved and equal to measured tail |
| Valid Inno Setup v1 table + pre-6.7 compressed header | `build_inno_setup_pe(table_version=1, exe_header_layout="uint32")`; `test_version_one_inno_offset_table_is_confirmed` | `inno` / confirmed | `inno` / confirmed; table v1, SetupID 6.1.0 | preserved |
| Malformed table CRC | flipped table CRC byte; `test_malformed_inno_table_crc_is_probable_not_confirmed` | probable, not confirmed | `inno` / probable; `table_crc_invalid` reason | measurements preserved |
| Truncated installer | 4,241-byte fixture cut to 3,000 bytes; `test_truncated_inno_installer_is_probable_and_safe` | probable / safe, no exception | `inno` / probable; `offsets_out_of_bounds` reason; did not crash | truncated tail measured accurately |
| Conflicting overlay marker | overlay start changed to `NOT-ZLIB`; `test_conflicting_overlay_marker_is_probable_not_confirmed` | probable, not confirmed | `inno` / probable; `overlay_chunk_id_missing` reason; offset still matches table | preserved |
| Generic executable + large high-entropy overlay | 1,024-byte PE + 64 KiB overlay; `test_generic_executable_with_large_high_entropy_overlay_stays_unrecognized` | unrecognized | `container: null`; risk wording "no installer/archive container was recognized"; contribution unchanged 19.0 | offset/size/ratio/entropy preserved |
| Unrelated packed executable | PE + `UPX!`/high-entropy overlay; `test_unrelated_packed_executable_is_not_inno` | unrecognized | `container: null` | preserved |
| Incidental `Inno Setup` string | PE + repeated text beginning `Inno Setup ...`; `test_incidental_inno_string_in_executable_is_not_recognized` | unrecognized | `container: null` (old prefix rule removed) | preserved |
| Legitimate existing non-Inno container | PE + `MSCF` overlay; `test_supported_non_inno_installer_container_is_preserved` | `cab` preserved | `container: "cab"` | preserved |
| Confirmed context wording | `test_confirmed_inno_context_changes_wording_not_score` | wording distinguishes verified structure, score unchanged | `structurally verified inno container`, version 6.7.0, no points subtracted; contribution 15.0 | n/a |
| Probable context wording | `test_probable_inno_context_is_explicitly_partial_not_confirmed` | explicit partial context, not verified, score unchanged | `probable inno installer structure`; contribution 15.0 | n/a |
| Inno context is not an exemption | `test_inno_fixture_table_magic_is_not_enough_for_zero_score` | suspicious imports and score remain | score > 0; Suspicious API Imports remains | n/a |

Additional structural false-positive controls:

- no filename, extension, publisher, signature presence, or exact hash is used;
- confirmed recognition requires CRC + bounds + SetupID + compressed EXE header
  + overlay linkage, not a single string or magic byte prefix;
- detection never decompresses or executes payloads; it reads bounded metadata
  and enforces range checks.

## 2. CAPA and security-intelligence behavior

| Case | Test / location | Expected | Actual |
|------|-----------------|----------|--------|
| Normal successful CAPA JSON | `tests/unit/test_security_intelligence/test_capa_runner.py` `test_json_is_read_from_communicate_text` | completed_no_findings | passed |
| Rule match + ATT&CK refs | `test_rule_matches_keep_capa_provenance`, `test_pe_risk_scenario_matrix.py` `test_11_capa_success_exposes_attack_references` | completed_with_findings + refs | passed |
| Deliberately slow subprocess / timeout | `test_capa_runner.py` `test_timeout_is_explicit_and_kills_the_process_tree` | timeout, status not completed, child+parent killed, matches empty | passed |
| Timeout diagnostics and fallback kill | `test_capa_diagnostics.py` `test_timeout_keeps_diagnostics_sanitized_and_bounded` | `timed_out=true`, `timeout_seconds`, `exit_code`; bounded/redacted stderr; fallback kill | passed |
| Output exceeding configured bound | `test_capa_output_is_capped_while_pipes_are_drained`, `test_capa_output_cap_applies_across_both_pipes` | error, truncated diagnostic, bounded size | passed |
| Non-zero exit code | `test_capa_nonzero_exit_does_not_return_child_stderr`, `test_nonzero_exit_keeps_error_and_adds_sanitized_diagnostics` | error with exit code and sanitized excerpts | passed |
| Malformed JSON output | `test_capa_runner.py` `test_malformed_json_is_error_with_diagnostics` | `error` with exit code and stdout excerpt | passed |
| Missing CAPA executable | `test_capa_runner.py` `test_missing_capa_binary_is_external_service_unavailable`; diagnostics missing-binary test | `external_service_unavailable`, `capa binary not found` | passed |
| Large file behavior | `test_capa_runner.py` `test_large_installer_file_is_passed_whole_without_timeout_increase` | whole resolved path passed; default timeout remains 60 s | passed |
| Timeout does not become clean success | timeout tests + `test_worker_enrichment_pipeline_regression.py` `test_capa_timeout_payload_stays_timeout_with_diagnostics` | status `timeout`, no evidence, diagnostics preserved | passed |
| ATT&CK dependency failure / timeout skip | `tests/unit/test_security_intelligence/test_integration.py` `test_attack_mapping_inherits_capa_failure`, `test_attack_mapping_inherits_capa_timeout` | `skipped_dependency_failed`, no mappings/layer | passed |
| Worker timeout supervision | `tests/integration/test_m4_isolation.py` timeout tests; `tests/integration/test_remediation_scenarios.py` scenario 7 | worker timeout terminal, process tree reclaimed, no features | passed (the one unrelated baseline failure in `test_m4_isolation.py` is script scoring, noted below) |
| Stable coverage denominator | `tests/unit/test_security_intelligence/test_coverage_and_pe_evidence.py` | timeout/error/skipped not completed; PE missing CAPA partial | passed |
| Exact LocalSend reference (manual static) | CAPA v10.0.0 + rules, 60 s bound | honest timeout, exit 15, no matches, installer warning in diagnostics, no leftover process | timeout 60.0135 s; `stderr_excerpt` contains `(internal) installer file limitation`; leftover CAPA processes `[]` |

## 3. Compatibility and file-format regression suites

| Suite / area | Command selection | Result |
|--------------|-------------------|--------|
| Consolidated relevant regression run (final code) | `pytest tests/unit/test_analyzers tests/unit/test_security_intelligence tests/unit/test_validation tests/unit/test_execution tests/unit/test_ml/test_shared_byte_stats.py tests/unit/test_ml/test_shared_pefile_parse.py tests/unit/test_ml/test_large_pe_extraction.py tests/integration/test_worker_protocol.py tests/integration/test_worker_username_capa.py tests/integration/test_supported_types_contract.py tests/integration/test_file_type_validation.py tests/integration/test_all_analyzers_api.py tests/integration/test_remediation_scenarios.py tests/integration/test_m4_isolation.py -q` (CAPA directory on `PATH`) | **1730 passed, 4 skipped, 1 failed** in 563.19s; the sole failure is the pre-existing baseline below |
| PE analyzer, PE risk context, PE risk scenario matrix, PE provenance, PE coverage audit, Inno recognition | included in consolidated run (`tests/unit/test_analyzers`) | all passed; new Inno recognition file **13 passed** |
| PE validation | included in consolidated run (`tests/unit/test_validation`) | all passed |
| Shared PE parsing / overlay statistics / large PE extraction | included in consolidated run (`test_shared_pefile_parse.py`, `test_shared_byte_stats.py`, `test_large_pe_extraction.py`) | all passed |
| CAPA runner, diagnostics, sample path, bundle paths, worker enrichment, security-intelligence | included in consolidated run (`tests/unit/test_security_intelligence`, focused CAPA/worker set **68 passed** with new tests) | all passed |
| Worker protocol / isolation / remediation scenarios / file-type contracts | included in consolidated run (`test_worker_protocol.py`, `test_m4_isolation.py`, `test_remediation_scenarios.py`, `test_supported_types_contract.py`, `test_file_type_validation.py`, `test_all_analyzers_api.py`) | passed except the pre-existing baseline failure below |
| Other file formats | included in consolidated run (`tests/unit/test_analyzers`: APK, PDF, ELF, scripts, archive, OOXML, legacy Office, MSI; plus validation/contracts) | all passed |
| Risk-engine and finding-evidence focused checks | `pytest tests/unit/test_risk_explanations_m11.py tests/unit/test_apk_risk_and_outcome.py tests/unit/test_analyzers/test_risk_engine.py -q` (**35 passed**); `pytest tests/unit/test_evidence/test_finding_evidence.py tests/unit/test_evidence/test_contract_selection.py -q` (**24 passed**) | all passed |

Known baseline caveat: on this checkout
`tests/integration/test_m4_isolation.py::TestSafetySafeguardsSurviveIsolation::test_script_scored_across_the_process_boundary`
fails identically on unmodified `main` at `ce7fd32` (`suspicious` versus
expected `malicious` when `ml_prediction == 1`). It is not caused by these
changes and is reported rather than hidden.

## 4. Real-sample static recognition checks (manual, no execution)

| Sample | Expected / actual container | Result |
|--------|-----------------------------|--------|
| LocalSend 1.19.0 (`0df763...c01e0`) | confirmed `inno` | table v2, CRC valid, setup data 6.7.0, overlay starts `zlb\x1a` |
| CrystalDiskInfo 9.9.5 | confirmed `inno` | table v1, CRC valid, setup data 6.1.0 |
| Free Download Manager `fdm_x64_setup.exe` | confirmed `inno` | table v2, CRC valid, setup data 6.5.2, pre-6.7 compressed header |
| Intel Driver & Support Assistant installer | existing `cab` preserved | not misclassified as Inno |
| DroidCam Setup 6.5.3 | existing `nsis` preserved | not misclassified as Inno |
