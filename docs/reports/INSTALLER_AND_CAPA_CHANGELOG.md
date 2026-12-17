# Installer Recognition and CAPA Timeout Changelog

Date: 2026-12-17
Baseline: `main` at `ce7fd32faa8dd135f8ef1fb85a083b593d0eac11` (PR #115 merged).
Branch: `feat/inno-setup-recognition-capa-timeout`.

## Files changed

Code:

- `malguard/analyzers/pe/raw_record.py`
- `malguard/risk/engine.py`
- `malguard/security_intelligence/capa/runner.py`

Tests / fixtures:

- `tests/unit/test_analyzers/test_pe_inno_recognition.py` (new)
- `tests/support/inno_setup_fixture.py` (new structural fixture builder)
- `tests/unit/test_security_intelligence/test_capa_diagnostics.py`
- `tests/unit/test_security_intelligence/test_capa_runner.py`
- `tests/unit/test_security_intelligence/test_worker_enrichment_pipeline_regression.py`

Reports:

- `docs/reports/INNO_SETUP_RECOGNITION_REVIEW.md`
- `docs/reports/CAPA_TIMEOUT_ROOT_CAUSE.md`
- `docs/reports/LOCALSEND_1190_REFERENCE_VALIDATION.md`
- `docs/reports/INSTALLER_REGRESSION_TEST_MATRIX.md`
- `docs/reports/INSTALLER_AND_CAPA_CHANGELOG.md`

## Root causes corrected

1. **Inno Setup overlay recognition:** the previous prefix check
   (`head.startswith(b"Inno Setup")`) assumed the Inno Setup marker sits at the
   start of the overlay. Modern Inno Setup (including LocalSend 1.19.0) appends
   `ZLIBID` (`zlb\x1a`) compressed chunks at the overlay boundary and stores the
   real structural metadata in the PE `RCDATA 11111` SetupLdr offset table
   (`Offset0`/`Offset1`/`OffsetEXE` + CRCs + SetupID). The old check missed the
   offset-table structure and was also loose enough to match incidental text.
   The analyzer now validates the offset table (v1/v2), CRC, bounds, SetupID,
   compressed-EXE header (pre-6.7 and 6.7 layouts), and overlay boundary/chunk
   linkage; it reports confirmed/probable/unrecognized states and preserves all
   original overlay measurements.
2. **CAPA timeout reporting:** CAPA v10.0.0 genuinely cannot complete the
   19.9 MB LocalSend installer within 60 s (or 240 s in the diagnostic bound);
   its own debug log reports `(internal) installer file limitation` after
   ~35 s and full vivisect analysis does not finish. The previous timeout
   diagnostics dropped the bounded stderr that explained this. Timeout results
   now retain sanitized, bounded stdout/stderr excerpts while keeping the
   status `timeout`, error string, 60 s bound, process-tree kill, and ATT&CK
   dependency skip unchanged.

## Behavior changes

- PE overlays with a structurally verified Inno Setup loader chain now have
  `overlay.container = "inno"`, `container_confidence = "confirmed"`, and
  `container_evidence` describing the verified structures (table version,
  offset, CRC validity, setup data version, compressed EXE header, overlay
  linkage, reasons).
- Partial/malformed/conflicting Inno structures are `probable` with explicit
  `reasons`; generic `Inno Setup` text, packed executables, and high-entropy
  unexplained overlays remain `container = null`.
- The High Entropy finding description renders confirmed vs probable Inno
  context with the measured overlay facts; the finding and its contribution
  remain unchanged.
- CAPA timeout diagnostics include bounded redacted `stdout_excerpt` and
  `stderr_excerpt` (for LocalSend this surfaces CAPA's installer limitation
  warning).

## Explicitly unchanged policies

- Risk Engine weights, thresholds, scoring formula, and Medium/Suspicious
  result behavior.
- ML models, artifacts, feature schemas (373-column PE contract), thresholds,
  calibration, model selection, report-only semantics, and Authenticode
  digest-verification semantics.
- Structural validation, suspicious API import scoring, and PE architecture
  routing (no architecture mismatch is asserted for the PE32 installer stub).
- CAPA 60 s default timeout, output cap, environment isolation, worker
  timeout/memory supervision, and process-tree termination.
- ATT&CK skip behavior on CAPA timeout/error; MISP not-configured handling;
  coverage arithmetic.
- Existing non-Inno container signatures (`7z`, `rar`, `zip`, `cab`, `msi`,
  `nsis`, `installshield`).
- No filename/publisher/hash allowlist, no Benign conversion, no suppression
  of entropy or import findings, no executable extraction/execution.

## Test commands and results

Local validation used `C:\Users\Ibrahim\MalGuard\.venv\Scripts\python.exe`
with the CAPA v10.0.0 directory prepended to `PATH` for the focused CAPA
integration tests:

- `pytest tests/unit/test_analyzers/test_pe_inno_recognition.py -q`
  -> **13 passed**.
- `pytest tests/unit/test_analyzers/test_pe_inno_recognition.py
  tests/unit/test_analyzers/test_pe_risk_context.py
  tests/unit/test_analyzers/test_pe_risk_scenario_matrix.py
  tests/unit/test_security_intelligence/test_capa_runner.py
  tests/unit/test_security_intelligence/test_capa_diagnostics.py
  tests/unit/test_security_intelligence/test_worker_enrichment_pipeline_regression.py
  tests/unit/test_security_intelligence/test_integration.py
  tests/integration/test_worker_username_capa.py -q`
  -> **68 passed** in 21.91s.
- Consolidated relevant regression run:
  `pytest tests/unit/test_analyzers tests/unit/test_security_intelligence
  tests/unit/test_validation tests/unit/test_execution
  tests/unit/test_ml/test_shared_byte_stats.py
  tests/unit/test_ml/test_shared_pefile_parse.py
  tests/unit/test_ml/test_large_pe_extraction.py
  tests/integration/test_worker_protocol.py
  tests/integration/test_worker_username_capa.py
  tests/integration/test_supported_types_contract.py
  tests/integration/test_file_type_validation.py
  tests/integration/test_all_analyzers_api.py
  tests/integration/test_remediation_scenarios.py
  tests/integration/test_m4_isolation.py -q`
  -> **1730 passed, 4 skipped, 1 failed** in 563.19s.
  The sole failure is the pre-existing baseline
  `tests/integration/test_m4_isolation.py::TestSafetySafeguardsSurviveIsolation::test_script_scored_across_the_process_boundary`
  (`suspicious` versus expected `malicious`); it fails identically on
  unmodified `main` at `ce7fd32faa8dd135f8ef1fb85a083b593d0eac11`.
- Risk/finding-evidence focused checks:
  `pytest tests/unit/test_risk_explanations_m11.py tests/unit/test_apk_risk_and_outcome.py tests/unit/test_analyzers/test_risk_engine.py -q`
  -> **35 passed**;
  `pytest tests/unit/test_evidence/test_finding_evidence.py tests/unit/test_evidence/test_contract_selection.py -q`
  -> **24 passed**.
- Exact LocalSend static validation: `PEAnalyzer` + `RiskEngine` confirmed
  Inno Setup 6.7.0 and preserved score 27.4; `CapaRunner` with CAPA v10.0.0 +
  rules at 60 s returned `timeout` in 60.0135 s with exit 15, zero matches,
  installer-limitation warning in bounded `stderr_excerpt`, and no leftover
  CAPA process.
- Ruff on changed Python files: no new findings; 4 pre-existing findings on
  untouched lines (`AuthenticodeNotSignedError` unused import in
  `raw_record.py`; three long lines in `capa/runner.py`). CI Ruff ratchet and
  Mypy ratchet jobs passed on the implementation commit.
- Mypy on changed Python files (`--python-version 3.12`): 86 pre-existing
  errors in 27 imported/test files; the only reported line in a changed file
  is the pre-existing `SignedPEFile.iter_signed_datas` dynamic attribute at
  `raw_record.py`; no new errors in changed lines.
- Frontend tests/typecheck/lint/build were not run because this change does
  not modify frontend source, UI types, or API response schemas.

## Commit and PR

- Implementation, tests, and report commit:
  `a6d8c116c360224a04907d191d1d7e0877d4c95a`
- PR: https://github.com/ibr3himkhaled/MalGuard-AI/pull/116 (open, unmerged)
- CI: GitHub Actions checks run on PR #116; final status is reported in the
  PR checks and task summary.
