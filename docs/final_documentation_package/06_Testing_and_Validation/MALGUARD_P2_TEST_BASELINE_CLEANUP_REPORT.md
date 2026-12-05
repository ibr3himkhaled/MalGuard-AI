# MalGuard P2 Test Baseline Cleanup Report

**Date:** 2026-11-17 · **Scope:** P2 only · Deadline 2026-12-21
**Predecessor:** P1 PE/.NET routing fix (`MALGUARD_PE_DOTNET_ROUTING_FIX_REPORT.md`)

## 1. Baseline

Pre-cleanup state (post-P1): **1708 passed / 10 failed / 74 skipped**
(`experiments/p2_test_baseline_cleanup/pre_cleanup_baseline.json`; failure
names recorded, 5 marked P3-reserved). Artifact hashes recorded before and
after: `artifact_hashes_{before,after}.json`.

## 2. Failure-by-failure classification and corrections

### 2.1 `test_subtype_candidates.py::TestActivationState::test_the_production_models_are_unchanged_by_this_sprint` — STALE TEST EXPECTATION

- **Previous assertion:** a hardcoded set of exactly 7 active sidecar
  filenames (`win32/win64/dotnet/elf/excel/word/pdf` candidates).
- **Reason stale:** the set predated the PowerPoint ML routes
  (`ppt_candidate v0.1.0`, `pptx_candidate v0.6.0` — Full Enforcement) and
  encoded no intended-route semantics; every intended route addition would
  re-stale it.
- **Correction:** replaced with the intended-route map keyed by the
  sidecars' actual `target_analyzer` (the registry's resolution key),
  asserting: (1) each intended route's active model is in the expected
  (name, version) set via `ModelRegistry.get_active_for_analyzer` — note the
  `pe` analyzer intentionally holds two active subtype-gated models
  (win32 + dotnet); (2) no stray sidecar in `models/` is active outside the
  intended set; (3) `get_active_for_analyzer("universal") is None`
  (universal PE isolation retained). PPT routes included.
- **File:** `tests/unit/test_ml/test_subtype_candidates.py` (+ `ModelRegistry` import).

### 2.2 `test_win64_candidate.py::TestCandidateArtifact::test_sidecar_is_inactive_and_experimental` — STALE TEST EXPECTATION

- **Previous assertion:** `assert not PRODUCTION_ARTIFACT.exists()` —
  "the validated v0.3.0 candidate must never be staged to production".
- **Reason stale:** production staging later happened intentionally (the
  candidate was validated and activated; serving state preserved per P1).
  The archived experiments-dir sidecar assertions still hold and are kept
  untouched.
- **Correction:** replaced the non-existence assertion with the current
  contract: the production artifact exists, its SHA-256 matches the
  production sidecar's `provenance.artifact_sha256` (`8d9e49f0…`, verified),
  the production sidecar declares `is_active: True`, and archived and
  production sidecars describe the same artifact.
- **File:** `tests/unit/test_ml/test_win64_candidate.py`.

### 2.3 `test_pe_sprint3.py::TestStaticAnalysisIsSeparate::test_production_models_are_not_routed_through_this_path` — HISTORICAL INVARIANT (STRENGTHENED)

- **Previous assertion:** for AMD64/I386/ARM64 native-PE payloads over all
  non-win32/win64 sidecars, `outcome is RoutingOutcome.NO_PE_CAPABILITY`.
- **Reason stale:** the exact outcome vocabulary changed when
  `dotnet_candidate v0.1.0` (PE-capable, `dotnet` subtype) joined the
  registry — the router now correctly answers `UNSUPPORTED_SUBTYPE` (the
  subtype is real, and a PE-capable active model exists, just not for that
  subtype). The outcome is *stronger* information, not weaker isolation.
- **Correction:** the invariant is retained in strengthened form: for each
  machine type assert `may_predict is False`, outcome ∈
  {`UNSUPPORTED_SUBTYPE`, `NO_PE_CAPABILITY`}, no model label selected, and
  no universal-contract model eligible. Universal isolation is not weakened;
  it is asserted more explicitly.
- **File:** `tests/unit/test_ml/test_pe_sprint3.py`.

### 2.4 `test_pe_sprint5.py::TestSidecarDeclaresPeAndWin32::test_declared_fields_agree_with_the_one_the_reader_uses` — STALE ASSERTION DETAIL

- **Previous assertion:** `"supported_format" in " ".join(verify(sidecar))`
  after tampering `target_analyzer='universal'`.
- **Reason stale:** `verify()` (`scripts/ml/stamp_win32_sidecar.py`) checks
  the reader-used root key first and reports
  `target_analyzer='universal' != 'pe'`; the `supported_format` substring
  never appears. The invariant — tampering with the routing-relevant key IS
  detected by reading the sidecar back through the real capability reader —
  holds.
- **Correction:** assert `verify()` returns non-empty problems and any
  problem mentions `target_analyzer`. (Verified experimentally:
  `ModelCapability.from_sidecar` on this sidecar shape does not derive
  `supported_format` from `target_analyzer`, so no reader-derivation
  assertion was added.)
- **File:** `tests/unit/test_ml/test_pe_sprint5.py`.

### 2.5 `test_pdf_malware_schema.py::test_report_matches_json_and_no_raw_pdfs_tracked` — BOOKKEEPING MISMATCH (check scope, not evidence)

- **Previous assertion:** a disk scan for `.pdf`/`.npy` under
  experiments/docs/scripts/tests finds nothing.
- **Reason for failure:** the docstring's invariant is "no raw PDF or
  matrix is **in Git**", but the check scanned the working disk. Legitimate
  dataset scratch exists on disk but is untracked:
  `experiments/dotnet_model_improvement_2026-11-14/dataset/ember_e412_distinct_hashes.npy`
  and `experiments/pdf_pipeline_2026-11-13/audit/test_source_mask.npy`.
  `git ls-files` confirms **0 tracked** `.pdf`/`.npy` files. The report/JSON
  cross-checks (lines above) all pass; no report regeneration needed.
- **Correction:** the leak check now queries `git ls-files` (the source of
  truth) and asserts no tracked `.pdf`/`.npy`. **No evidence file was
  deleted or modified.**
- **File:** `tests/unit/test_ml/test_pdf_malware_schema.py`.

### 2.6 Script-language failures ×5 — DOCUMENTED ONLY (P3-RESERVED)

- `test_script_language_quality.py::TestAIRouting::test_powershell_eligible`
- `test_script_language_quality.py::TestModelNotCalled::test_model_is_called_for_powershell`
- `test_script_language_routing.py::TestLanguageEligibility::test_javascript_in_ps1_name_is_blocked`
- `test_script_language_routing.py::TestLanguageEligibility::test_batch_in_ps1_name_is_blocked`
- `test_script_language_routing.py::TestLanguageDetectorAccuracy::test_detector_identifies_batch_content`

These exercise the script-language detector rules and eligibility logic
(P3 scope). Re-run after the P2 edits confirms all five fail **identically
by name** — untouched, per mission discipline.

## 3. Files changed (tests only)

| File | Change |
|---|---|
| `tests/unit/test_ml/test_subtype_candidates.py` | intended-route map replaces hardcoded active set |
| `tests/unit/test_ml/test_win64_candidate.py` | non-existence → production integrity assertions |
| `tests/unit/test_ml/test_pe_sprint3.py` | strengthened isolation invariant |
| `tests/unit/test_ml/test_pe_sprint5.py` | tamper-detection assertion matches `verify()` behavior |
| `tests/unit/test_ml/test_pdf_malware_schema.py` | leak check on git tracking |

**Zero production files changed:** no model artifacts, sidecars, thresholds,
schemas, activation states, analyzer rules, or `malguard/ml` code touched.

## 4. Invariants retained

- Universal PE isolation (`get_active_for_analyzer("universal") is None`;
  no universal-contract model ever eligible/selected for PE).
- Subtype-gated PE routing and the pe/winner mutual exclusivity.
- Win64 artifact provenance binding (digest vs sidecar).
- `verify()` round-trip tamper detection for win32 sidecar stamping.
- No raw PDF/matrix tracked in Git.
- PowerPoint Full Enforcement serving/fallback (re-verified 7/7 +
  LEGACY_PATHS_OK).

## 5. Artifact checksum comparison

All six production artifacts **byte-identical before/after** (full digests in
`experiments/p2_test_baseline_cleanup/artifact_hashes_{before,after}.json`):
win32 `2b7faaf7…`, win64 `8d9e49f0…`, dotnet `6c1f6f39…`, ppt `ae03033b…`,
pptx `9fd6055a…`, shared `1f08a375…` (`office_shared_candidate v0.3.0`
remains inactive).

## 6. Full-suite before/after

**Actual result (recorded in `experiments/p2_test_baseline_cleanup/post_cleanup_result.json`):**

| | Before (P1 baseline) | After (P2 cleanup) |
|---|---|---|
| Passed | 1708 | **1713** (+5) |
| Failed | 10 | **5** |
| Skipped | 74 | 74 |
| Duration | 725 s | 698 s |

**Failure comparison by exact name** against the 10-failure baseline
(`pre_cleanup_baseline.json`):

- **Resolved by P2 (5):**
  - `test_subtype_candidates.py::TestActivationState::test_the_production_models_are_unchanged_by_this_sprint`
  - `test_win64_candidate.py::TestCandidateArtifact::test_sidecar_is_inactive_and_experimental`
  - `test_pe_sprint3.py::TestStaticAnalysisIsSeparate::test_production_models_are_not_routed_through_this_path`
  - `test_pe_sprint5.py::TestSidecarDeclaresPeAndWin32::test_declared_fields_agree_with_the_one_the_reader_uses`
  - `test_pdf_malware_schema.py::test_report_matches_json_and_no_raw_pdfs_tracked`
- **Remaining, identical by name to the P3-reserved set (5):** the five
  script-language detector failures (§2.6) — untouched, P3 scope.
- **Newly introduced: 0.**

## 7. Unresolved issues

- The 5 script-language detector failures (P3): PowerShell/batch/JavaScript
  detection-rule corrections.
- The `test_pe_sprint5` observation that `ModelCapability.from_sidecar`
  derives `supported_format` independent of `target_analyzer` for sidecars
  carrying an explicit `supported_format` key — documented, no change made
  (behavior outside P2 scope; `verify()` guards it).
