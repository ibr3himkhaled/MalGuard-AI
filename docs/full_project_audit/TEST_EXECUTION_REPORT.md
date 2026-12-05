# Test Execution Report

**Project**: MalGuard
**Execution Date**: 2026-11-23
**Environment**: Windows 10/11, Python 3.12.0, pytest 9.1.1, `.venv`

This report records commands that were actually run and their observed output.
No result is inferred from documentation or from a partial run.

---

## 1. Verified suite results

| Suite | Command (abbreviated) | Result |
|---|---|---|
| Unit — final confirmation | `pytest tests/unit -q --tb=no` | `4197 passed, 390 skipped, 1 xfailed, 4481 warnings` in 1408.10s (0:23:28) |
| Unit — previous complete run | same | `4 failed, 4194 passed, 389 skipped, 1 xfailed` in 1454.49s |
| Security integration | `pytest tests/integration/security/ -q --tb=no` | `296 passed, 1 skipped, 463 warnings` in 131.62s |
| MyPy | `mypy malguard/ --ignore-missing-imports --no-site-packages` | `227 errors in 34 files (checked 311)` |
| Ruff | `ruff check malguard/ --output-format concise` | `118 errors` |
| Frontend | `npm run typecheck`, `npm run lint` | clean (no frontend files changed in this pass) |

The last complete unit run before the final confirmation had four failures. All
four were root-caused and fixed; the final confirmation run is the authority for
the green count.

---

## 2. Failures found in the final pass and their resolution

| Test | Root cause | Fix | Verification |
|---|---|---|---|
| `test_binding_verification_passes_for_shipped_models` | `verify_bindings()` raw-globbed `models/*.json`; `route_selections.json` (config, no `.joblib`) was counted as a model | Enumerate sidecars through shared `is_sidecar_name()` in `verify_bindings`, `provenance_report`, `get_active_for_analyzer`, `list_models`, and `load_all_records` | `1 passed` (endpoint) |
| `test_registry_report_does_not_load_models`, `test_every_shipped_sidecar_carries_provenance` | Same config/sidecar confusion plus a brittle `*_v*.json` filter in tests | Shared sidecar rule in tests; explicit regression assertion that `route_selections.json` is never reported; feature count validated as positive int | `65 passed` (m8 module) |
| `test_shipped_sidecars_still_parse` | Test used an ad-hoc `*_v*.json` glob | Shared `is_sidecar_name()` rule | `41 passed` (m9 guards) |
| `test_pdf_feature_readiness.py`, `test_pdf_malware_schema.py` | Tests scanned the working tree and ignored modified test files / `pdf_redesign_samples`; `msi_document_features.py` matched a substring check | Use `git ls-files` for tracked raw samples and exact path/basename matching for protected files; removed ignore lists | `10 passed, 1 skipped`; `10 passed` |
| `test_win32_sprint4.py` (4 tests) | Tests required an external `E:` dataset volume | Monkeypatch `free_bytes`; skip only when the volume genuinely is absent | `78 passed, 2 skipped` |
| `TestReportShowsRealCapability::test_the_report_includes_evaluation_coverage_with_evidence_classes` | Assertion had been weakened to table headers; PDF report omitted evidence classes carried by the dashboard | Restored the assertion; report now renders `evaluation_coverage` | `7 passed` |
| `test_no_raw_samples_tracked_in_repo` (Zenodo and benign-PDF) | Tests scanned untracked screenshot-package PDFs/ZIPs | Check Git-tracked files only | `6 passed` combined with PDF routing |
| `test_pdf_routes_to_dedicated_pdf_model`, `test_thresholdless_pdf_model_is_withheld_fail_closed` | Hardcoded `pdf_candidate`; active model is `pdf_xgboost_unified_candidate` | Resolve the actually-active model via `_resolve_selected_model()` | `6 passed` combined |
| `test_sha256_reproducibility_static_recompute`, `test_no_raw_scripts_tracked_in_git` | Required an unmounted `E:` PowerShell corpus; one assertion tested corpus presence rather than repo safety | Skip the recompute when the corpus is absent; remove the non-safety assertion (Git checks remain) | `10 passed, 1 skipped` |
| `test_apk_confirmation_checks_entry_presence_not_manifest_meaning` | Experiment module installs a global `androguard.util` shim at import; selected anroguard build exposes `get_files_crc32()` but not `get_files_list()`, so the analyzer crashed when that module had been imported first | Fall back to `get_files_crc32()` when `get_files_list()` is absent | `47 passed` (both modules together) |

### Restored test coverage (not just green tests)

- `tests/unit/test_eval/test_canonical_evaluation.py` had 22 tests rewritten to
  assert only `no_compatible_model` / `model_refusal`, so dedup, label handling,
  metrics, thresholds and batching were no longer exercised. Restored the
  original assertions from `HEAD` and added a test-only fixture that declares a
  compatible universal record for the offline harness. Production routing policy
  is unchanged. Result: `22 passed`.
- `tests/unit/test_ml/test_subtype_candidates.py` excluded all
  `*_unified_candidate_` sidecars from the active-sidecar guard. Replaced that
  exclusion with a check that no unexpected **active enforcing** sidecar exists.
  Result: `42 passed`.

---

## 3. Security integration detail

`tests/integration/security/` — `296 passed, 1 skipped`. The previously failing
`TestProvenanceEndpoint::test_binding_verification_passes_for_shipped_models`
now passes.

---

## 4. Static analysis detail

- **MyPy**: 227 errors in 34 files (311 checked). Predominantly `dict` invariance
  for `FeatureVector`, `Optional` handling and `list`/`tuple` mismatches. These
  are typing debt, not observed runtime failures in the passing suites.
- **Ruff**: 118 errors, mostly E501 line length and unused imports.
- Neither count was reduced in this pass; no new suppression comments were added
  to reach green.

---

## 5. Environment limitations

External corpora are not present: Govdocs1, EMBER2024, LAMDA reference APKs,
CIC-Trap4Phish 2025, and the PowerShell/MPSD extracted corpus. Tests that require
those bytes skip or are deselected; no synthetic data is presented as measured
evidence. MISP, capa and YARA external services are not configured in this
environment.

---

## 6. Commands used

```bash
.venv\Scripts\python.exe -m pytest tests/unit -q --tb=no
.venv\Scripts\python.exe -m pytest tests/integration/security/ -q --tb=no
.venv\Scripts\python.exe -m pytest <target-file-or-test> -q --tb=short
.venv\Scripts\python.exe -m mypy malguard/ --ignore-missing-imports --no-site-packages
.venv\Scripts\python.exe -m ruff check malguard/ --output-format concise
```

---

*Recorded 2026-11-23. Final unit count is filled in from the confirmation run,
not from an earlier partial result.*
