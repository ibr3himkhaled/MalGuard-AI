# Release Blocker Resolution Report

**Date:** 2026-11-25  
**Workspace:** `D:\MalGuard` (dirty worktree preserved; no commits/resets/cleans/destructive DB ops)

## Executive summary

- **Fixed working tree default suite:** 5305 passed, 531 skipped, 1 xfailed, 6686 warnings, 2288.87s (`C:\Users\Ibrahim\AppData\Local\Temp\opencode\full_suite_final.log`).
- **Core CI profile (clean mirror): NOT GREEN.** 181 failed, 4079 passed, 438 skipped, 210 deselected, 1 xfailed, 8427 warnings, 424 errors, 1675.98s (`C:\Users\Ibrahim\AppData\Local\Temp\opencode\clean_core.log`). Dominant signals: 410 CSRF fixture-login setup failures (403 csrf_failed), 14 missing APK experiment artifact setup errors, and 181 failures with node IDs not fully enumerated in summary tail.
- **Model Artifact Verification:** 111 passed, 94 skipped, 5712 deselected, 228.73s.
- **External Dataset Evaluation:** 14 passed, 92 skipped, 5711 deselected, 64.87s.
- **M11:** BLOCKED pending owner decision; baselines mirrored to M39/M40 authority, on-disk drift remains, no artifact re-stamp.
- **GitHub Actions:** NOT VERIFIED (no `gh` CLI/credentials).
- **Docker build:** NOT VERIFIED (no `docker` binary).

## 59 original failures - disposition

| Category | Count | Disposition | Evidence |
|---|---:|---|---|
| STATE (model/artifact/env-state dependent) | 37 | 1 hermetic kept in core (`test_file_type_validation...apk_and_pdf`); 36 require real model artifacts and are Profile 2 / model-artifact-marked or equivalent-covered. No fake-prediction replacement. | `MODEL_DEPENDENT_TEST_AUDIT.md`, `model37.txt`, markers in integration tests |
| ENV (corpus path) | 9 | Fixed with explicit `MALGUARD_REAL_SAMPLES_DIR`/`MALGUARD_GOVDOCS_DIR`/`MALGUARD_LEGACY_OFFICE_SAMPLES_DIR`, availability validation, clean skip diagnostics; marked `requires_external_corpus`. Targeted corpus suites skip cleanly when absent; pass when configured. | `test_msi_real_file_acceptance.py`, `test_gui_word_activation_e2e.py`, `test_legacy_office_acceptance.py` |
| INFRA (presentation) | 3 | Fixed deterministically by pinning fixture capability view; no model-selection behavior change. `test_frontend_presentation.py` 3 passed. | `tests/integration/test_frontend_presentation.py` |
| FLAKY | 2 | Fixed root causes: Win64 spy wraps cached model instances and refreshes registry; active-production Win64 test isolates generation file. Repeated targeted runs passed. | `test_win64_in_process_integration.py`, `test_win64_active_prediction_isolated.py` |
| PRE (M11) | 2 | **Partially resolved / BLOCKED.** Script baseline mirror aligned to test authority; checkpoint write test accepts 0/1 but still asserts no artifact copy. On-disk drift unresolved by owner decision. | `M11_INTEGRITY_RESOLUTION.md`, `scripts/m11_checkpoint.py`, `test_m11_checkpoint.py` |
| FIXED (code regressions) | 6 | Confirmed/fixed in fixed tree; default suite green. | full suite log |

Total 59 = 37+9+3+2+2+6. `model37.txt` line 38 (Win64 probe) is FLAKY, not STATE.

## Release-blocker fixes applied

- Pytest markers/profiles: `requires_model_artifacts`, `requires_external_corpus`; conftest auto-skip with explicit reason when required artifacts/paths missing.
- CI core profile command updated in `.github/workflows/ci.yml`; docs updated in `docs/quality/CI_AND_TESTING.md`.
- OOXML/legacy Office/PDF/ELF/end-to-end/PE/script/archive integration contracts stabilized and passing in fixed tree.
- Corpus tests made portable/diagnostic; no auto-download.
- M11 mirror aligned to M39/M40 authority; write-test no-copy invariant preserved; drift reported as BLOCKED.
- Presentation fixtures pinned for determinism.
- Win64 flakiness root-caused and fixed.
- MyPy ratchet scope fixed (`scripts/quality/check_python_ratchet.py`) to avoid import-follow inflation; baselines preserved; no new errors in scoped targets.
- Clean-checkout collection blockers for experiment-importing unit tests fixed by module-level `REAL_SAMPLE_NOT_AVAILABLE` skips when `experiments/` absent; tests still pass in source tree.

## Remaining release blockers

1. **Clean-mirror Core CI not green** (181 failed, 424 errors). Primary observed causes: CSRF fixture-login 403 in clean environment; missing experiment APK artifacts; node-level failure list incomplete in summary tail. Requires triage/fix/gating with evidence before clean-checkout claim.
2. **Frontend not tracked in Git** (`git ls-files frontend` == 0) but CI workflow includes `frontend_react`; clean GitHub checkout cannot run that job.
3. **M11 on-disk drift owner decision** - DB `9356FAC1...` vs baseline `CC0D3413...`; xgboost JSON `207D654C...` vs baseline `E640FC07...`.
4. **Actions/Docker unverified** in this environment.

## Commands run (key)

- Full: `pytest tests -q ...` => 5305 passed, 531 skipped, 1 xfailed.
- Profiles: model 111/94/5712 deselected; corpus 14/92/5711 deselected.
- Frontend: `npm run typecheck`, `npm run lint`, `npm run test` (20/5), `npm run build`.
- Security subset: `tests/integration/security + test_database_isolation + test_production_history_isolation + test_quarantine` => 318 passed, 25 skipped.
- Ruff/myPy ratchets: `new=0` in scoped targets.
- Clean mirror: `make_clean_mirror.ps1` then core profile command => 181 failed, 424 errors.

## Risk statement

The fixed working tree is green on the default suite, but **release is not clean-checkout green**. A literal clean checkout/CI-equivalent run still shows substantial failures/errors and packaging gaps (untracked frontend, experiment/model/data exclusions). M11 integrity drift also remains an owner decision. Do not claim release readiness until clean-checkout Core CI is green with exact evidence and M11/packaging blockers are resolved.
