# Final Release Test Report

**Date:** 2026-11-25

## Environment

- OS: Windows (win32), workspace `D:\MalGuard`
- Python: `.venv\Scripts\python.exe` (project venv)
- Pytest: `-p no:cacheprovider`; disposable DB/stores env vars set for test runs
- No `gh` CLI/credentials; no `docker` binary

## Exact results

| Suite | Result | Evidence |
|---|---|---|
| Default backend full suite | **5305 passed, 531 skipped, 1 xfailed, 6686 warnings, 2288.87s (0:38:08)** | `C:\Users\Ibrahim\AppData\Local\Temp\opencode\full_suite_final.log` |
| Security subset | **318 passed, 25 skipped, 486 warnings, 118.57s** | terminal output (2026-11-25 run) |
| Model Artifact Verification (`-m requires_model_artifacts`) | **111 passed, 94 skipped, 5712 deselected, 706 warnings, 228.73s** | `C:\Users\Ibrahim\AppData\Local\Temp\opencode\profile_model.log` |
| External Dataset Evaluation (`-m requires_external_corpus`) | **14 passed, 92 skipped, 5711 deselected, 529 warnings, 64.87s** | `C:\Users\Ibrahim\AppData\Local\Temp\opencode\profile_corpus.log` |
| Clean-mirror Core CI | **181 failed, 4079 passed, 438 skipped, 210 deselected, 1 xfailed, 8427 warnings, 424 errors, 1675.98s (0:27:55)** | `C:\Users\Ibrahim\AppData\Local\Temp\opencode\clean_core.log` |
| Frontend typecheck | **PASS** | `npm run typecheck` in `frontend/` |
| Frontend lint | **PASS** | `npm run lint` |
| Frontend tests | **20 passed, 5 files, 28.81s** | `npm run test` |
| Frontend build | **PASS** (chunk-size warning only) | `npm run build` |
| Ruff ratchet | **new=0** (malguard 118->116 fixed 2; config/main 1->1) | `scripts/quality/check_python_ratchet.py` outputs |
| MyPy ratchet | **new=0** after scoped-target fix; malguard 227->216 fixed 11; config/main 106->0 in scoped targets (stale 106 baseline was import-follow noise; baselines preserved) | `scripts/quality/check_python_ratchet.py`, ratchet test pass |
| M11 checkpoint tests | **25 passed, 10 skipped** (production-state digest tests skipped due absent `data/analyses.json`) | pytest output |
| YAML parse | **PASS** (`ci.yml` parses; 8 jobs) | Python yaml.safe_load |

## Profile contract

- Core CI: `pytest tests -q -m "not requires_model_artifacts and not requires_external_corpus" --cov=malguard --cov=config --cov-branch -p no:cacheprovider`
- Model: `pytest tests -q -m "requires_model_artifacts" -p no:cacheprovider`
- Corpus: `pytest tests -q -m "requires_external_corpus" -p no:cacheprovider`

## Notable skip reasons

- Missing model artifacts / candidates / deployed sidecars / 18x3 deployment / win64 candidate.
- Missing external corpora: Govdocs1 E:\MalGuard_Datasets..., MSI/legacy-office acceptance E:\MalGuard-data..., EMBER2024 raw/splits, PowerShell supplemental corpus, external E: dataset volume.
- Missing production state: `data/analyses.json`, production DB/state checks.
- Host limitations: symlink privilege unavailable.

## Failures/errors requiring action

- Clean-mirror Core CI is **not green**: 181 failed, 424 errors. Dominant observed causes: CSRF fixture login 403 in clean environment; missing `experiments/apk_candidate` joblib dependencies causing setup errors. Full node list requires extracting failing node IDs from clean_core.log in a follow-up triage pass (summary tail did not include node lines; setup/error sections and counts are in log).
- Packaging blocker: `frontend/` is untracked (`git ls-files frontend == 0`), but CI has `frontend_react` job.

## Verification gaps

- GitHub Actions: **NOT VERIFIED** - no `gh` CLI/credentials in environment. YAML parsed; local equivalent commands run.
- Docker image build: **NOT VERIFIED** - `docker` binary not installed.

## Release test verdict

**NOT RELEASE-GREEN.** Fixed-tree default suite is green, but clean-checkout/core-CI equivalent is not, and packaging/M11-owner-decision/Actions-Docker verification gaps remain.
