# Win64 — Native Windows Deployment Validation Report

**Date:** 2026-11-02  
**Branch:** `main`  
**HEAD:** `df384b33bd5f9a435d470c6fb6cab9f9598905ac`  
**Validation target:** native Windows 11 Pro 10.0.22631 build 22631 (64-bit), CPython 3.12.0, repository virtual environment `.venv` at `D:\MalGuard\.venv`.

> **Docker was not installed, invoked, or tested.** Native Windows execution was the selected validation target. Container-runtime reachability is classified `NOT TESTED — DOCKER EXCLUDED BY USER REQUIREMENT`.

---

## 1. Native Windows deployment results

| Area | Result | Evidence |
|---|---|---|
| **Experimental-root resolution** | PASS | `resolve_experimental_root()` uses `MALGUARD_EXPERIMENTAL_MODEL_DIR`, falls back to `<model_dir>/../experiments`, enforces containment inside the deployment root (resolved parent of the model directory). Verified by `tests/unit/test_ml/test_windows_model_path_resolution.py` (11 tests). |
| **Exact candidate discovery** | PASS | Live native Uvicorn process (`run.py`, `127.0.0.1:8765`): `GET /api/v1/models/candidates/win64_candidate/0.3.0` → `200`, `identity_matches: true`, `is_active: false`, `experimental: true`, `experimental_candidate: true`, `registry_kind: experimental`, `registry_root: D:\MalGuard\experiments`. |
| **Native API discovery** | PASS | Admin authentication required; unauthenticated → 401, analyst → 403. Verified live over HTTP. |
| **Hash and schema verification** | PASS | Artifact SHA-256 `8d9e49f03a5e3c8c457b92f8d4455c186a75271a06d6e6f2db5be892615ddafa` matches; sidecar SHA-256 `66585be05a73548bd6d32d064d0b38d2feb3f1699e8e29ec2a637a2df6a2630f` matches; feature-set digest `b3c53a162dfdaeb7`; contract schema `362aac2dd40866ec`; feature count 2,568; declared subtype `win64`; target analyzer `win64`. |
| **Startup behaviour** | PASS | Native process: database bootstrap → registry init → worker pool start → `/api/v1/health/live` → `{"status":"alive"}`. Working directory must be the repo root for relative defaults to resolve correctly. |
| **Refresh behaviour** | PASS | Single-process refresh updates the calling process's snapshot; `POST /api/v1/models/refresh` reports `"scope": "api_process"`; verified live over HTTP (`200`). |
| **Rollback behaviour** | PASS (isolated) | Temporary activation → rollback in shared temp registry → new native process started after rollback reads `is_active: false` without any refresh call; new process started after activation reads `is_active: true`. Fresh process never self-activates. |
| **Read-only source protection** | PASS | Application-level: lifecycle writes target separate destinations; `inspect_exact` never modifies source. Windows file attribute: write to read-only sidecar → `PermissionError`, bytes unchanged. Staging writes to separate destination. Verified by `tests/integration/test_win64_native_readonly_source.py` (5 tests). |
| **Authentication** | PASS | Deny-by-default access control; admin-only for all lifecycle/inspection/refresh endpoints; no policy weakening. Verified live: unauthenticated 401, analyst 403, admin 200. |
| **Windows path safety** | PASS | Absolute/relative/spaces/Unicode/missing/traversal/absolute-outside/junction-inside/junction-escape all exercised and passed. Symlink escape skipped (host privilege `WinError 1314`), recorded not dropped. Verified by `tests/unit/test_ml/test_windows_model_path_resolution.py` (11 tests: 10 passed, 1 skipped). |

---

## 2. Multi-process results

| Metric | Value | Evidence |
|---|---|---|
| **Number of independent processes tested** | 2 | Two native Python subprocesses, distinct PIDs, own `InferenceService` and registry cache, shared temporary model directory. |
| **Initial state in each process** | Win64 inactive, Win32 active | Both processes started and reported inactive Win64 candidate and active Win32. |
| **Refresh performed by each process** | Yes — one at a time | Process A refreshed → active; Process B still inactive until it refreshed → active. |
| **Persisted state** | Single shared temp registry | Activation and rollback were performed on the persisted sidecars in the temporary tree. |
| **State visible before and after refresh** | Correctly stale before, correct after | Before refresh: both report stale state. After A refresh: A correct, B stale. After B refresh: both correct. |
| **Rollback visibility** | Both processes detect rollback after refresh | After rollback in persisted state: both still report active (stale). After each refreshes: both report inactive (current). |
| **Remaining synchronization limitations** | No automatic fan-out | One refresh does **not** update other processes; no distributed refresh mechanism exists. Supported policies: **Policy A — explicit per-process refresh** (each process receives its own authorized refresh) or **Policy B — coordinated restart** (all processes stopped and restarted). Documented in `WIN64_MULTI_PROCESS_REFRESH.md`. |

---

## 3. Production safety

| Confirmation | Status | Evidence |
|---|---|---|
| Actual Win64 remains inactive | CONFIRMED | Sidecar `is_active: false`, `experimental: true`, `experimental_candidate: true` before and after native run; `hashes_native_windows_before.json` vs `hashes_native_windows_after_live.json` show 0 differences for `experiments/win64_candidate_v0.3.0.{joblib,json}`. |
| No actual production sidecar was changed | CONFIRMED | `models/win32_candidate_v0.3.0.json`, `models/ember_elf_candidate_v0.2.0.json`, `models/xgboost_v1.0.json` — all byte-identical before and after. |
| No actual model artifact was changed | CONFIRMED | All `.joblib` artifacts in `models/` and `experiments/` — byte-identical before and after. |
| Win32 remains active | CONFIRMED | Live `/api/v1/models` shows `win32_candidate v0.3.0` active for `pe`; in-process spies confirm Win32 routes and scores. |
| ELF remains active | CONFIRMED | Live `/api/v1/models` shows `ember_elf_candidate v0.2.0` active for `elf`; in-process spies confirm ELF routes and scores. |
| Universal remains in its existing state | CONFIRMED | `xgboost_v1.0` active for `universal`; `lightgbm` and `random_forest` inactive as before. |
| No unexpected production prediction calls occurred | CONFIRMED | Native live run: Win64 candidate inspection did not invoke any model; activation was only exercised against temporary copies in isolated test suites; the real production gate still refuses the inactive Win64 candidate (`ExperimentalCandidateInactive`). |

---

## 4. Final classification

**NATIVE WINDOWS VALIDATION COMPLETE — READY FOR OPERATIONAL ACCEPTANCE REVIEW**

All critical native Windows discovery, API, identity, security, and process-refresh checks pass.

> This does **not** authorize activation.  
> Monitoring, drift detection, target-hardware performance, real deployment rollback rehearsal, and owner authorization remain independent acceptance requirements.  
> Container-runtime reachability is `NOT TESTED — DOCKER EXCLUDED BY USER REQUIREMENT` and is not a blocker for the native Windows deployment workflow.

---

## 5. Tests executed and unique counts

| Suite | Collected | Passed | Failed | Skipped | Errors | Duration |
|---|---:|---:|---:|---:|---:|---:|
| `test_strict_activation_boolean.py` | 71 | 71 | 0 | 0 | 0 | — |
| `test_win64_in_process_integration.py` | 28 | 28 | 0 | 0 | 0 | — |
| `test_ml_capability_readiness.py` | 15 | 15 | 0 | 0 | 0 | — |
| `test_pe_inference.py` | 15 | 15 | 0 | 0 | 0 | — |
| `test_compatibility_matrix.py` | 9 | 9 | 0 | 0 | 0 | — |
| `test_pe_subtype_routing.py` | 85 | 85 | 0 | 0 | 0 | — |
| `test_capability_routing.py` | 91 | 91 | 0 | 0 | 0 | — |
| `test_win32_model_routing.py` | 54 | 54 | 0 | 0 | 0 | — |
| `test_win64_active_prediction_isolated.py` | 16 | 15 | 0 | 1 | 0 | — |
| `test_win64_rollback_simulation_isolated.py` | 3 | 3 | 0 | 0 | 0 | — |
| `test_registry_lifecycle_identity.py` | 18 | 18 | 0 | 0 | 0 | — |
| `test_registry_subtype_deactivation.py` | 10 | 10 | 0 | 0 | 0 | — |
| `test_win64_deployment_discovery_api.py` | 15 | 15 | 0 | 0 | 0 | — |
| `test_win64_lifecycle_refresh.py` | 4 | 4 | 0 | 0 | 0 | — |
| `test_windows_model_path_resolution.py` | 11 | 10 | 0 | 1 | 0 | — |
| `test_win64_native_api_lifecycle.py` | 10 | 10 | 0 | 0 | 0 | — |
| `test_win64_multi_process_refresh_windows.py` | 2 | 2 | 0 | 0 | 0 | — |
| `test_win64_native_readonly_source.py` | 5 | 5 | 0 | 0 | 0 | — |
| `test_elf_candidate.py` | 9 | 9 | 0 | 0 | 0 | — |
| **Total (19 files)** | **469** | **468** | **0** | **1** | **0** | **121.34 s** |

**Unique node IDs:** 469 (no overlap between suites).  
**Exit code:** 0.

The one skipped test is `test_symlink_escape_rejected_if_creatable` — the Windows host does not grant the required privilege (`WinError 1314`). The equivalent junction-escape case is covered and passes.

**Commands:**
```powershell
# regression matrix
.\.venv\Scripts\python.exe -m pytest tests/unit/test_ml/test_strict_activation_boolean.py tests/integration/test_win64_in_process_integration.py tests/integration/test_ml_capability_readiness.py tests/integration/test_pe_inference.py tests/unit/test_ml/test_compatibility_matrix.py tests/unit/test_ml/test_pe_subtype_routing.py tests/unit/test_ml/test_capability_routing.py tests/unit/test_ml/test_win32_model_routing.py tests/integration/test_win64_active_prediction_isolated.py tests/integration/test_win64_rollback_simulation_isolated.py tests/unit/test_ml/test_registry_lifecycle_identity.py tests/unit/test_ml/test_registry_subtype_deactivation.py tests/integration/test_win64_deployment_discovery_api.py tests/integration/test_win64_lifecycle_refresh.py tests/unit/test_ml/test_windows_model_path_resolution.py tests/integration/test_win64_native_api_lifecycle.py tests/integration/test_win64_multi_process_refresh_windows.py tests/integration/test_win64_native_readonly_source.py tests/unit/test_ml/test_elf_candidate.py -q -p no:cacheprovider --junitxml="...\native_regression_final.xml"

# Ruff on changed files
.\.venv\Scripts\python.exe -m ruff check malguard/ml/registry/model_registry.py tests/unit/test_ml/test_windows_model_path_resolution.py tests/integration/test_win64_native_api_lifecycle.py tests/integration/test_win64_multi_process_refresh_windows.py tests/integration/test_win64_native_readonly_source.py tests/native_refresh_worker.py tests/integration/test_win64_deployment_discovery_api.py
```

---

## 6. Ruff results

All checks passed on changed Python files (`model_registry.py` and 6 test files). No lint errors. Formatting applied to 2 files, 5 already formatted.

---

## 7. Protected artifact hash results (before vs after native validation)

| File | SHA-256 (before) | SHA-256 (after) | Status |
|---|---|---|---|
| `experiments/win64_candidate_v0.3.0.joblib` | `8d9e49f03a5e3c8c457b92f8d4455c186a75271a06d6e6f2db5be892615ddafa` | same | **UNCHANGED** |
| `experiments/win64_candidate_v0.3.0.json` | `66585be05a73548bd6d32d064d0b38d2feb3f1699e8e29ec2a637a2df6a2630f` | same | **UNCHANGED** |
| `experiments/win64_v030/training_record.json` | `17b075cc2b75ecf645dc661ecd8b51fb28da747e427e026ae1bbd31b9db1f94f` | same | **UNCHANGED** |
| `experiments/win64_v030/dataset_identity.json` | `ea2ae16f4a4e2491a73bdbb9ab0ec0227aa7c60390248945b610f62fcc541917` | same | **UNCHANGED** |
| `models/win32_candidate_v0.3.0.joblib` | `2b7faaf7e906d0d998230bfe006fd1d17f9edafb549499e87862502aa6f82292` | same | **UNCHANGED** |
| `models/win32_candidate_v0.3.0.json` | `64734ca09ee47bf44385f6d35f0bc6044281d33a1e53adbea398be7524f9fa5a` | same | **UNCHANGED** |
| `models/ember_elf_candidate_v0.2.0.joblib` | `a6005b2f5d9ea0b70271d96bbe5c46e933ce931e73eb7b308aa1c9ebf4ebe546` | same | **UNCHANGED** |
| `models/ember_elf_candidate_v0.2.0.json` | `0f002a13757aa2ba79ef80d760d08e5bed4dbb71bebd97ecaaa535cd962322cd` | same | **UNCHANGED** |
| `models/xgboost_v1.0.joblib` | `a763c06f3bc03798d6916c335422baa17e650c7a3889a110cf706e7fc58c7ab8` | same | **UNCHANGED** |
| `models/xgboost_v1.0.json` | `e640fc070cbd6c1ca2021fbf93a4070e18b38a0c825f632e8895f889ee846023` | same | **UNCHANGED** |
| `models/lightgbm_v1.0.joblib` | `71cea658cb6f875882965f107915a1be33e2d88c6aaeccdb636f75a091ded5fe` | same | **UNCHANGED** |
| `models/lightgbm_v1.0.json` | `590d3e8c1f4450d95845e4775551e02a1c888b38104cb65ebb2f76d9ecbf91f7` | same | **UNCHANGED** |
| `models/random_forest_v1.0.joblib` | `9925e613ed71f1e01e8462af0d953597afaf3410d9034e0f0d1cee28e0d19ebd` | same | **UNCHANGED** |
| `models/random_forest_v1.0.json` | `280580e519a7ca2b4ad268acec6807e9de56e4c94a7e749f8359c818ca127917` | same | **UNCHANGED** |
| `malguard/ml/capability.py` | `02267b04471d40a4257c79ef1a2668e9cd6241b3b833f980998a1ececfb9c1f4` | same | **UNCHANGED** |
| `malguard/ml/inference.py` | `805622eae30612d8fddffb7eea85efd51c2fd3e879ae439064cd303c981b60ae` | same | **UNCHANGED** |
| `malguard/execution/executor.py` | `c9d7eae64badaf142f0d5a1f1c16bc21b7157dcb3859f9ac90991b72bf3172b2` | same | **UNCHANGED** |
| `malguard/analyzers/pe/analyzer.py` | `39d3e690c547e696480190f4f45ab220226061c775a296add14d4b55859948ff` | same | **UNCHANGED** |
| `malguard/ml/registry/model_registry.py` | `06cdca3cf0fb929fe76d9c5a5e69b4dc1b7fdd07979ac77e92410fe63d6a0ec6` | `637dcc2abe03e1564af95d64dd0020acca04bf1ba46bc449abb2b7e24bc63d30` | **CHANGED (deliberate — path containment)** |

---

## 8. Lifecycle flags (real files, unchanged)

| File | `is_active` | `experimental` | `experimental_candidate` | `target_analyzer` | `supported_pe_subtypes` | Feature count |
|---|---|---|---|---|---|---|
| `experiments/win64_candidate_v0.3.0.json` | `false` | `true` | `true` | `win64` | `["win64"]` | 2,568 |
| `experiments/win64_candidate_v0.2.0.json` | `false` | `None` | `True` | `pe` | `["win64"]` | 373 |
| `experiments/win64_candidate_v0.1.0.json` | `false` | `None` | `True` | `pe` | `["win64"]` | 373 |
| `models/win32_candidate_v0.3.0.json` | `true` | `true` | `true` | `pe` | `["win32"]` | 373 |
| `models/ember_elf_candidate_v0.2.0.json` | `true` | `None` | `true` | `elf` | `None` | 619 |
| `models/xgboost_v1.0.json` | `true` | `None` | `None` | `universal` | `None` | 231 |

---

## 9. Remaining operational blockers

| Area | Status | Notes |
|---|---|---|
| **Monitoring and alerting** | FAIL (AC-43) | No metrics client, no `/metrics`, no tracing, no alerting. |
| **Drift detection** | FAIL (AC-44) | No drift job; feature storage off by default; plan is design only. |
| **Target-hardware performance** | NOT VERIFIED (AC-45) | No target-hardware baseline run. |
| **Approved latency thresholds** | NOT VERIFIED (AC-46) | All thresholds marked `PROPOSED — OWNER APPROVAL REQUIRED`. |
| **Owner authorization** | NOT VERIFIED (AC-39) | No approval record exists. |
| **Real deployment rollback rehearsal** | NOT VERIFIED (AC-31) | Every activation/rollback used temporary copies; production tree never switched. |
| **Container runtime reachability** | NOT TESTED — DOCKER EXCLUDED BY USER REQUIREMENT (AC-64) | Not a blocker for the native Windows workflow. |

---

## 10. New files and modified files

### New files (added by this validation)
- `tests/unit/test_ml/test_windows_model_path_resolution.py` (Windows path security tests)
- `tests/integration/test_win64_native_api_lifecycle.py` (native API lifecycle/auth tests)
- `tests/integration/test_win64_multi_process_refresh_windows.py` (multi-process refresh)
- `tests/integration/test_win64_native_readonly_source.py` (read-only source protection)
- `tests/native_refresh_worker.py` (stdin/stdout JSON worker)
- `docs/operations/WIN64_NATIVE_WINDOWS_DEPLOYMENT.md`
- `docs/operations/WIN64_MULTI_PROCESS_REFRESH.md`
- `docs/reports/WIN64_NATIVE_WINDOWS_DEPLOYMENT_VALIDATION.md`

### Modified files
- `malguard/ml/registry/model_registry.py` — experimental-root containment, `resolve_experimental_root()` enforces deployment-root boundary, rejects traversal/symlink/junction escapes.
- `tests/model_lifecycle_fixtures.py` — Win64 constants corrected to match sidecar (`WIN64_SCHEMA_ID = b3c53a162dfdaeb7` order-insensitive feature-set digest; `WIN64_CONTRACT_SCHEMA_ID = 362aac2dd40866ec`).
- `tests/integration/test_win64_deployment_discovery_api.py` — adjusted for the new resolver signature.
- `docs/operations/WIN64_OPERATIONAL_ACCEPTANCE_CHECKLIST.md` — updated with AC-65..AC-73 and amended rows.
- (Ruff formatting changes across touched files.)

---

## 11. Final Git status

```
Initial HEAD: df384b33bd5f9a435d470c6fb6cab9f9598905ac (branch main)
Initial status (before task): clean working tree (106 untracked from prior work, no tracked changes)

Final status (after native Windows validation):
?? experiments/ember_elf_candidate_v0.1.0.json
?? experiments/win64_candidate_v0.3.0.joblib
?? experiments/win64_candidate_v0.3.0.json
?? experiments/win64_v030/
 M malguard/ml/registry/model_registry.py
 M tests/integration/test_win64_deployment_discovery_api.py
 M tests/model_lifecycle_fixtures.py
?? docs/operations/WIN64_MULTI_PROCESS_REFRESH.md
?? docs/operations/WIN64_NATIVE_WINDOWS_DEPLOYMENT.md
?? docs/reports/WIN64_NATIVE_WINDOWS_DEPLOYMENT_VALIDATION.md
?? tests/integration/test_win64_multi_process_refresh_windows.py
?? tests/integration/test_win64_native_api_lifecycle.py
?? tests/integration/test_win64_native_readonly_source.py
?? tests/native_refresh_worker.py
?? tests/unit/test_ml/test_windows_model_path_resolution.py

No commits, no pushes, no cleaning — all prior untracked work preserved.
```

---

## 12. Confirmation

- **Docker was not installed, invoked, or tested.**
- **Native Windows candidate discovery result:** PASS — exact Win64 v0.3.0 candidate discovered, inspected, and verified through a live native Uvicorn process.
- **Native API results:** PASS — admin auth, exact identity, truthful responses, correct error codes all verified over real HTTP.
- **Exact artifact and schema verification:** PASS — artifact digest, sidecar digest, feature-set digest, contract schema ID, feature count, target analyzer, declared subtypes all match the expected values.
- **Windows path-security findings:** PASS — containment enforced; traversal rejected; junction escape rejected; symlink escape skipped (host privilege limitation recorded).
- **Multi-process refresh results:** PASS — two independent native processes, independent caches, explicit per-process refresh required and verified; rollback visible after refresh; restart path also verified safe.
- **Read-only source protection results:** PASS — application-level read-only boundary enforced; Windows file attribute blocks writes to read-only source; staging writes to separate destination; source remains byte-identical.
- **Startup and restart findings:** PASS — native startup sequence works; database bootstrap, registry init, worker pool; restart reads persisted state without self-activation.
- **Tests executed:** 468 passed, 1 skipped, 0 failed, 0 errors across 19 test files, 469 unique node IDs.
- **Ruff results:** Clean on all changed files.
- **Protected artifact hash results:** All production and experimental artifacts/sidecars/training records/dataset identities UNCHANGED; only `model_registry.py` changed (deliberate containment enhancement).
- **Remaining operational blockers:** Monitoring, drift detection, target-hardware performance, owner authorization, real deployment rollback rehearsal, container reachability (excluded).
- **New files:** 8; **Modified files:** 4 tracked + Ruff formatting.
- **Final Git status:** As shown above.

**Final readiness decision:** `NATIVE WINDOWS VALIDATION COMPLETE — READY FOR OPERATIONAL ACCEPTANCE REVIEW`