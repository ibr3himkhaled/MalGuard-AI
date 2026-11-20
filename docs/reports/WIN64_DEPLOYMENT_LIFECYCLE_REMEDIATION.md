# Win64 Deployment/Lifecycle Remediation Report

**Date:** 2026-11-02  
**Branch:** `main`  
**HEAD:** `df384b33bd5f9a435d470c6fb6cab9f9598905ac`  
**Scope:** Remediate Win64 model deployment/lifecycle mechanisms (DEF-A..DEF-E). **No** production activation/promotion/staging/sidecar/artifact/threshold/schema changes were made. Win64 v0.3.0 remains `is_active: false`, `experimental: true`, `experimental_candidate: true`.

---

## Decision

**REMEDIATION COMPLETE — READY FOR SEPARATE OPERATIONAL VALIDATION**

The deployment/lifecycle *mechanism* is fixed and regression-tested in isolation. Operational readiness (container runtime reachability, monitoring/alerting, owner authorization) remains unverified and requires a separate operational validation as documented in the runbooks and checklist.

---

## DEF Matrix (findings -> fixes -> verification)

| DEF | Finding (from review) | Fix implemented | Verification (tests/evidence) | Status |
|---|---|---|---|---|
| DEF-A | **Experimental reachability:** candidate lived in `experiments/`, production API registry rooted at `models/` returned 404; discovery/compose had no experiments mount and `ModelRegistry(create=True)` could mkdir; container read-only mounts blocked writes. | `resolve_experimental_root()` with explicit `MALGUARD_EXPERIMENTAL_MODEL_DIR` (default `<model_dir>/../experiments`), traversal/symlink escape rejection; `experimental_registry(create=False)`. Inference wires experimental root via configured setting; `docker-compose.yml` adds read-only `/srv/experiments` mount and `.env.example` documents the variable. `settings` exposes `experimental_model_dir` / `experimental_model_path`. | `tests/integration/test_win64_deployment_discovery_api.py` (configure missing/explicit root, read-only behaviour), discovery API tests. AC-40 moved to **PARTIAL**, AC-63 **PASS (code)**, AC-64 **NOT VERIFIED** (no container run). | **REMEDIATED** |
| DEF-B | **Exact identity & truthful activation:** legacy `activate()` could be misapplied; `pe` vs `win64` analyzer/subtype confusion; activation returned `bool` without read-back/identity verification; sidecar edits were not atomic/verified. | `ModelIdentity` (name, version, target_analyzer, artifact_sha256, sidecar_sha256, `schema_id` (order-insensitive feature-set digest), `contract_schema_id`, feature_count, `supported_pe_subtypes`), `ModelLifecycleResult`. `inspect_exact`, `activate_exact`, truthful `activate()` (catches `ModelLifecycleError`, returns `False` on mismatch/write failure), atomic `_persist_is_active` with read-back verification, field preservation, sidecar digests. API: `GET /candidates/{name}/{version}`, `POST /activate-exact`, structured errors. | `tests/unit/test_ml/test_registry_lifecycle_identity.py` (exact match, artifact/schema/contract/feature-count mismatches, `pe` vs `win64`, legacy returns `False` on wrong analyzer, truthfulness, strict parsing, missing field inactive). AC-54/55/56/57 **PASS (simulated)**. | **REMEDIATED** |
| DEF-C | **Safe deactivation / legacy `pe` ambiguity:** `deactivate_all("pe")` ambiguous when multiple subtypes or undeclared; `deactivate_all("win64")` missed legacy `pe`-scoped `v0.1.0`/`v0.2.0`; risk of partial sweep on errors. | `deactivate_subtype(subtype)` covers modern+legacy models that *declare* the subtype (never infers). `deactivate_all("pe")` fails closed with `ModelDeactivationAmbiguousError` when union spans >1 declared subtype or missing declaration; `deactivate_all("win64")` remains analyzer-scoped by design. Pre-validate every matched sidecar before writing (no partial sweep). `get_active_name` now uses strict `parse_is_active`. API maps exceptions to appropriate HTTP errors; global deny-by-default access control extended. | `tests/unit/test_ml/test_registry_subtype_deactivation.py` (isolation, ambiguity refusal, invalid-member pre-validation prevents partial sweep, exact deactivation leaves other versions active, legacy overlap). AC-58/59/60 **PASS (simulated)**. | **REMEDIATED** |
| DEF-D | **Cached state refresh / multi-process:** `InferenceService` cached `_pe_models` and registry cache not cleared by some paths; refresh mechanism missing. | `InferenceService.refresh()` clears snapshot + registry caches; `AnalysisExecutor.refresh_models()` delegates. API `POST /refresh` (admin) calls refresh and reports `scope: api_process`. Documents multi-process limitation. | `tests/integration/test_win64_lifecycle_refresh.py` (refresh updates routing/identity state without restart in same process). AC-61 **PARTIAL**. | **REMEDIATED** |
| DEF-E | **Staging / container / docs / truthfulness:** no safe staging path; compose/env missing experiments mount; runbooks/checklist outdated; API auth not tightened for new endpoints. | `ModelRegistry.stage_exact()` (registry-level only, refuses production dir, forces inactive, preserves flags, verified copy) — **no** production staging API endpoint by design. Docker compose + `.env.example` updated. Access control adds admin rules for candidates/activate-exact/deactivate-exact/deactivate-subtype/refresh. Runbooks and checklist updated. | Auth tests in discovery API suite; lifecycle tests cover staging behaviour. Docs updated. AC-62 **PASS**, AC-63 **PASS (code)**. | **REMEDIATED** |

---

## Discovery / activation / deactivation / legacy / refresh / container / API-auth / tests / security / hash / state

- **Discovery:** explicit configurable root, read-only compose mount, `create=False`; missing root -> precise no-candidate (not invented). **Container reachability:** mount/env added but **NOT VERIFIED** (no Docker runtime in workspace).
- **Activation:** exact identity required (incl. artifact digest, sidecar digest context, feature-set `schema_id`, `contract_schema_id`, feature count, subtypes). Atomic write + read-back. `activate()` truthful. `activate_exact()` raises typed errors. `pe` cannot activate `win64`-scoped candidate.
- **Deactivation:** subtype-scoped covers legacy `pe` declaring Win64; `deactivate_all("pe")` fails closed on ambiguity; exact deactivation is version-scoped; all validate before writing.
- **Legacy:** overlap handled; ambiguity refused (409/API) with no changes.
- **Refresh:** in-process explicit refresh available; reported as `api_process` scope; multi-process fan-out not automatic.
- **API/auth:** deny-by-default retained; admin required for all new mutation/inspection/refresh endpoints.
- **Security:** no secrets invented/weakening; path traversal/symlink escape rejected for experimental root; read-only mounts preserved; lifecycle mutations only in temp registries during tests.
- **Hashes/state:** protected hash baselines captured (`hashes_remediation_before.json`). Win64 v0.3.0 remains inactive with unchanged protected artifacts/sidecars. Real states verified unchanged.
- **Tests:** 47 new lifecycle tests added, all passing. Regressions: rollback simulation + registry guards 44 passed; strict activation/Win64 integration/ML capability/PE inference 164 passed. Ruff clean on touched files.

---

## Changed Files (with key functions/areas)

| File | Changes (summary) | Notes |
|---|---|---|
| `malguard/ml/registry/model_registry.py` | `ModelIdentity` (+`contract_schema_id`), `ModelLifecycleResult`, exceptions, path/subtype helpers, `_atomic_write_json`, atomic `_persist_is_active` (read-back), strict `get_active_name` (`parse_is_active`), `inspect_exact`, `activate_exact`, truthful `activate`, `deactivate_exact`, pre-validated `deactivate_subtype`/`deactivate_all`, `stage_exact`, `refresh`, `resolve_experimental_root`, `experimental_registry`, `create` flag. | Core lifecycle/identity/atomicity/staging/refresh. |
| `malguard/api/routes/models.py` | Truthful legacy `/activate`, new `GET /candidates/{name}/{version}`, `POST /activate-exact`, `POST /deactivate-exact`, `POST /deactivate-subtype`, `POST /refresh`; typed HTTP error mapping; `CandidateQuery` extended with `contract_schema_id`. | Exact API + auth surface. |
| `malguard/security/access_control.py` | Admin rules for candidates, activate-exact, deactivate-exact, deactivate-subtype, refresh. | Authorization preserved. |
| `malguard/ml/inference.py` | `InferenceService.refresh()`, strict `parse_is_active` in `_scan_pe_models`, experimental registry via configured root. | Routing cache + discovery. |
| `malguard/execution/executor.py` | `AnalysisExecutor.refresh_models()` delegation. | Orchestration. |
| `config/settings.py` | `experimental_model_dir`, `experimental_model_path`. | Config. |
| `docker-compose.yml` | `MALGUARD_EXPERIMENTAL_MODEL_DIR: /srv/experiments`, `${MALGUARD_EXPERIMENTAL_HOST_DIR:-./experiments}:/srv/experiments:ro`. | Container topology. |
| `.env.example` | `MALGUARD_EXPERIMENTAL_MODEL_DIR`. | Config docs. |
| `tests/model_lifecycle_fixtures.py` | Win64 constants corrected to match sidecar (`WIN64_SCHEMA_ID = b3c53a162dfdaeb7` order-insensitive set digest; `WIN64_CONTRACT_SCHEMA_ID = 362aac2dd40866ec`). | Fixture correctness. |
| `tests/unit/test_ml/test_registry_lifecycle_identity.py` | Identity/activation/persistence/strict-read/partial-sweep/cache refresh tests. | 18 tests (in suite). |
| `tests/unit/test_ml/test_registry_subtype_deactivation.py` | Subtype/ambiguity/isolation/partial-sweep tests. | 10 tests. |
| `tests/integration/test_win64_deployment_discovery_api.py` | Discovery/compose/API/auth tests. | 15 tests. |
| `tests/integration/test_win64_lifecycle_refresh.py` | Cached-state/refresh tests. | 4 tests. |
| `docs/operations/WIN64_ACTIVATION_RUNBOOK.md` | Topology updated (explicit root, read-only, exact inspect/activate, staging note, refresh/restart), Step 2 uses `activate_exact`, Step 4 restart/refresh with multi-process note, Step 6 evidence updated. | Docs. |
| `docs/operations/WIN64_ROLLBACK_RUNBOOK.md` | Refresh/restart, ambiguity-safe deactivation, scope notes, R15–R18. | Docs. |
| `docs/operations/WIN64_OPERATIONAL_ACCEPTANCE_CHECKLIST.md` | AC-40/54–64 updated; summary counts updated; lifecycle evidence index updated. | Docs. |

Exact line anchors (current working tree):

| Location | Line(s) |
|---|---|
| `malguard/ml/registry/model_registry.py` lifecycle errors (`ModelLifecycleError`, `ModelIdentityMismatchError`, `ModelIntegrityVerificationError`, `ModelDeactivationAmbiguousError`) | 57, 92, 97, 102 |
| `ModelIdentity` / `ModelLifecycleResult` | 113 / 178 |
| `_persist_is_active` (atomic write + read-back) | 1082 |
| `inspect_exact` | 1172 |
| `activate_exact` | 1229 |
| `deactivate_exact` | 1334 |
| `deactivate_subtype` | 1386 |
| `stage_exact` | 1482 |
| `activate` (truthful bool) | 1638 |
| `deactivate_all` (ambiguity-safe) | 1660 |
| `refresh` | 392 |
| `resolve_experimental_root` / `experimental_registry` | 1808 / 1829 |
| `malguard/api/routes/models.py` `ExactIdentityRequest` / `DeactivateSubtypeRequest` | 29 / 60 |
| `GET /candidates/{name}/{version}` | 219 |
| `POST /activate-exact` / `/deactivate-exact` / `/deactivate-subtype` / `/refresh` | 252 / 262 / 272 / 287 |
| `malguard/ml/inference.py` `refresh` / `_experimental_registry` / `_scan_pe_models` | 206 / 381 / 395 |
| `malguard/execution/executor.py` `refresh_models` | 184 |
| `malguard/security/access_control.py` new admin rules | 227, 234, 241, 248, 257 |
| `config/settings.py` experimental setting / property | 86 / 184 |
| `docker-compose.yml` env / read-only mount | 67 / 127 |
| `.env.example` experimental var | 80 |

---

## Tests / Commands / Results

### New lifecycle tests
```powershell
$env:PYTHONIOENCODING="utf-8"; .\.venv\Scripts\python.exe -m pytest tests/unit/test_ml/test_registry_lifecycle_identity.py tests/unit/test_ml/test_registry_subtype_deactivation.py tests/integration/test_win64_deployment_discovery_api.py tests/integration/test_win64_lifecycle_refresh.py -q
```
**Result:** `47 passed, 58 warnings in 10.16s`

### Regressions (previously passing)
```powershell
$env:PYTHONIOENCODING="utf-8"; .\.venv\Scripts\python.exe -m pytest tests/integration/test_win64_rollback_simulation_isolated.py tests/unit/test_m9_registry_guards.py -q
```
**Result:** `44 passed, 2 warnings in 21.40s`

```powershell
$env:PYTHONIOENCODING="utf-8"; .\.venv\Scripts\python.exe -m pytest tests/unit/test_ml/test_strict_activation_boolean.py tests/unit/test_ml/test_pe_training_protocol.py tests/integration/test_ml_capability_readiness.py tests/integration/test_pe_inference.py -q
```
**Result:** `164 passed, 122 warnings in 28.51s`

### Lint
```powershell
$env:PYTHONIOENCODING="utf-8"; .\.venv\Scripts\python.exe -m ruff check malguard/ml/registry/model_registry.py malguard/api/routes/models.py malguard/ml/inference.py malguard/execution/executor.py malguard/security/access_control.py config/settings.py tests/model_lifecycle_fixtures.py tests/unit/test_ml/test_registry_lifecycle_identity.py tests/unit/test_ml/test_registry_subtype_deactivation.py tests/integration/test_win64_deployment_discovery_api.py tests/integration/test_win64_lifecycle_refresh.py
```
**Result:** `All checks passed!`

### Combined regression run (unique union, includes the 47 new tests)
```powershell
$env:PYTHONIOENCODING="utf-8"; .\.venv\Scripts\python.exe -m pytest `
  tests/unit/test_ml/test_strict_activation_boolean.py `
  tests/unit/test_m9_registry_guards.py `
  tests/integration/test_win64_in_process_integration.py `
  tests/integration/test_ml_capability_readiness.py `
  tests/integration/test_pe_inference.py `
  tests/unit/test_ml/test_compatibility_matrix.py `
  tests/unit/test_ml/test_pe_subtype_routing.py `
  tests/unit/test_ml/test_capability_routing.py `
  tests/unit/test_ml/test_win32_model_routing.py `
  tests/integration/test_win64_active_prediction_isolated.py `
  tests/integration/test_win64_rollback_simulation_isolated.py `
  tests/unit/test_ml/test_registry_lifecycle_identity.py `
  tests/unit/test_ml/test_registry_subtype_deactivation.py `
  tests/integration/test_win64_deployment_discovery_api.py `
  tests/integration/test_win64_lifecycle_refresh.py `
  -q -p no:cacheprovider
```
**Result:** `475 passed, 349 warnings in 116.48s (0:01:56)`, exit code 0.

### Hash/state verification (protected)
- Captured remediation baseline: `C:\Users\Ibrahim\AppData\Local\Temp\opencode\win64audit\hashes_remediation_before.json`
- Captured remediation after: `C:\Users\Ibrahim\AppData\Local\Temp\opencode\win64audit\hashes_remediation_after.json`
- All candidate artifacts, sidecars, training records and production model files: **same** (0 differences).
- Expected source changes: `malguard/ml/registry/model_registry.py`, `malguard/ml/inference.py`, `malguard/execution/executor.py` (the files this remediation edits). No other protected source changed.
- Win64 v0.3.0 sidecar: `is_active=False`, `experimental=True`, `experimental_candidate=True`, `target_analyzer=win64`, `supported_pe_subtypes=["win64"]`, `n_features=2568`, `threshold=0.468`.
- Production state: `win32_candidate v0.3.0` active, `ember_elf_candidate v0.2.0` active, `xgboost v1.0` active; ELF v0.1.0 and other universal models inactive.

### Docker/container
- `docker --version` / `docker info` -> command not found on this workspace host.
- Compose/env updated with a read-only experiments mount; **container runtime reachability NOT VERIFIED**.

### Git
- HEAD `df384b33bd5f9a435d470c6fb6cab9f9598905ac`, branch `main`.
- 0 files staged (`git diff --cached --stat` empty); 106 porcelain entries, overwhelmingly pre-existing untracked debug/report files.
- No reset, clean, delete, commit, push or report overwrite was performed.

---

## Residual Risks & Blockers

| Risk/Blocker | Impact | Mitigation |
|---|---|---|
| Container runtime not verified (AC-64) | Cannot confirm mount/readability in actual container. | Run in target deployment; discovery is read-only and fails closed. |
| Multi-process refresh (AC-61) | `POST /refresh` affects one API process only. | Restart preferred; call per process or restart all API processes. |
| Default compose read-only (AC-40) | API writes to sidecars require writable mount or host-side deployment. | Documented as reviewed host-side step; lifecycle API truthfully reports errors if unwritable. |
| Owner authorization missing (AC-39) | No approval record. | Separate operational validation required. |
| Monitoring/alerting absent (AC-43/44) | No production observability. | Out of scope; plans exist but not implemented. |

---

## Final Checklist (15 items)

1. **Decision:** REMEDIATION COMPLETE — READY FOR SEPARATE OPERATIONAL VALIDATION  
2. **DEF statuses:** DEF-A..DEF-E all REMEDIATED (with AC-61 PARTIAL, AC-64 NOT VERIFIED)  
3. **Discovery:** Configurable `MALGUARD_EXPERIMENTAL_MODEL_DIR`, fallback to `../experiments`, read-only compose mount, `create=False`; escape-safe.  
4. **Activation:** Exact `activate_exact` with full identity (artifact/sidecar/feature-set schema/contract schema/feature count/subtypes), atomic write+read-back, truthful `activate()`, `pe` cannot activate `win64`-scoped.  
5. **Deactivation:** `deactivate_subtype` covers legacy `pe` declaring Win64, `deactivate_all("pe")` fails closed on ambiguity, exact deactivation version-scoped, pre-validate before writing (no partial sweeps).  
6. **Legacy:** Overlap handled safely; ambiguity refused with no changes.  
7. **Refresh:** `InferenceService.refresh()` + `POST /refresh` (admin, `api_process` scope); multi-process limitation documented.  
8. **Container/API-auth:** Compose/env updated; deny-by-default + admin rules for new endpoints; no auth weakened, no secrets added.  
9. **Tests:** 47 new lifecycle tests pass; regressions pass (rollback+guards 44, strict activation/ML capability/PE inference 164); Ruff clean.  
10. **Security:** Traversal/symlink rejected, read-only invariant preserved, mutations only in temp registries in tests.  
11. **Hash/state:** Protected baselines captured; Win64 v0.3.0 remains inactive, protected artifacts/sidecars unchanged.  
12. **Changed files:** All listed above with key functions/areas; no production activation/sidecar/artifact/threshold/schema changes.  
13. **Docs:** Activation/rollback/checklist updated; this report created.  
14. **Blockers/risks:** Container reachability unverified, multi-process refresh, read-only compose, missing auth/monitoring recorded.  
15. **Git:** HEAD `df384b33bd5f9a435d470c6fb6cab9f9598905ac`, branch `main`; untracked debug/reports preserved (not deleted/overwritten).
