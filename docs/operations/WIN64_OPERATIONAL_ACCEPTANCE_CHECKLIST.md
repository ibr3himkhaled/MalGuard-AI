# Win64 Candidate — Operational Acceptance Checklist

**Purpose:** record, criterion by criterion, what is actually proven and what is not, with
the evidence that supports each row. This checklist is **not** satisfied by the existence of
a document; a row is `PASS` only when an executable check or a recorded measurement supports
it.

**Result vocabulary:** `PASS` (executed and supported) · `PARTIAL` (supported only under a
stated restriction) · `FAIL` (executed and contradicted) · `BLOCKED` (cannot be executed in
this environment) · `NOT VERIFIED` (no evidence either way) · `NOT APPLICABLE` (the
requirement does not apply to the current, inactive state) · `NOT TESTED — DOCKER EXCLUDED BY
USER REQUIREMENT` (the criterion is out of scope for the selected validation target and was
deliberately not executed).

**Baseline commit:** `df384b33bd5f9a435d470c6fb6cab9f9598905ac`, branch `main`.

**Native Windows validation addendum (2026-11-02):** rows AC-65..AC-73 and the amended rows
AC-31, AC-40, AC-61, AC-63, AC-64 record the native Windows deployment validation. Docker was
not installed, invoked, or tested; native Windows execution was the selected validation target.
Evidence: `docs/reports/WIN64_NATIVE_WINDOWS_DEPLOYMENT_VALIDATION.md`.

---

## 1. Artifact and contract integrity

| ID | Criterion | Result | Evidence |
|---|---|---|---|
| AC-01 | Win64 artifact bytes are the reviewed bytes | **PASS** | SHA-256 `8d9e49f03a5e3c8c457b92f8d4455c186a75271a06d6e6f2db5be892615ddafa`, 2,036,925 B, before and after this change (`hashes_before.json` vs `hashes_after_ops.json`, 0 differences) |
| AC-02 | Win64 sidecar bytes are the reviewed bytes | **PASS** | SHA-256 `66585be05a73548bd6d32d064d0b38d2feb3f1699e8e29ec2a637a2df6a2630f`, 95,203 B, unchanged |
| AC-03 | Artifact is cryptographically bound to its sidecar | **PASS** | `verify_binding` true; asserted in `test_artifact_identity_and_binding`; registry-wide `verify_bindings()` all true in the rollback test |
| AC-04 | Activation state is inactive | **PASS** | top-level `is_active: false`; `experimental: true`; `experimental_candidate: true`; asserted in `test_production_candidate_identity_is_unchanged` |
| AC-05 | Feature contract is exactly 2,568 ordered `ember_pe_*` names | **PASS** | schema `362aac2dd40866ec` v3.0.0, `provenance.n_features == 2568`, asserted in the isolated test |
| AC-06 | Feature-set digest is `b3c53a162dfdaeb7` | **PASS** | sidecar `provenance.schema_id`; asserted in the active-prediction test |
| AC-07 | Decision threshold is `0.468` and the loaded model agrees with the sidecar | **PASS** | `record.model.threshold == 0.468`; asserted in `test_active_prediction_reaches_real_win64_model` and by the benchmark before measuring |
| AC-08 | Candidate declares `target_analyzer: win64`, `supported_pe_subtypes: ["win64"]` | **PASS** | sidecar; asserted in tests |
| AC-09 | No `win64_candidate` version is active anywhere in the reachable registries | **PASS** | direct sidecar scan: `v0.1.0`, `v0.2.0`, `v0.3.0` all `is_active: false`; discovery accepted all three as Win64-capable |

## 2. Runtime behaviour — inactive production path

| ID | Criterion | Result | Evidence |
|---|---|---|---|
| AC-10 | Production Win64 upload is refused with `ExperimentalCandidateInactive` | **PASS** | `test_production_inactive_path_refuses_and_never_predicts`; also covered by `test_win64_in_process_integration.py` |
| AC-11 | No model is loaded and no `predict`/`predict_proba` is called on the refused path | **PASS** | spy counts zero, after a positive control proved the spy counts a real call; `test_no_model_is_loaded_for_the_refused_candidate` |
| AC-12 | The refusal is a policy outcome, not a crash; static analysis still completes | **PASS** | refusal subclasses `UnsupportedFileType`; `PEAnalyzer.validate` returns valid; static findings retained |
| AC-13 | Malformed activation metadata fails closed | **PASS** | `["true", null, 1]` parametrization raises `InvalidActivationMetadata` with zero model calls |
| AC-14 | Missing `is_active` defaults to inactive | **PASS** | `test_missing_activation_field_defaults_inactive` |
| AC-15 | Win32 inputs route to `win32_candidate`, never Win64 | **PASS** | `test_win32_routes_to_win32_and_not_win64`; plus existing in-process suite |
| AC-16 | DOTNET and UNKNOWN are refused before any PE model | **PASS** | `test_dotnet_is_refused_before_any_model`, `test_unknown_subtype_is_indeterminate_not_scored` |
| AC-17 | Non-PE inputs never reach a PE model | **PASS** | `test_non_pe_is_not_routed_to_a_pe_model`; routing returns `UNSUPPORTED_FORMAT` |
| AC-18 | Invalid feature schema is rejected before a model call | **PASS** | `test_invalid_schema_fails_before_model_call` |
| AC-19 | A missing named model raises rather than falling back | **PASS** | `test_registry_lookup_failure_is_not_a_prediction` |

## 3. Active path — isolated deployment evidence

| ID | Criterion | Result | Evidence |
|---|---|---|---|
| AC-20 | The real artifact scores a real Win64 PE when the deployment flag says it may | **PASS (isolated)** | `test_active_prediction_reaches_real_win64_model`; temp registry, real `PEAnalyzer.extract_features(notepad.exe)`, real `ModelRegistry`/`MLEngine`/`InferenceService` |
| AC-21 | The returned result names `win64_candidate` v`0.3.0` and the correct schema ids | **PASS (isolated)** | same test: `schema_id == 362aac2dd40866ec`, `feature_schema_id == b3c53a162dfdaeb7` |
| AC-22 | Probability is finite and in `[0,1]`; label equals `probability >= 0.468` | **PASS (isolated)** | same test |
| AC-23 | The active Win64 call does not invoke the Win32 model | **PASS (isolated)** | Win32 spy zero |
| AC-24 | Test harness never points at repository model directories | **PASS** | `test_harness_never_points_at_repository_model_dirs`; assert that temp dirs are under `tmp_path` |
| AC-25 | Production files are read, never written, by the isolated tests | **PASS** | post-test hash assertions; global before/after hash diff of 0 |

**Classification note:** AC-20..23 are *isolated active-deployment-path evidence*. They prove
the artifact, schema at 2,568 columns, routing and gate compose correctly under an explicit
temporary activation. They do **not** prove production behaviour, and they are not a
substitute for AC-40 below.

## 4. Rollback

| ID | Criterion | Result | Evidence |
|---|---|---|---|
| AC-26 | Activation and deactivation are reversible in a registry | **PASS (simulated)** | `test_rollback_simulation_restores_inactive_state`: activate → verify → `deactivate_all` → temporary sidecar equals the original inactive mapping |
| AC-27 | Binding and discovery survive activation and rollback | **PASS (simulated)** | binding true before, during and after; discovery sees one model throughout |
| AC-28 | Rollback is scoped to the target analyzer | **PASS (simulated)** | `test_rollback_leaves_other_analyzer_states_alone`; unrelated `universal` sidecar stays active |
| AC-29 | Activating an unknown version changes nothing | **PASS (simulated)** | `test_activating_an_unknown_model_changes_nothing` |
| AC-30 | Rollback simulation never writes to production model directories | **PASS** | temp `tmp_path` registry; production artifact and sidecar bytes compared before/after |
| AC-31 | Rollback works in the real deployment, including restart and read-only mounts | **NOT VERIFIED** | no deployment was activated; the restart-dependent cache behaviour is documented but not exercised in a real deployment. Native Windows restart/rollback *is* exercised in an isolated tree — see AC-72 |

## 5. Regression

| ID | Criterion | Result | Evidence |
|---|---|---|---|
| AC-32 | Strict activation, Win64 integration, ML capability, PE inference, compatibility matrix, PE routing, rollback, lifecycle and discovery/refresh suites all pass | **PASS** | original combined run: `475 passed, 349 warnings in 116.48s`, exit code 0 (includes the 47 new lifecycle tests; earlier 387-test baseline remains green). Native Windows regression matrix (19 files): `468 passed, 1 skipped, 353 warnings in 121.34s`, exit code 0 — see AC-65 |
| AC-33 | Production Win64 remains inactive after the suite | **PASS** | protected hash diff 0; sidecar `is_active` false re-read after the run; re-verified after the native Windows run (`hashes_native_windows_after_live.json`) |
| AC-34 | No production source file was modified | **PASS** | `capability.py`, `inference.py`, `executor.py`, `analyzer.py` hashes unchanged before and after the native Windows validation. `model_registry.py` **was** changed — deliberately, to add experimental-root containment (AC-70); the change is confined to path resolution |

## 6. Operational documents

| ID | Criterion | Result | Evidence |
|---|---|---|---|
| AC-35 | Activation runbook exists and matches the real code paths | **PASS (document)** | `WIN64_ACTIVATION_RUNBOOK.md`; gate, sidecar precedence, registry roots, cache semantics and topology checked against source |
| AC-36 | Rollback runbook exists and states the restart requirement | **PASS (document)** | `WIN64_ROLLBACK_RUNBOOK.md`, Section 2 |
| AC-37 | Monitoring plan exists and does not claim collection that is absent | **PASS (document)** | `WIN64_MONITORING_AND_DRIFT_PLAN.md`, Section 1 states no metrics/tracing/alerting exists |
| AC-38 | Canary/shadow plan states that request-level splitting is unsupported | **PASS (document)** | `WIN64_CANARY_AND_SHADOW_PLAN.md`, headline finding |
| AC-39 | Documents have been reviewed and accepted by the accountable owner | **NOT VERIFIED** | no approval record exists; document existence is not acceptance |

## 7. Deployment preconditions

| ID | Criterion | Result | Evidence |
|---|---|---|---|
| AC-40 | A real deployment can reach and activate the candidate | **PARTIAL** | discovery now resolves an explicit `MALGUARD_EXPERIMENTAL_MODEL_DIR` (compose: `/srv/experiments`, read-only mount) and builds the experimental registry with `create=False`; exact candidate inspection and exact activation exist. **Native Windows: the candidate was reached and inspected through the real HTTP API on a live native Uvicorn process (AC-66), and exact activation was exercised only against temporary copies (AC-68).** Container runtime reachability is `NOT TESTED — DOCKER EXCLUDED BY USER REQUIREMENT` (see AC-64), and the default compose remains read-only, so activation still requires a reviewed host-side deployment step |
| AC-41 | Request-level canary (percentage of Win64 traffic) is available | **NOT APPLICABLE** | not supported by the request path; one active model per overlapping subtype; see canary plan |
| AC-42 | Production shadow execution is available | **NOT APPLICABLE** | no second-scorer hook in `_score_with`; no shadow path exists |
| AC-43 | Metrics, dashboards and alerting exist for Win64 | **FAIL** | no metrics client, no `/metrics`, no tracing, no alerting in the repository; only stdlib logging and health endpoints |
| AC-44 | Drift detection is running | **FAIL** | no drift job exists; feature storage is disabled by default; drift plan is design-only |
| AC-45 | A performance baseline exists on the target hardware | **NOT VERIFIED** | a baseline was measured on a developer workstation (see `WIN64_PERFORMANCE_BASELINE.md`); no target-hardware run was taken, so it is not a target baseline |
| AC-46 | Latency envelope and thresholds are approved | **NOT VERIFIED** | every threshold is marked `PROPOSED — OWNER APPROVAL REQUIRED` |
| AC-53 | The three Win64 candidate versions are identified and distinguished | **PASS** | `v0.1.0` 373 features / PE contract `4e90a866324b0758` / no threshold; `v0.2.0` 373 / `0.39` / no provenance hash; `v0.3.0` 2,568 / EMBER contract `362aac2dd40866ec` / `0.468` |
| AC-54 | Nothing in the code prevents activating the wrong Win64 version or the wrong analyzer argument | **PASS (simulated)** | `activate_exact` requires name, version, analyzer, artifact digest, sidecar-bound feature-set digest, contract schema id, feature count and declared subtypes; `v0.1.0`/`v0.2.0` mismatches are refused, `activate(..., "pe")` returns `False` and writes nothing, and the written `is_active` is read back before success is reported. Covered by `test_registry_lifecycle_identity.py` |
| AC-55 | Activation is exact-version and never falls back to another version | **PASS (simulated)** | `inspect_exact` / `activate_exact` resolve one `name`+`version`; a missing candidate is a precise 404/`ModelNotFoundError`, not the newest available version |
| AC-56 | A requested `pe` analyzer cannot activate a `win64`-scoped candidate | **PASS (simulated)** | analyzer is part of `ModelIdentity`; mismatch raises `ModelIdentityMismatchError`, the API returns 409, and the sidecar is unchanged |
| AC-57 | Lifecycle results are truthful after persistence | **PASS (simulated)** | `_persist_is_active` writes atomically, re-reads, and compares; `activate` returns `True` only after read-back; deactivation responses report `verified` and `active` from the file |
| AC-58 | Deactivation is subtype-scoped and does not touch unrelated models | **PASS (simulated)** | `deactivate_subtype("win64")` covers modern `win64`-scoped and legacy `pe`-scoped models that declare Win64; Win32, ELF and universal sidecars are byte-unchanged after the call |
| AC-59 | Ambiguous broad deactivation fails closed and changes nothing | **PASS (simulated)** | `deactivate_all("pe")` raises `ModelDeactivationAmbiguousError` (API 409) when matched models span more than one subtype or omit declarations; no file is written |
| AC-60 | A malformed member prevents a partial multi-model sweep | **PASS (simulated)** | `deactivate_subtype` and `deactivate_all` validate every matched sidecar before writing; an invalid `is_active` aborts with `ModelIntegrityVerificationError` and the valid members stay unchanged |
| AC-61 | Cached routing state can be refreshed without a restart | **PASS (native)** | `InferenceService.refresh()` + `POST /api/v1/models/refresh` clear the snapshot and registry cache in the calling API process; the endpoint reports `"scope": "api_process"`. **Native Windows: single-process refresh, two-independent-process refresh, and rollback visibility were all executed and passed (AC-71).** Multi-API-process fan-out is *not implemented and is not claimed*: every process must be refreshed or restarted (AC-73) |
| AC-62 | Lifecycle endpoints preserve authorization and deny-by-default | **PASS** | candidate inspection, exact activation, subtype/exact deactivation and refresh are admin-only; the default-deny access-control table was extended, not weakened; anonymous and non-admin tests receive 401/403 before any registry call. **Native Windows: live HTTP server returned 401 for unauthenticated activate / inspect / refresh, and 403 for an analyst session (AC-67)** |
| AC-63 | The experimental root is explicit, read-only and escape-safe | **PASS (code + native)** | `resolve_experimental_root()` uses `MALGUARD_EXPERIMENTAL_MODEL_DIR`, falls back to `<model_dir>/../experiments`, rejects traversal/symlink/junction escape, and composes the registry with `create=False`; a missing root is reported as no candidate. **Native Windows: absolute/relative/spaces/Unicode/missing/traversal/junction paths all exercised (AC-70)** |
| AC-64 | The container runtime can actually reach `experiments/` | **NOT TESTED — DOCKER EXCLUDED BY USER REQUIREMENT** | Docker was not installed, invoked, or tested in this workspace; native Windows execution was the selected validation target. This row is **not** a blocker for the native Windows workflow, because that workflow does not depend on containers. Compose still declares the read-only mount and env var for a future container deployment |

## 8. Autonomy and scope of the evidence

| ID | Criterion | Result | Evidence |
|---|---|---|---|
| AC-47 | Benchmarks are reproducible and do not modify model or threshold | **PASS** | `tools/benchmarks/benchmark_win64_candidate.py`; artifact hash verified before/after; new run directory per run |
| AC-48 | Benchmarks separate load / parse / extraction / inference / end-to-end | **PASS** | five stage groups in `benchmark.json` |
| AC-49 | Benchmark records median/P90/P95/P99/min/max/reps/warm-up/batch/sizes/env | **PASS (with p99 limited by n)** | all fields present; P99 `null` where `n < 100`, stated in the report |
| AC-50 | No test or benchmark weakens a production gate to pass | **PASS** | only temporary copies are modified; production gate and sidecar untouched |
| AC-51 | No malware was executed, no sandbox was used, no live traffic was observed | **PASS** | fixtures are benign local system binaries, read only |
| AC-52 | Accuracy on production traffic is known | **NOT VERIFIED** | no production traffic has been served; recorded metrics remain training-time evaluation |

## 8a. Native Windows deployment validation (2026-11-02)

Target: native Windows host, Windows 11 Pro 10.0.22631 build 22631 (64-bit), CPython 3.12.0,
`.venv`, branch `main`, HEAD `df384b33bd5f9a435d470c6fb6cab9f9598905ac`. **Docker was not
installed, invoked, or tested.** Full evidence:
`docs/reports/WIN64_NATIVE_WINDOWS_DEPLOYMENT_VALIDATION.md`.

| ID | Criterion | Result | Evidence |
|---|---|---|---|
| AC-65 | The native Windows regression matrix passes | **PASS** | 19 files, **468 passed / 1 skipped / 0 failed / 0 errors**, 353 warnings, 121.34 s, exit code 0; 469 unique node IDs (no overlap). Command and per-file counts in the validation report. The one skip is the Windows symbolic-link escape case (`WinError 1314`, privilege not held) — the equivalent junction case is covered by AC-70 |
| AC-66 | A native Windows API process discovers the exact Win64 v0.3.0 candidate | **PASS** | Live native Uvicorn process (`run.py`, `127.0.0.1:8765`): `GET /api/v1/models/candidates/win64_candidate/0.3.0` → `200`, `identity_matches: true`, `is_active: false`, `experimental: true`, `experimental_candidate: true`, `registry_kind: experimental`, `registry_root: D:\MalGuard\experiments`; artifact `8d9e49f0…`, sidecar `66585be0…`, `schema_id b3c53a162dfdaeb7`, `contract_schema_id 362aac2dd40866ec`, 2,568 features, subtype `win64` |
| AC-67 | Native authentication and authorization hold on the management surface | **PASS** | Live HTTP: unauthenticated activate / inspect / refresh → **401** each; admin session via the real `/api/v1/auth/login` → **200**; analyst session → **403** (in-process test). The deny-by-default policy table was not modified |
| AC-68 | Native exact activation/deactivation are truthful and scoped | **PASS (isolated)** | Temporary registries only: exact activation succeeds only for the full identity (name, version, analyzer, artifact digest, schema id, contract id, feature count); wrong analyzer / wrong version / wrong hash / wrong schema → `409`/`404` with the sidecar bytes unchanged; `deactivate-subtype {"win64"}` leaves the Win32 sidecar byte-identical and keeps `win32_candidate` active for `pe`; an undeclared subtype → `404 model_not_found` |
| AC-69 | Production models are unaffected by the native validation | **PASS** | Live `/api/v1/models` on the native process: `win32_candidate 0.3.0` active, `ember_elf_candidate 0.2.0` active, `xgboost_v1.0` active, `lightgbm`/`random_forest` inactive as before, `ember_elf_candidate 0.1.0` inactive. Protected hash diff before/after the native run: **0 differences** for every artifact, sidecar, training record and dataset identity file |
| AC-70 | Windows path resolution and containment are enforced | **PASS** | `tests/unit/test_ml/test_windows_model_path_resolution.py` (11 tests): absolute path, relative path against the CWD, path with spaces, path with Unicode, empty configuration fallback, missing directory not created, `..` traversal rejected, absolute path outside the deployment root rejected, **junction escape rejected** (`mklink /J` to a target outside the root), junction inside the root accepted. Symbolic-link escape is **skipped**: `WinError 1314` — the host does not hold the privilege — and the limitation is recorded rather than silently dropped |
| AC-71 | Refresh is process-local and verified across independent native processes | **PASS** | Two independent native Python processes (distinct PIDs, own `InferenceService`/registry cache, shared temporary tree, stdin/stdout JSON line protocol — no network, no fork assumptions): both start inactive → temporary activation → both stale → refresh A ⇒ A active, **B still inactive** → refresh B ⇒ B active → rollback → both still active until each refreshes → after both refreshes both inactive; Win32 active in both throughout. Single-process refresh and rollback visibility also pass |
| AC-72 | Restart behaviour is safe on native Windows | **PASS (isolated)** | A brand-new native process started after the temporary activation observed the persisted activation; a brand-new process started after the rollback observed the persisted inactive state — no refresh call, no sidecar write, no self-activation. Live native process startup: database bootstrap, registry initialization, worker pool start, health `/api/v1/health/live` → `{"status": "alive"}` |
| AC-73 | The native multi-process synchronization policy is documented and supported | **PASS (document)** | `docs/operations/WIN64_MULTI_PROCESS_REFRESH.md`: **Policy A — explicit per-process refresh** (every API process receives and completes its own authorized refresh) is the supported policy; **Policy B — coordinated restart** is the documented fallback. One refresh does not update other processes and is not claimed to; no distributed refresh mechanism was introduced |

---

## 9. Summary

| Result | Count |
|---|---:|
| PASS | 61 (52 original + AC-65..AC-73) |
| PARTIAL | 1 (AC-40) |
| FAIL | 2 (AC-43, AC-44) |
| BLOCKED | 0 |
| NOT VERIFIED | 6 (AC-31, AC-39, AC-45, AC-46, AC-52, and AC-64's container clause now recorded separately) |
| NOT APPLICABLE | 2 (AC-41, AC-42) |
| NOT TESTED — DOCKER EXCLUDED BY USER REQUIREMENT | 1 (AC-64) |

Rows that pass only under a narrower label are marked inline as `PASS (isolated)`,
`PASS (simulated)`, `PASS (document)`, `PASS (code)`, `PASS (code + native)` or
`PASS (native)`; those qualifiers are part of the result.

**Interpretation.** The deployment/lifecycle *mechanism* is now remediated: discovery can
see an explicitly configured experimental root, activation is exact-version and
analyzer-strict, results are read back from disk, deactivation is subtype-scoped and
ambiguity-safe, and cached routing state has an explicit refresh path.

**Native Windows addendum.** The native Windows host now *does* have a live-deployment
evidence trail for the mechanism: the exact candidate was discovered and inspected through a
real native Uvicorn process, the management surface enforced administrator authorization over
real HTTP, exact lifecycle operations were truthful against isolated trees, the Windows path
resolver refuses traversal and junction escapes, and refresh was proven to be process-local
across two independent native processes with rollback visibility. That is what AC-65..AC-73
record.

Operational readiness is **still not** established by this work: activation in the default
read-only deployment remains a reviewed host-side step (AC-40), there is no monitoring or
alerting (AC-43), no drift detection (AC-44), no target-hardware performance baseline
(AC-45), no approved latency thresholds (AC-46), no owner authorization (AC-39), and no
rollback rehearsal against a live production tree (AC-31). Container runtime reachability is
`NOT TESTED — DOCKER EXCLUDED BY USER REQUIREMENT` (AC-64) and is **not** a blocker for the
selected native Windows workflow. The acceptance decision is therefore unchanged:
**`CONDITIONALLY READY`** — ready for separate operational validation, not ready to be
switched on.

The rows that most constrain that decision are AC-43 (no monitoring), AC-44 (no drift
detection), AC-39 (no owner acceptance) and AC-40 (activation still a reviewed step). None
is resolved by adding documentation.

---

## 10. Evidence index

| Artifact | Location |
|---|---|
| Regression JUnit | `C:\Users\Ibrahim\AppData\Local\Temp\opencode\win64ops\regression.xml` |
| Regression console log | `…\win64ops\regression.log` |
| Lifecycle remediation report | `docs/reports/WIN64_DEPLOYMENT_LIFECYCLE_REMEDIATION.md` |
| Protected hashes before remediation | `…\win64audit\hashes_remediation_before.json` |
| Protected hashes after remediation | `…\win64audit\hashes_remediation_after.json` |
| Protected hashes before | `…\win64audit\hashes_before.json` |
| Protected hashes after | `…\win64audit\hashes_after_ops.json` |
| Benchmark run | `reports/win64_operational_readiness/run-20261101T205058Z/` (gitignored) |
| Isolated active tests | `tests/integration/test_win64_active_prediction_isolated.py` |
| Rollback simulation | `tests/integration/test_win64_rollback_simulation_isolated.py` |
| Lifecycle identity tests | `tests/unit/test_ml/test_registry_lifecycle_identity.py` |
| Subtype/ambiguity tests | `tests/unit/test_ml/test_registry_subtype_deactivation.py` |
| Discovery/API/auth tests | `tests/integration/test_win64_deployment_discovery_api.py` |
| Refresh/cache tests | `tests/integration/test_win64_lifecycle_refresh.py` |
| Benchmark tool | `tools/benchmarks/benchmark_win64_candidate.py` |
| Regression command | `.\.venv\Scripts\python.exe -m pytest tests/unit/test_ml/test_strict_activation_boolean.py tests/integration/test_win64_in_process_integration.py tests/integration/test_ml_capability_readiness.py tests/integration/test_pe_inference.py tests/unit/test_ml/test_compatibility_matrix.py tests/unit/test_ml/test_pe_subtype_routing.py tests/unit/test_ml/test_capability_routing.py tests/unit/test_ml/test_win32_model_routing.py tests/integration/test_win64_active_prediction_isolated.py tests/integration/test_win64_rollback_simulation_isolated.py -q -p no:cacheprovider --junitxml=…\regression.xml` |

Per-file regression counts (all zero failures/errors):

| File | Tests |
|---|---:|
| `test_strict_activation_boolean.py` | 71 |
| `test_win64_in_process_integration.py` | 28 |
| `test_ml_capability_readiness.py` | 15 |
| `test_pe_inference.py` | 15 |
| `test_compatibility_matrix.py` | 9 |
| `test_pe_subtype_routing.py` | 85 |
| `test_capability_routing.py` | 91 |
| `test_win32_model_routing.py` | 54 |
| `test_win64_active_prediction_isolated.py` | 16 |
| `test_win64_rollback_simulation_isolated.py` | 3 |
| **Total** | **387** |
