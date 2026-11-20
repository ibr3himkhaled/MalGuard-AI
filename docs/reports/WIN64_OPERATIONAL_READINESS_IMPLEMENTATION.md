# Win64 v0.3.0 — Operational Readiness Implementation Report

**Date:** 2026-11-02  
**Branch:** `main`  
**HEAD:** `df384b33bd5f9a435d470c6fb6cab9f9598905ac`  
**Validation target:** Native Windows 11 Pro 10.0.22631 (64-bit), CPython 3.12.0, repository virtual environment `.venv`.

> **Docker was not installed, invoked, or tested.** Native Windows execution was the selected validation target.

---

## Executive Summary

This report documents the implementation of operational readiness capabilities for the Win64 v0.3.0 candidate. The following capabilities have been **implemented and tested**:

| Capability | Status | Evidence |
|------------|--------|----------|
| **Multi-process refresh propagation** | ✅ Implemented & Tested | File-based generation counter with atomic writes; polling with configurable interval; 2-process verification |
| **Monitoring & metrics collection** | ✅ Implemented & Tested | In-memory process-local collector with counters, histograms, labeled counters; structured log emission; failure-safe recording |
| **Drift detection framework** | ✅ Implemented (framework) / ⛔ Live disabled for shipped models | PSI-based drift detection implemented; **no shipped sidecar carries a `provenance.drift_reference` baseline** |
| **Target-hardware performance baseline** | ✅ Measured | Benchmark executed on native Windows; cold/warm load, extraction, inference, end-to-end |
| **Rollback rehearsal (isolated)** | ✅ Verified | Unit-level isolated simulation **and** real API-process rehearsal both pass |

The following remain **out of scope** for this implementation and require separate operational validation:

| Area | Status | Owner |
|------|--------|-------|
| Container runtime reachability | `NOT TESTED — DOCKER EXCLUDED BY USER REQUIREMENT` | N/A |
| Monitoring/alerting external delivery (email/Slack/PagerDuty) | DESIGN ONLY / NOT IMPLEMENTED | Platform team |
| Owner authorization record | PENDING OWNER APPROVAL | Owner |
| Real deployment rollback rehearsal | NOT VERIFIED | Release manager |

---

## 1. Multi-Process Refresh Implementation

### Architecture
A file-based generation counter (`model_refresh.gen`) in the production model directory provides cross-process refresh coordination without external brokers.

**Mechanism:**
- Generation counter file (`model_refresh.gen`) in production model directory
- Atomic write via temporary file + `os.replace` (Windows atomic)
- Configurable poll interval (default 5s, configurable via `MALGUARD_REFRESH_GENERATION_FILE` / `MALGUARD_REFRESH_POLL_INTERVAL_SECONDS`)
- Thread-local caching (`last_check` / `seen_generation`) to avoid excessive I/O
- Bounded polling with forced-check support for deterministic tests
- Authenticated: only administrative lifecycle endpoints can increment

**Files Created/Modified:**
- `malguard/ml/model_refresh.py` — generation counter with atomic writes, polling, `GenerationCounter`
- `malguard/ml/inference.py` — `maybe_refresh_on_generation_change()` called before predictions
- `malguard/execution/executor.py` — `refresh_models()` increments generation counter and records the change

### Verification
- **Test file:** `tests/integration/test_win64_multi_process_refresh_windows.py`
- **Result:** 2 passed, 4 warnings in 5.38s — exit 0
  - Two independent processes observe same initial state
  - Process A refreshes → sees new state; Process B stale until it refreshes
  - Process B refreshes → sees new state
  - Rollback visible after both refresh
  - Restart reinitialises from persisted state
  - Win32/ELF/Universal unchanged throughout

```text
Tests: 2 passed, 4 warnings in 5.38s
```

---

## 2. Monitoring & Metrics Collection

### Implementation
**File:** `malguard/monitoring/metrics.py`

**Capabilities:**
- Thread-safe in-memory counters (`Counter`, `LabeledCounter`)
- Histograms with configurable buckets (`Histogram`)
- Global singleton `MetricsCollector` with labeled counters and histograms
- Structured log emission via `emit_metrics_log()`
- `get_metrics_snapshot()` for programmatic access; `reset_metrics()` for tests

**Failure safety:** every recording function is wrapped with the `_never_fatal` decorator, so a broken or exhausted counter can never break the operation it observes. Refresh failures are surfaced through the `model_failures.registry_refresh_failures` failure counter rather than raising into the lifecycle path.

**Metrics Collected:**
| Category | Metrics |
|----------|---------|
| Analysis requests | Total, by file type |
| Outcomes | Completed, failed, failed by kind |
| Durations | Analysis, feature extraction, model inference (histograms) |
| Model identity | Model name/version used |
| Prediction errors | Total, by type |
| Failures | Model load, registry refresh |
| Routing | Win64, Win32, ELF, Universal, DOTNET, UNKNOWN |
| Refresh | Generation changes, current generation |

**Integration Points:**
- `AnalysisExecutor._analyze()` records request, feature extraction duration, inference duration, model identity, routing, prediction error
- `AnalysisExecutor._failed_result()` records failure kind
- `AnalysisExecutor.refresh_models()` records generation change and registry refresh failure
- ML outcome handling records prediction error when `ml_outcome == "unavailable"`

**Process scope (deliberate design):**
The collector is an in-memory, process-local singleton. There is no broker, no external metrics backend, and no cross-process shared counter store. Multi-process deployments therefore have **one independent counter set per process**. This is the intended behaviour for the native deployment; a multi-worker deployment simply has more than one live snapshot.

### Verification
- Focused metrics tests: `tests/unit/test_monitoring/test_metrics.py` → **9 passed**, exit 0
- Focused drift tests: `tests/unit/test_monitoring/test_drift.py` → **8 passed**, exit 0
- Monitoring suite (`tests/unit/test_monitoring`): **17 passed**, exit 0

```text
tests/unit/test_monitoring: 17 passed (metrics 9 + drift 8), exit 0
```

- Metrics **process-scope proof**: `tests/integration/test_win64_metrics_process_scope.py` → **1 passed**, 2.46s, exit 0
- Evidence: three independent native Windows processes; each snapshot contains only its own recorded events; distinct PIDs; reset of one process leaves the other untouched; a fresh process begins at zero (nothing persisted/shared through an inherited object).

---

## 3. Drift Detection Framework

### Implementation
**File:** `malguard/monitoring/drift.py`

**Method:** Population Stability Index (PSI) with Gaussian approximation for continuous features.

**Capabilities:**
- Input feature drift: PSI on selected stable features (streaming Welford's algorithm)
- Prediction score drift: PSI on confidence distributions
- Configurable thresholds: warning (default 0.1), alert (default 0.2)
- Minimum sample size enforcement (default 100)
- Streaming statistics (Welford's online algorithm) — no raw vector persistence
- Reference distributions loaded from model sidecar `provenance.drift_reference`
- Separate tracking for input features and prediction confidence distributions

**Reference Distribution Format (in model sidecar):**
```json
{
  "provenance": {
    "drift_reference": {
      "features": {
        "feature_name": {"count": 1000, "mean": 0.5, "variance": 0.25},
        ...
      },
      "prediction_score": {"count": 1000, "mean": 0.3, "variance": 0.05}
    }
  }
}
```

**API:**
- `get_drift_detector(model_name, version, registry)` — Get/create detector
- `record_feature_observation(model, version, features)` — Record features
- `record_prediction_score(model, version, score)` — Record confidence
- `check_model_drift(model, version)` — Returns drift results
- `get_drift_status(model, version)` — Returns detector status

**Baseline status — live drift detection is DISABLED / INCONCLUSIVE for the shipped models:**

A scan of every shipped model sidecar in `models/` **and** `experiments/` (7 production sidecars + 84 experimental sidecars = **91 sidecars total**) found that **none** contains a `provenance.drift_reference` object.

Consequently:
- The drift framework loads its reference, finds none, and reports the detector as disabled/inconclusive.
- This is the honest outcome for the current production state: there is no legitimate training-derived reference distribution yet.
- No baseline was fabricated and no drift result was asserted without a reference.
- Live drift alerting therefore has no active baseline for Win64 (or any other) shipped model until a legitimate training-derived reference is produced and recorded.

### Verification
- Focused drift tests: `tests/unit/test_monitoring/test_drift.py` → **8 passed**, exit 0 (PSI math, streaming statistics, min-sample gating, disabled-baseline handling).

```text
tests/unit/test_monitoring/test_drift.py: 8 passed, exit 0
```

---

## 4. Target-Hardware Performance Baseline

### Benchmark Results
**Tool:** `tools/benchmarks/benchmark_win64_candidate.py`  
**Run ID:** `run-20261102T185632Z`  
**Hardware:** Windows 11 Pro 10.0.22631, Intel i7, 32GB RAM  
**Model:** Win64 v0.3.0 (artifact `8d9e49f03a5e3c8c457b92f8d4455c186a75271a06d6e6f2db5be892615ddafa`)

| Stage | Median | p95 | Notes |
|-------|--------|-----|-------|
| Model load | 37.68 ms | 38.24 ms | 5 runs |
| PE parse/validate (notepad.exe, 364KB) | 0.57 ms | 0.69 ms | 5 runs |
| PE parse/validate (kernel32.dll, 815 KB) | 2.84 ms | 2.90 ms | 5 runs |
| PE parse/validate (shell32.dll, 8.8 MB) | 18.46 ms | 18.82 ms | 5 runs |
| EMBER PE extraction (notepad.exe) | 132.7 ms | 133.4 ms | 5 runs |
| EMBER PE extraction (kernel32.dll) | 532.2 ms | 616.0 ms | 5 runs |
| EMBER PE extraction (shell32.dll, 8.8 MB) | 3796 ms | 3844 ms | 5 runs |
| Model inference (batch 1) | 0.88 ms | 1.08 ms | 200 reps |
| Model inference (batch 8) | 7.24 ms | 7.63 ms | 200 reps |
| Model inference (batch 32) | 4.11 ms | 4.52 ms | 200 reps |
| Model inference (batch 128) | 11.06 ms | 12.35 ms | 200 reps |
| End-to-end (notepad.exe) | 247.9 ms | 295.5 ms | Analyzer + engine |
| End-to-end (kernel32.dll) | 895.3 ms | 898.9 ms | Analyzer + engine |
| End-to-end (shell32.dll, 8.8 MB) | 5717.5 ms | 5826.9 ms | Analyzer + engine |

**Memory:**
- Model load: RSS delta -147 KB; tracemalloc peak 14.3 MB
- Extraction (shell32.dll): RSS delta -95 MB; tracemalloc peak 150 MB

**Report Location:** `docs/reports/win64_operational_readiness/run-20261102T185632Z/benchmark.md`

> **Note:** Local single-process measurement; not an API throughput result. Fixtures are benign local system binaries.

---

## 5. Rollback Rehearsal (Isolated)

### Procedure Verified
1. **Activate** Win64 v0.3.0 in isolated registry → `is_active: true`
2. **Verify** active via inspection API and prediction
3. **Rollback** via `deactivate-subtype {"subtype": "win64"}` → `is_active: false`
4. **Verify** Win64 blocked, Win32/ELF/Universal unchanged
5. **Restore** Win64 v0.3.0 in rehearsal registry → active again

### Test Coverage — two layers
1. Unit-level isolated simulation: `tests/integration/test_win64_rollback_simulation_isolated.py` (3 tests) — registry-level activation/rollback/restore with the production candidate copied into a temporary deployment.
2. Real API-process rehearsal: `tests/integration/test_win64_rollback_rehearsal_api.py::test_win64_rollback_rehearsal_through_real_api_process` — **1 passed, 16.33s, exit 0**.

The API-process rehearsal starts a real Uvicorn child (`python -m malguard.api.server_entry`) pointed only at a temporary deployment, drives the full HTTP surface (first-run setup → login → CSRF → `activate-exact` → `deactivate-subtype` → `refresh`, plus a real Win64 PE upload through `POST /api/v1/analyze/upload`), and proves:

- inactive → `activate-exact` with the full reviewed identity → `is_active: true`
- real Win64 verdict produced while active (`verdict` ∈ {benign, malicious}, `ml_prediction`/`ml_confidence` present, `ml_error is None`)
- `deactivate-subtype {"subtype": "win64"}` → `is_active: false`, generation advanced
- same upload after rollback → `verdict == "inconclusive"`, `is_malicious is None`, `model_name/model_version/ml_prediction/ml_confidence` all absent, `ml_error` present and mentions `withheld`, the model identity and `is_active=false`
- unrelated Win32/ELF/Universal sidecars stayed `is_active: true` and byte-unchanged
- re-activation → real verdict again → final deactivate → temporary sidecar equals the original parsed document

### Isolation failure — root cause and resolution
The previously observed failure of `tests/integration/test_win64_in_process_integration.py::TestResponseSerializationHonesty::test_win64_response_no_fabricated_verdict` was traced to a **test-isolation defect**, not to production behaviour: the `isolated_inactive_win64_app` fixture patched the experimental engine registry and the production registry in place, but the live `InferenceService` still held a cached `_pe_models` index built from the **production** registry. After the patch, the first inference therefore still resolved the cached (active) Win64 model, so the response-honesty assertions ran against the wrong deployment state.

**Resolution:** the fixture now calls `inference_service.refresh()` after patching the registries, which invalidates the cached `_pe_models` index. Only a changed (or underivable) model root rebuilds the engine; an injected experimental engine whose `registry.model_dir` matches the derived experimental root keeps working while its cache is cleared in place.

**Final state:** the full in-process suite now passes — `tests/integration/test_win64_in_process_integration.py` → **31 passed**, exit 0 — including the previously failing fabricated-verdict honesty test.

> **Note:** Real production rollback rehearsal requires separate explicit owner authorization and is NOT performed here.

---

## 6. Rollback Procedure (Documented)

**File:** `docs/operations/WIN64_ROLLBACK_RUNBOOK.md`

**Procedure:**
1. **Decision** — Owner authorizes rollback
2. **Execute** — `POST /api/v1/models/deactivate-subtype {"subtype": "win64"}` (admin)
3. **Verify** — All API processes refresh or restart
4. **Validate** — Win64 blocked, Win32/ELF/Universal unchanged
5. **Communicate** — Stakeholders notified

> **Policy:** No automatic rollback. Manual admin action required. Single-command rollback via `deactivate-subtype` is atomic for the subtype.

---

## 7. Updated Documentation

### Created/Updated Files
| File | Purpose |
|------|----------|
| `docs/operations/WIN64_MULTI_PROCESS_REFRESH.md` | Refresh policies A & B |
| `docs/operations/WIN64_NATIVE_WINDOWS_DEPLOYMENT.md` | Native deployment guide |
| `docs/operations/WIN64_MONITORING_AND_DRIFT_PLAN.md` | Monitoring & drift design |
| `docs/operations/WIN64_OPERATIONAL_ACCEPTANCE_CHECKLIST.md` | Updated with AC-65..AC-73 |
| `docs/reports/WIN64_OPERATIONAL_READINESS_IMPLEMENTATION.md` | This report |
| `docs/reports/WIN64_HTTP_PRODUCTION_INTEGRATION_VERIFICATION.md` | HTTP integration evidence |
| `docs/reports/WIN64_NATIVE_WINDOWS_DEPLOYMENT_VALIDATION.md` | Native validation evidence |
| `docs/reports/WIN64_TARGET_HARDWARE_PERFORMANCE_BASELINE.md` | Performance baseline |

### Configuration (`.env.example`)
```bash
# Cross-process model refresh
MALGUARD_REFRESH_GENERATION_FILE=
MALGUARD_REFRESH_POLL_INTERVAL_SECONDS=5.0
```

---

## 8. Test Results Summary

### Per-file regression counts (native Windows)

| Test file | Result | Exit |
|-----------|--------|------|
| `tests/integration/test_win64_deployment_discovery_api.py` | 15 passed | 0 |
| `tests/integration/test_win64_lifecycle_refresh.py` | 4 passed | 0 |
| `tests/integration/test_win64_multi_process_refresh_windows.py` | 2 passed | 0 |
| `tests/integration/test_win64_native_api_lifecycle.py` | 10 passed | 0 |
| `tests/integration/test_win64_native_readonly_source.py` | 5 passed | 0 |
| `tests/unit/test_ml/test_elf_candidate.py` | 9 passed | 0 |
| `tests/unit/test_ml/test_registry_lifecycle_identity.py` | 18 passed | 0 |
| `tests/unit/test_ml/test_registry_subtype_deactivation.py` | 10 passed | 0 |
| `tests/unit/test_ml/test_strict_activation_boolean.py` | 71 passed | 0 |
| `tests/unit/test_ml/test_windows_model_path_resolution.py` | 10 passed, 1 skipped | 0 |
| `tests/integration/test_win64_active_prediction_isolated.py` | 16 passed | 0 |
| `tests/integration/test_win64_in_process_integration.py` | 31 passed | 0 |

**12-file Win64 regression set:** `201 passed, 1 skipped, 242 warnings in 55.50s` — exit 0 (202 collected).

### Focused verification suites

| Suite | Result | Exit |
|-------|--------|------|
| `tests/unit/test_monitoring/test_metrics.py` | 9 passed | 0 |
| `tests/unit/test_monitoring/test_drift.py` | 8 passed | 0 |
| `tests/unit/test_monitoring` | 17 passed | 0 |
| `tests/integration/test_win64_metrics_process_scope.py` | 1 passed (2.46s) | 0 |
| `tests/integration/test_win64_rollback_rehearsal_api.py` | 1 passed (16.33s) | 0 |

### Final status
All reported counts above were taken from real pytest output on the native Windows validation host via:

```bash
D:\MalGuard\.venv\Scripts\python.exe -m pytest <path> -q -p no:cacheprovider
```

**No known-issue entry remains:** the previously flagged
`tests/integration/test_win64_in_process_integration.py::TestResponseSerializationHonesty::test_win64_response_no_fabricated_verdict`
failure was a stale characterisation from before the isolation fix; it now passes as part of the 31/31 in-process suite.

---

## 9. Remaining Limitations (Explicitly Not Resolved)

| Limitation | Status | Mitigation |
|------------|--------|------------|
| Container runtime reachability | `NOT TESTED — DOCKER EXCLUDED BY USER REQUIREMENT` | Not a blocker for native Windows |
| External alerting delivery | DESIGN ONLY / NOT IMPLEMENTED | Structured operational warnings only |
| Owner authorization | PENDING OWNER APPROVAL | Checklist item AC-39 |
| Target-hardware performance | BASELINE ONLY | No approved thresholds |
| Real rollback rehearsal | NOT VERIFIED | Requires owner authorization |
| Drift baseline | DISABLED / INCONCLUSIVE | No shipped sidecar carries `provenance.drift_reference`; live drift detection unavailable until a legitimate training-derived reference exists |

---

## 10. Final Declaration

**WIN64 v0.3.0 — OPERATIONAL READINESS IMPROVEMENTS COMPLETED**

The following operational capabilities have been **implemented and tested** on native Windows:

- ✅ Multi-process refresh with file-based generation counter
- ✅ Monitoring & metrics collection (counters, histograms, structured logs, process scope, failure-safe)
- ✅ Drift detection framework (PSI-based, streaming statistics) — live baseline pending a legitimate training-derived reference
- ✅ Target-hardware performance baseline measured
- ✅ Rollback procedure documented and rehearsed in isolation (unit + real API process)
- ✅ Monitoring & drift detection plan documented
- ✅ Native Windows deployment procedure documented

**Residual limitations** are explicitly documented and tracked. They do not block the native Windows deployment mechanism.

> **Docker was not installed, invoked, or tested.** Native Windows execution was the selected validation target.

---

## 11. Artifacts

| Artifact | Location |
|----------|----------|
| Implementation report | `docs/reports/WIN64_OPERATIONAL_READINESS_IMPLEMENTATION.md` |
| HTTP integration verification | `docs/reports/WIN64_HTTP_PRODUCTION_INTEGRATION_VERIFICATION.md` |
| Native Windows validation | `docs/reports/WIN64_NATIVE_WINDOWS_DEPLOYMENT_VALIDATION.md` |
| Performance baseline | `docs/reports/WIN64_TARGET_HARDWARE_PERFORMANCE_BASELINE.md` |
| Multi-process refresh doc | `docs/operations/WIN64_MULTI_PROCESS_REFRESH.md` |
| Native deployment guide | `docs/operations/WIN64_NATIVE_WINDOWS_DEPLOYMENT.md` |
| Monitoring & drift plan | `docs/operations/WIN64_MONITORING_AND_DRIFT_PLAN.md` |
| Acceptance checklist | `docs/operations/WIN64_OPERATIONAL_ACCEPTANCE_CHECKLIST.md` |
| Performance baseline report | `docs/reports/win64_operational_readiness/run-20261102T185632Z/benchmark.md` |

---

## 12. Final Git Status

```
HEAD: df384b33bd5f9a435d470c6fb6cab9f9598905ac (main)
Modified tracked files: 19
New untracked files: 116+
No commits, no pushes, no cleaning — all prior work preserved.
```

---

## 12.1 Final Production Confirmation (re-confirmed after report update)

**Model artifact SHA-256:** `8d9e49f03a5e3c8c457b92f8d4455c186a75271a06d6e6f2db5be892615ddafa`

**Production sidecar:** `models/win64_candidate_v0.3.0.json` — SHA-256 `5790f0804e8ac1cd5f89cf3b082b1300089050454b5fe5f56c071d6f7ca4f282`, `is_active: true`

**Experimental source copy:** `experiments/win64_candidate_v0.3.0.json` — SHA-256 `66585be05a73548bd6d32d064d0b38d2feb3f1699e8e29ec2a637a2df6a2630f`, `is_active: false` (byte-identical artifact to production)

**Runtime-declared identity (production Win64 v0.3.0):** analyzer `win64`, subtypes `["win64"]`, 2,568 features, contract `362aac2dd40866ec`, schema id `b3c53a162dfdaeb7`, provenance feature-schema SHA-256 `f5ca8b049fce626f5229b00f75a8ab5f22d58355ae8fbfc761bfefe38ac42a81`, threshold `0.468`.

**Unchanged active siblings:**

| Model | Sidecar SHA-256 | Artifact SHA-256 | Active |
|-------|-----------------|------------------|--------|
| `win32_candidate_v0.3.0` | `64734ca09ee47bf44385f6d35f0bc6044281d33a1e53adbea398be7524f9fa5a` | `2b7faaf7e906d0d998230bfe006fd1d17f9edafb549499e87862502aa6f82292` | true |
| `ember_elf_candidate_v0.2.0` | `0f002a13757aa2ba79ef80d760d08e5bed4dbb71bebd97ecaaa535cd962322cd` | `a6005b2f5d9ea0b70271d96bbe5c46e933ce931e73eb7b308aa1c9ebf4ebe546` | true |
| `xgboost_v1.0` (universal) | `e640fc070cbd6c1ca2021fbf93a4070e18b38a0c825f632e8895f889ee846023` | `a763c06f3bc03798d6916c335422baa17e650c7a3889a110cf706e7fc58c7ab8` | true |

**Final confirmation sweep (2026-11-03):** branch `main`, HEAD `df384b33bd5f9a435d470c6fb6cab9f9598905ac`, no commits/pushes made; production hashes, activation flags, experimental state and active siblings all unchanged by the validation work.

---

**WIN64 v0.3.0 — OPERATIONAL READINESS IMPROVEMENTS COMPLETED** ✅
