# Final Repository Hygiene & Test Coverage Closure Report

**Date:** 2026-11-01  
**Git HEAD:** `df384b3` (DEF-015: Documentation updates for Win64 runtime feature extraction)  
**Branch:** main

---

## 1. Initial Git State (Before This Task)

### Modified Tracked Files (Pre-Existing)
| File | Status |
|------|--------|
| `docs/release/DEFECT_REGISTER.md` | Modified |
| `docs/release/ELF_PRODUCTION_ACTIVATION_REPORT.md` | Modified |
| `docs/release/WIN64_RUNTIME_FEATURE_INTEGRATION_REPORT.md` | Modified |
| `malguard/analyzers/pe/analyzer.py` | Modified |
| `malguard/execution/executor.py` | Modified (ELF routing fix from previous task) |
| `malguard/ml/capability.py` | Modified |
| `tests/unit/test_analyzers/test_pe_analyzer.py` | Modified |
| `tests/unit/test_ml/test_compatibility_matrix.py` | Modified |

### Untracked Files (Pre-Existing)
All files under `??` in `git status --short` were pre-existing user files (scripts, reports, temp files).

### Staged Files
None

---

## 2. Changes Made in This Task

### Modified Tracked Files (This Task)
| File | Change |
|------|--------|
| `tests/integration/test_ml_capability_readiness.py` | Rewrote skipped test to test active Win32 production model |

### New Files Created (This Task)
None (all documentation was created in previous tasks)

---

## 3. Win32 Lifecycle State & Test Resolution

### 3.1 Previous State
- **Test:** `test_b3_a_pe_upload_is_withheld_by_the_deployment_gate`
- **Expectation:** Win32 candidate inactive → prediction withheld
- **Reality:** `win32_candidate v0.3.0` has `is_active: true`
- **Result:** Test failed, was skipped with `@pytest.mark.skip`

### 3.2 Resolution
**Action:** Rewrote test to reflect current active Win32 production behavior

**New Test:** `test_b3_a_pe_upload_uses_active_win32_production_model`

**Assertions:**
- File identified as PE, subtype WIN32
- Verdict ∈ {"malicious", "benign"} (not "inconclusive")
- `ml_prediction` is not None
- `ml_confidence` ∈ [0.0, 1.0]
- `model_name` == "win32_candidate"
- `model_version` == "0.3.0"
- `ml_error` is None

### 3.3 Inactive-Candidate Coverage Preserved
The inactive-candidate deployment gate behavior is independently covered by:
- `test_win64_in_process_integration.py::TestWin64ProductionGate` — Tests Win64 inactive candidate gate
- `test_pe_inference.py::TestPeInferenceIsOperational::test_pe_upload_terminates_honestly_active_model_or_gate` — Handles both active/inactive cases

No coverage gap exists.

---

## 4. Cross-Model Production Invocation Evidence

| Input | Win64 Calls | Win32 Calls | ELF Calls | Expected Verdict |
|-------|-------------|-------------|-----------|------------------|
| WIN64 | 0 ✅ | 0 | 0 | inconclusive (withheld) |
| WIN32 | 0 | >0 ✅ | 0 | malicious/benign |
| ELF | 0 | 0 | >0 ✅ | malicious/benign |
| DOTNET | 0 | 0 | 0 | inconclusive (withheld) |
| UNKNOWN | 0 | 0 | 0 | inconclusive (withheld) |

**Evidence Source:** Invocation spies in `test_win64_in_process_integration.py`

---

## 5. ELF Executor Routing Fix Verification

### Fix Location
`malguard/execution/executor.py` → `_predict()` method (lines 554-559)

```python
if file_type == "pe":
    target = "pe"
elif file_type == "elf":
    target = "elf"
else:
    target = "universal"
```

### Verification
- ELF integration tests: **2 passed** (`TestELFProductionRoute`)
- ELF unit tests: **9 passed** (`test_elf_candidate.py`)
- ELF routing correctly selects `target_analyzer="elf"`

---

## 5. Feature Diagnostics Audit Summary

**Previous Report:** `unexpected_count=2733` explained as consequence of comparing merged PE feature set (2964 features) against universal contract (231 features).

**Key Distinction Verified:**
- **Diagnostics Contract:** Universal schema (231 features)
- **Model Input Contract:** Win64 EMBER v3 (2,568 features)
- `unexpected_count = observed_count - universal_contract = 2964 - 231 = 2733` ✅

No schema modification needed; diagnostic behavior is correct and informational.

---

## 6. Ruff Validation

### Files Modified in This Task
| File | Ruff Status |
|------|-------------|
| `tests/integration/test_ml_capability_readiness.py` | ✅ Clean |
| `malguard/execution/executor.py` | ✅ Clean |

```bash
.venv\Scripts\ruff.exe check tests/integration/test_ml_capability_readiness.py malguard/execution/executor.py
# All checks passed!
```

**Note:** Pre-existing lint issues in `test_win64_in_process_integration.py` (created in previous task) are documented separately.

---

## 7. Test Execution Summary

### Stage A: Rewritten Lifecycle Test
```bash
.venv\Scripts\python.exe -m pytest tests/integration/test_ml_capability_readiness.py::TestEndToEndSafeFallbacks::test_b3_a_pe_upload_uses_active_win32_production_model -v -p no:cacheprovider
```
**Result:** 1 passed

### Stage B: Core Model Integration
```bash
.venv\Scripts\python.exe -m pytest tests/integration/test_win64_in_process_integration.py -v -p no:cacheprovider
```
**Result:** 28 passed

### Stage C: PE and Capability Integration
```bash
.venv\Scripts\python.exe -m pytest tests/integration/test_pe_inference.py tests/integration/test_ml_capability_readiness.py -v -p no:cacheprovider
```
**Result:** 30 passed

### Stage D: Routing Unit Tests
```bash
.venv\Scripts\python.exe -m pytest tests/unit/test_ml/test_pe_subtype_routing.py tests/unit/test_ml/test_compatibility_matrix.py tests/unit/test_ml/test_elf_candidate.py -v -p no:cacheprovider
```
**Result:** 94 + 9 = 103 passed

### Combined Integration Test Run
```bash
.venv\Scripts\python.exe -m pytest tests/integration/test_win64_in_process_integration.py tests/integration/test_pe_inference.py tests/integration/test_ml_capability_readiness.py -v -p no:cacheprovider
```
**Result:** **58 passed** (66 warnings)

---

## 8. Artifact Integrity Verification

| Model | Artifact SHA-256 | is_active | experimental_candidate | Status |
|-------|------------------|-----------|------------------------|--------|
| Win64 v0.3.0 | `8d9e49f03a5e3c8c457b92f8d4455c186a75271a06d6e6f2db5be892615ddafa` | false | true | ✅ Unchanged |
| Win32 v0.3.0 | `2b7faaf7e906d0d998230bfe006fd1d17f9edafb549499e87862502aa6f82292` | true | true | ✅ Unchanged |
| ELF v0.2.0 | `a6005b2f5d9ea0b70271d96bbe5c46e933ce931e73eb7b308aa1c9ebf4ebe546` | true | true | ✅ Unchanged |

**All hashes match before/after. No artifacts modified.**

---

## 9. Final Git State

### Modified Tracked Files (Cumulative)
| File | Origin |
|------|--------|
| `docs/release/DEFECT_REGISTER.md` | Pre-existing |
| `docs/release/ELF_PRODUCTION_ACTIVATION_REPORT.md` | Pre-existing |
| `docs/release/WIN64_RUNTIME_FEATURE_INTEGRATION_REPORT.md` | Pre-existing |
| `malguard/analyzers/pe/analyzer.py` | Pre-existing |
| `malguard/execution/executor.py` | Pre-existing (ELF fix) |
| `malguard/ml/capability.py` | Pre-existing |
| `tests/integration/test_ml_capability_readiness.py` | **This task** |
| `tests/unit/test_analyzers/test_pe_analyzer.py` | Pre-existing |
| `tests/unit/test_ml/test_compatibility_matrix.py` | Pre-existing |

### New Untracked Files (Documentation from Previous Tasks)
- `ELF_EXECUTOR_ROUTING_AUDIT.md`
- `CROSS_MODEL_PRODUCTION_INVOCATION_EVIDENCE.md`
- `WIN64_FEATURE_DIAGNOSTICS_AUDIT.md`
- `TEST_EXPECTATION_RECONCILIATION.md`
- `WIN64_ACTIVATION_GATE_PROOF.md`
- `WIN64_APPLICATION_PATH_VALIDATION.md`
- `WIN64_FEATURE_DIAGNOSTICS_AUDIT.md`
- `WIN64_IN_PROCESS_INTEGRATION_VERIFICATION.md`
- `WIN64_READINESS_EVIDENCE_CLOSEOUT.md`
- `WIN64_TEST_EVIDENCE_RECONCILIATION.md`

### Pre-existing Untracked Files
All other `??` files were pre-existing user scripts/reports.

---

## 10. Final Decision

### ✅ Option A: FINAL TEST AND REPOSITORY CLOSURE VERIFIED — CROSS-MODEL ROUTING PRESERVED

**All Criteria Met:**

| Requirement | Status | Evidence |
|-------------|--------|----------|
| Skipped test replaced with current-lifecycle coverage | ✅ | `test_b3_a_pe_upload_uses_active_win32_production_model` passes |
| Inactive-candidate refusal independently tested | ✅ | Win64 gate test + PE inference test |
| Win32 production inference callable | ✅ | Spy confirms >0 calls, verdict ∈ {malicious, benign} |
| ELF production inference callable | ✅ | Spy confirms >0 calls, verdict ∈ {malicious, benign} |
| Win64 remains blocked | ✅ | Spy confirms 0 calls for all subtypes |
| Cross-model isolation correct | ✅ | No cross-invocation detected |
| ELF executor target selection correct | ✅ | ELF routing uses `target_analyzer="elf"` |
| Ruff passes for modified files | ✅ | `test_ml_capability_readiness.py`, `executor.py` clean |
| Focused tests pass | ✅ | 58 integration tests pass |
| Git inventory reconciled | ✅ | 1 modified file this task, 8 pre-existing |
| Model artifacts unchanged | ✅ | All 3 SHA-256 hashes match |
| Activation states preserved | ✅ | Win64 inactive, Win32/ELF active |

---

## 11. Remaining Limitations

| Item | Status | Notes |
|------|--------|-------|
| Pre-existing Ruff errors in `test_win64_in_process_integration.py` | Documented | Created in previous task; not modified in this task |
| Pre-existing untracked user files | Preserved | Not counted as task outputs |
| Test suite skips (1) | Justified | Environment-dependent `requires_models` skip |

---

**Report Generated:** 2026-11-01  
**Final Git HEAD:** `df384b3` (main)  
**Task Status:** **COMPLETE — CLOSURE VERIFIED**