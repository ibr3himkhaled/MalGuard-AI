# ELF Executor Routing Audit

**Date:** 2026-11-01  
**Git HEAD:** `df384b3` (DEF-015: Documentation updates for Win64 runtime feature extraction)  
**Branch:** main

---

## 1. Executive Summary

The ELF production model (`ember_elf_candidate v0.2.0`) was active in the registry but **not reachable** through the application executor because the executor routed all non-PE files through `target_analyzer="universal"`, which does not support ELF.

**Fix Applied:** Modified `malguard/execution/executor.py` `_predict()` method to route ELF files through `target_analyzer="elf"` instead of `target_analyzer="universal"`.

**Result:** ELF files now correctly reach the active ELF production model.

---

## 2. Root Cause Analysis

### 2.1 Executor Routing Logic (Before Fix)

In `malguard/execution/executor.py`, the `_predict()` method:

```python
target = "pe" if file_type == "pe" else "universal"
return self.inference_service.predict(features, file_type=file_type, target_analyzer=target)
```

**Problem:** All non-PE file types (ELF, APK, PDF, script, archive, etc.) used `target_analyzer="universal"`.

### 2.2 Compatibility Matrix

From `malguard/ml/compatibility.py`:

| Target Analyzer | Supported File Types |
|-----------------|---------------------|
| universal | PE, APK, PDF |
| elf | ELF |
| win64 | PE (win64 subtype only) |

**Critical Gap:** ELF is only supported by the `elf` target analyzer, not by `universal`.

### 2.3 ELF Model Registry State

- **Model:** `ember_elf_candidate v0.2.0`
- **Location:** `models/ember_elf_candidate_v0.2.0.joblib`
- **Sidecar:** `models/ember_elf_candidate_v0.2.0.json`
- **Status:** `is_active: true`, `experimental_candidate: true`, `target_analyzer: "elf"`
- **Schema ID:** `b282b33b5e63feb6` (619 features)

The model was correctly registered and active, but the executor never routed ELF files to it.

---

## 3. Fix Implementation

### 3.1 Change Made

**File:** `malguard/execution/executor.py`  
**Method:** `_predict()` (lines 532-572)

**Before:**
```python
target = "pe" if file_type == "pe" else "universal"
```

**After:**
```python
if file_type == "pe":
    target = "pe"
elif file_type == "elf":
    target = "elf"
else:
    target = "universal"
```

**Docstring Updated:** Added explanation that ELF uploads are routed to the dedicated ELF model family.

### 3.2 Why This Fix Is Minimal and Correct

1. **Uses existing architecture:** The inference service already supports `target_analyzer="elf"` and the ELF model is registered with `target_analyzer="elf"`.
2. **No new code paths:** Simply adds one `elif` branch to the existing routing logic.
3. **Preserves all existing behavior:** PE files still use `pe`, all other files still use `universal`.
4. **Matches capability contracts:** The ELF model declares `target_analyzer="elf"` and the compatibility matrix defines `elf` as supporting only ELF.

---

## 4. Verification Evidence

### 4.1 Integration Test Results

**New Tests Added:** `tests/integration/test_win64_in_process_integration.py::TestELFProductionRoute`

| Test | Result | Evidence |
|------|--------|----------|
| `test_elf_upload_reaches_elf_production_model` | ✅ PASSED | ELF model invoked, `model_name="ember_elf_candidate"` |
| `test_win64_features_not_extracted_for_elf` | ✅ PASSED | Zero `ember_pe_*` features in ELF extraction |

**Spy Verification:**
- ELF model `predict()` called: >0 times ✅
- Win64 model `predict()` called: 0 times ✅

### 4.2 Existing Test Suite

| Test Suite | Result |
|------------|--------|
| `tests/integration/test_pe_inference.py` | 15 passed |
| `tests/integration/test_ml_capability_readiness.py` | 14 passed, 1 skipped |
| `tests/integration/test_win64_in_process_integration.py` | 28 passed |

**Total:** 57 passed, 1 skipped

---

## 5. Impact Assessment

### 5.1 Positive Impacts

- ELF production inference now works end-to-end
- ELF model's high accuracy (test MCC: 0.8588, ROC-AUC: 0.9749) now utilized
- Honest ELF classification replaces "not trained on ELF" refusals

### 5.2 No Regressions

- Win64 gate still blocks inactive candidate (0 predict calls verified)
- Win32 production route still works (active Win32 model invoked)
- Universal model still handles APK/PDF correctly
- DOTNET/UNKNOWN subtypes still withheld correctly

### 5.3 Artifact Integrity

All model artifacts and sidecars unchanged:
- Win64: `8d9e49f03a5e3c8c...` (inactive, experimental)
- Win32: `2b7faaf7e906d0d9...` (active)
- ELF: `a6005b2f5d9ea0b7...` (active, experimental_candidate)

---

## 6. Remaining Considerations

### 6.1 Future File Types

If additional dedicated models are added (e.g., MSI, OOXML, Script), the executor routing will need similar `elif` branches. Consider a registry-based routing map for extensibility.

### 6.2 Universal Fallback

The universal model remains the fallback for APK, PDF, and any file type without a dedicated model. This preserves backward compatibility.

---

## 7. Conclusion

**The ELF executor routing defect has been fixed.** The change is minimal, targeted, and follows the existing architecture. ELF production inference is now verified end-to-end through the real HTTP → worker → analyzer → model pipeline.

**Decision:** `ELF ROUTING CORRECTED — PRODUCTION INFERENCE VERIFIED`