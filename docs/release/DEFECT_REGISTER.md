# Defect Register - MalGuard AI Release Readiness

**Last Updated:** 2026-10-31  
**Status:** Active - P0 fixes in progress

---

## P0 - Submission Blockers (Fix Immediately)

### DEF-001: Dynamic/Hybrid Analysis Modes Claimed But Not Implemented
| Field | Value |
|-------|-------|
| **Severity** | Critical |
| **Component** | Dashboard UI / API Routes / Worker |
| **File(s)** | `malguard/dashboard/templates/upload.html`, `malguard/dashboard/static/js/*`, `malguard/api/routes/analyze.py`, `malguard/execution/worker.py` |
| **Reproduction** | 1. Open dashboard upload page<br>2. See "Auto (detect from file)" mode option<br>3. Upload any file<br>4. Observe only static analysis runs - no dynamic execution |
| **Actual Behavior** | UI presents "Auto" mode implying dynamic/hybrid capability; only static analysis executes |
| **Expected Behavior** | Either implement dynamic analysis OR remove/hide unsupported mode options with honest messaging |
| **Root Cause** | UI mode selection code exists in upload.html (lines 48-58) but no backend support for analysis_mode parameter |
| **Recommended Fix** | **Option A (Honest):** Remove mode selection UI, add badge "Static Analysis Only" <br> **Option B (Minimal):** Accept analysis_mode parameter but return 501 for dynamic/hybrid with clear message |
| **Effort** | 2-4 hours (Option A) |
| **Blocks Submission** | Yes - Academic defense will ask about dynamic analysis |
| **Verification** | Upload file → verify no dynamic execution claims in results |
| **Status** | **FIXED** - Commit pending |

---

### DEF-002: APK/PDF ML Models Not Active for Their File Types
| Field | Value |
|-------|-------|
| **Severity** | Critical |
| **Component** | Model Registry / Inference Service |
| **File(s)** | `models/`, `malguard/ml/registry/model_registry.py` |
| **Reproduction** | 1. Upload APK file<br>2. Upload PDF file<br>3. Observe ML prediction is None with error "model 'universal' was not trained on 'apk/pdf' files" |
| **Actual Behavior** | Universal XGBoost v1.0 is active but only produces PE predictions; APK/PDF get no ML score |
| **Expected Behavior** | Active models for APK and PDF file types with ML predictions |
| **Root Cause** | Universal model trained on pooled 6-format data but capability routing only validates PE subtypes; APK/PDF models never registered/activated |
| **Recommended Fix** | Register and activate APK and PDF models from experiments, or document limitation honestly |
| **Effort** | 4-6 hours |
| **Blocks Submission** | Yes - Claims of multi-format support are inaccurate |
| **Verification** | Upload APK/PDF → verify ML prediction exists |
| **Status** | OPEN |

---

## P1 - Important (Fix After P0)

### DEF-003: Win64 PE Model Inactive
| Field | Value |
|-------|-------|
| **Severity** | High |
| **Component** | Model Registry |
| **File(s)** | `experiments/win64_candidate_v0.2.0.*`, `models/` |
| **Reproduction** | Upload Win64 PE (t64.exe) → ML withheld with "experimental candidate explicitly inactive" |
| **Actual Behavior** | Win64 uploads get no ML prediction |
| **Expected Behavior** | Win64 PE model active for Win64 uploads |
| **Root Cause** | win64_candidate v0.2.0 in experiments/, not registered in production models/ |
| **Recommended Fix** | Copy to models/, register, activate for win64 subtype |
| **Effort** | 2 hours |
| **Blocks Submission** | No - Can document as known limitation |
| **Verification** | Upload Win64 PE → verify ML prediction |
| **Status** | OPEN |

---

### DEF-004: DotNet PE Model Inactive
| Field | Value |
|-------|-------|
| **Severity** | High |
| **Component** | Model Registry |
| **File(s)** | `experiments/dotnet_candidate_v0.1.0.*`, `models/` |
| **Reproduction** | Upload .NET PE → ML withheld |
| **Actual Behavior** | DotNet uploads get no ML prediction |
| **Expected Behavior** | DotNet PE model active |
| **Recommended Fix** | Copy to models/, register, activate for dotnet subtype |
| **Effort** | 2 hours |
| **Blocks Submission** | No |
| **Verification** | Upload .NET PE → verify ML prediction |
| **Status** | OPEN |

---

### DEF-005: ELF Model Inactive
| Field | Value |
|-------|-------|
| **Severity** | Medium |
| **Component** | Model Registry |
| **File(s)** | `experiments/elf_malware_candidate_v0.1.0.*`, `models/` |
| **Reproduction** | Upload ELF binary → ML withheld |
| **Recommended Fix** | Copy to models/, register, activate for elf subtype |
| **Effort** | 2 hours |
| **Blocks Submission** | No - ELF is niche for graduation demo |
| **Status** | OPEN |

---

## P2 - Improvements (Nice to Have)

### DEF-006: Dashboard Mode Selection UI Should Match Reality
| Field | Value |
|-------|-------|
| **Severity** | Low |
| **Component** | Dashboard Template |
| **File(s)** | `malguard/dashboard/templates/upload.html` lines 48-58 |
| **Actual** | Shows "Auto (detect from file)" button implying mode selection |
| **Expected** | Honest label: "Static Analysis" with badge |
| **Effort** | 1 hour |
| **Status** | **FIXED** - Commit pending |

---

### DEF-007: Analysis Mode Parameter Not Accepted by API
| Field | Value |
|-------|-------|
| **Severity** | Low |
| **Component** | API Routes |
| **File(s)** | `malguard/api/routes/analyze.py`, `malguard/api/schemas/__init__.py` |
| **Actual** | No `analysis_mode` parameter accepted |
| **Expected** | Either accept and validate, or remove from UI |
| **Effort** | 1 hour |
| **Status** | OPEN |

---

## Fixed / Verified Working

### FIXED: Win32 PE Model Active
- **Commit:** `741fb6c` + local fixes
- **Verification:** Upload t32.exe (Win32 PE) → ML prediction: benign (confidence 0.0027)
- **Model:** win32_candidate v0.3.0 active in models/

### FIXED: Model Registry Loading Payload Dict
- **File:** `malguard/ml/registry/model_registry.py` line 479
- **Issue:** `joblib.load()` returned training payload dict, not estimator
- **Fix:** Extract `estimator` key from payload dict

### VERIFIED: Core Pipeline Working
- ✅ Application startup
- ✅ Authentication (login, CSRF, sessions)
- ✅ File upload with type detection
- ✅ Static analysis (PE, script, archive, etc.)
- ✅ Feature extraction with provenance
- ✅ ML inference for Win32 PE
- ✅ Risk scoring
- ✅ History persistence
- ✅ Dashboard loading

---

## Capability Matrix (Actual Implementation)

| File Type | Static Analyzer | ML Model Active | ML Prediction | Dynamic Analysis |
|-----------|----------------|-----------------|---------------|------------------|
| PE (Win32) | ✅ | ✅ win32_candidate v0.3.0 | ✅ | ❌ Not implemented |
| PE (Win64) | ✅ | ❌ | ❌ | ❌ |
| PE (DotNet) | ✅ | ❌ | ❌ | ❌ |
| PE (Unknown) | ✅ | ❌ | ❌ | ❌ |
| APK | ✅ | ❌ | ❌ | ❌ |
| PDF | ✅ | ❌ | ❌ | ❌ |
| Script | ✅ | N/A | N/A | ❌ |
| Archive | ✅ | N/A | N/A | ❌ |
| OOXML | ✅ | N/A | N/A | ❌ |
| Legacy Office | ✅ | N/A | N/A | ❌ |
| ODF | ✅ | N/A | N/A | ❌ |
| ELF | ✅ | ❌ | ❌ | ❌ |
| MSI | ✅ | N/A | N/A | ❌ |

---

## Honest Limitations for Academic Defense

1. **Static Analysis Only** - No sandbox, no execution, no behavioral monitoring
2. **ML Models Active:** Universal (PE only), Win32 PE only
3. **APK/PDF/ELF/DotNet:** No active ML models - uploads return "inconclusive" with honest error
4. **Risk Scoring:** Static indicators only (entropy, suspicious APIs, section counts, etc.)
5. **No Dynamic Analysis:** The "Hybrid" and "Auto" modes in UI are not implemented

---

## Next Actions (Priority Order)

1. [ ] **DEF-001** - Remove/hide dynamic/hybrid mode UI, add "Static Analysis Only" badge
2. [ ] **DEF-002** - Activate APK and PDF models from experiments
3. [ ] **DEF-003** - Activate Win64 PE model
4. [ ] **DEF-004** - Activate DotNet PE model
5. [ ] **DEF-006** - Update upload.html mode UI
6. [ ] **DEF-007** - Remove or implement analysis_mode parameter