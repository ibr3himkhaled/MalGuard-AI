# M44 — File-Type Candidate Inventory and Activation Plan

**Repository state:** Commit `971e868` (M43.1: universal-model APK/PDF evaluation enabled)
**Date:** 2026-10-29

---

## 1. Discovered File-Type Candidates (11 total)

| # | File Type | Extensions | Static Analyzer | Dynamic Analysis | AI Static | AI Dynamic | Model | Compatibility Status |
|---|-----------|------------|-----------------|------------------|-----------|------------|-------|---------------------|
| 1 | PE | .exe, .dll, .sys, .scr, .cpl, .ocx, .com | ✅ PEAnalyzer | ❌ | ✅ | ❌ | xgboost v1.0 (universal) + PE-subtype models | `universal` contract + PE subtype routing |
| 2 | APK | .apk | ✅ APKAnalyzer | ❌ | ✅ | ❌ | xgboost v1.0 (universal) | `universal` contract supports APK |
| 3 | PDF | .pdf | ✅ PDFAnalyzer | ❌ | ✅ | ❌ | xgboost v1.0 (universal) | `universal` contract supports PDF |
| 4 | SCRIPT | .ps1, .bat, .cmd, .js, .vbs, .wsf | ✅ ScriptAnalyzer | ❌ | ❌ | ❌ | None | Refused by compatibility matrix |
| 5 | ARCHIVE | .zip, .rar, .7z, .tar, .gz | ✅ ArchiveAnalyzer | ❌ | ❌ | ❌ | None | Refused by compatibility matrix |
| 6 | OOXML | .docx, .docm, .xlsx, .xlsm, .pptx, .pptm | ✅ OOXMLAnalyzer | ❌ | ❌ | ❌ | None | Refused by compatibility matrix |
| 7 | LEGACY_OFFICE | .doc, .xls, .ppt | ✅ LegacyOfficeAnalyzer | ❌ | ❌ | ❌ | None | Refused by compatibility matrix |
| 8 | RTF | .rtf | ✅ RTFAnalyzer | ❌ | ❌ | ❌ | None | Refused by compatibility matrix |
| 9 | ODF | .odt, .ods, .odp | ✅ ODFAnalyzer | ❌ | ❌ | ❌ | None | Refused by compatibility matrix |
| 10 | ELF | .elf, .so | ✅ ELFAnalyzer | ❌ | ❌ | ❌ | Experimental candidate only (inactive) | Refused by compatibility matrix |
| 11 | MSI | .msi | ✅ MSIAnalyzer | ❌ | ❌ | ❌ | None | Refused by compatibility matrix |

---

## 2. Analysis Mode Support Matrix

| Mode | PE | APK | PDF | SCRIPT | ARCHIVE | OOXML | LEGACY_OFFICE | RTF | ODF | ELF | MSI |
|------|----|-----|-----|--------|---------|-------|---------------|-----|-----|-----|-----|
| Static Analysis | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Dynamic Analysis | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| AI Static Scoring | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| AI Dynamic Scoring | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| Hybrid Orchestration | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |

---

## 3. Current Blockers by Candidate

### 3.1 PE (Windows Executables)
- **Static:** ✅ Complete
- **AI Static:** ✅ Active universal model + PE-subtype routing (experimental candidates)
- **Dynamic:** ❌ No sandbox/execution environment
- **Hybrid:** ❌ Blocked by missing dynamic
- **Blocker:** Dynamic analysis infrastructure absent

### 3.2 APK (Android)
- **Static:** ✅ Complete (APK features + universal EMBER2024 features)
- **AI Static:** ✅ Universal model scores APK (M43.1 enabled)
- **Dynamic:** ❌ No Android emulator/sandbox
- **Hybrid:** ❌ Blocked by missing dynamic
- **Blocker:** Android dynamic analysis infrastructure absent

### 3.3 PDF
- **Static:** ✅ Complete (PDF features + universal EMBER2024 features)
- **AI Static:** ✅ Universal model scores PDF (M43.1 enabled)
- **Dynamic:** ❌ No document sandbox
- **Hybrid:** ❌ Blocked by missing dynamic
- **Blocker:** Document dynamic analysis infrastructure absent

### 3.4 SCRIPT, ARCHIVE, OOXML, LEGACY_OFFICE, RTF, ODF, MSI
- **Static:** ✅ Complete (each has analyzer)
- **AI Static:** ❌ Compatibility matrix refuses these types for universal model
- **Dynamic:** ❌ No sandbox for any
- **Hybrid:** ❌ Blocked by missing dynamic + no AI model
- **Blocker:** No compatible AI model + no dynamic infrastructure

### 3.5 ELF (Linux)
- **Static:** ✅ Complete (bounded structural validation)
- **AI Static:** ❌ Experimental ELF candidate exists but inactive; compatibility refuses
- **Dynamic:** ❌ No Linux sandbox
- **Hybrid:** ❌ Blocked by missing dynamic + inactive model
- **Blocker:** ELF model candidate inactive; no dynamic infrastructure

---

## 4. Implementation Priority (M44 Workstreams)

### Workstream 1 — Capability Registry (Week 1)
**Goal:** Centralize capability definitions; make frontend/backend consistent

**Files to modify:**
- `malguard/ml/capability.py` — Extend ModelCapability for non-PE formats
- `malguard/ml/compatibility.py` — Already has `MODEL_COMPATIBILITY`; verify it's the single source
- `malguard/dashboard/routes.py` — `UPLOAD_TYPE_GROUPS` already derives from constants
- Create `malguard/core/capability_registry.py` — New unified registry if needed

**Deliverable:** Single source of truth for "what can this file type do?"

### Workstream 2 — Static Analysis Activation (Week 1-2)
**Goal:** Ensure every static analyzer produces features compatible with its model contract

**Files to modify:**
- Analyzers for SCRIPT, ARCHIVE, OOXML, LEGACY_OFFICE, RTF, ODF, MSI, ELF:
  - Add `contract_defaults_out` handling for provenance (M13 WS-C)
  - Ensure feature extraction doesn't crash on malformed input
- `malguard/execution/worker.py` — `_CONTRACT_TYPES` and `_FORMAT_VALIDATORS` need updating

**Deliverable:** All 11 static analyzers work end-to-end through worker → executor → API → dashboard

### Workstream 3 — AI Model Integration (Week 2)
**Goal:** Activate AI static scoring where models exist

**Current models:**
- `xgboost v1.0` (universal) — PE, APK, PDF ✅ (M43.1)
- PE-subtype models (Win32, Win64, Dot_Net) — experimental, inactive
- ELF candidate — experimental, inactive

**Actions:**
- Verify PE-subtype models can be activated (check `is_active` flag)
- Document why ELF candidate is inactive
- Add capability records for APK/PDF in model sidecars (evidence_class A per M43.1)

**Deliverable:** AI static scoring works for PE, APK, PDF; honest "unavailable" for others

### Workstream 4 — Dynamic Analysis Infrastructure (Week 2-3)
**Goal:** Implement sandbox integration where feasible

**Reality check:** No dynamic analysis infrastructure exists in repository. This is a substantial undertaking.

**Options:**
1. **PE:** Windows sandbox (Cuckoo, Firecracker, or custom VM) — complex
2. **APK:** Android emulator (AVD) — complex, resource-heavy
3. **PDF/Document:** Document rendering sandbox (limited behavioral value)
4. **Script:** Script execution sandbox — security risk

**M44 Scope Decision:** Since no dynamic infrastructure exists, implement:
- Integration boundary (contracts for sandbox interaction)
- Mock/test fixtures for unit testing
- Explicit "unavailable" status with clear reason
- Document what would be needed for real implementation

**Deliverable:** Dynamic analysis path exists but returns `unavailable` with reason; no false claims

### Workstream 5 — Hybrid Orchestration (Week 3)
**Goal:** Coordinate static + dynamic + AI stages where available

**Implementation:**
- Extend `AnalysisExecutor._analyze()` to run multiple stages
- Add stage coordination logic (continue on partial failure)
- Result aggregation that preserves evidence from each stage

**Deliverable:** Hybrid analysis runs static + AI; dynamic stage reports unavailable honestly

### Workstream 6 — Frontend Enhancement (Week 3)
**Goal:** Make UI reflect actual capabilities

**Files to modify:**
- `malguard/dashboard/templates/upload.html` — Already honest about ML availability
- `malguard/dashboard/templates/analysis_detail.html` — Already shows capability axes
- Add capability indicators to history/reports pages
- Add analysis mode selector (Static / Dynamic / Hybrid) where applicable

**Deliverable:** Frontend accurately represents what works and what doesn't

---

## 5. Detailed File Changes Required

### 5.1 Core Capability System
| File | Change |
|------|--------|
| `malguard/ml/capability.py` | Add format-level capability axes for non-PE types |
| `malguard/ml/compatibility.py` | Verify `MODEL_COMPATIBILITY` is single source; add `get_capability_summary()` |
| `malguard/ml/inference.py` | Ensure `route()` handles all file types honestly |

### 5.2 Static Analyzers (Worker Integration)
| File | Change |
|------|--------|
| `malguard/execution/worker.py` | Update `_CONTRACT_TYPES`, `_FORMAT_VALIDATORS` for all formats |
| Each analyzer in `malguard/analyzers/*/analyzer.py` | Add `contract_defaults_out` parameter handling |

### 5.3 Dashboard / Frontend
| File | Change |
|------|--------|
| `malguard/dashboard/routes.py` | Add capability summary to upload/history pages |
| `malguard/dashboard/templates/upload.html` | Add analysis mode selector (static/dynamic/hybrid) |
| `malguard/dashboard/templates/analysis_detail.html` | Already shows capability axes; verify for all types |

### 5.4 Execution Pipeline
| File | Change |
|------|--------|
| `malguard/execution/executor.py` | Add hybrid stage coordination |
| `malguard/execution/contracts.py` | Add dynamic analysis job type if needed |

---

## 6. M44 Acceptance Criteria (Per Mission)

| Criterion | Status | Notes |
|-----------|--------|-------|
| 1. Every candidate inventoried | ✅ | This document |
| 2. Every feasible candidate activated | 🔄 | Static: 11/11; AI: 3/11; Dynamic: 0/11 |
| 3. Static analysis works end-to-end | 🔄 | Need to verify worker integration for all 11 |
| 4. Dynamic analysis integrated | ❌ | No infrastructure exists |
| 5. AI detection where compatible | ✅ | PE, APK, PDF working (M43.1) |
| 6. Hybrid orchestration | ❌ | Blocked by missing dynamic |
| 7. Frontend exposes capabilities | 🔄 | Upload page honest; detail page shows axes |
| 8. Backend routes correctly | ✅ | Analyzer router + file type detector |
| 9. Results persisted correctly | ✅ | AnalysisStore + evidence envelopes |
| 10. Tests pass | 🔄 | Need to run full suite |
| 11. Missing capabilities documented | 🔄 | This inventory + code comments |
| 12. Security controls intact | ✅ | Authorization, sandbox isolation, upload validation |
| 13. Protected files unchanged | ✅ | Verified |
| 14. Local commits exist | 🔄 | M43.1 committed; M44 work pending |

---

## 7. Next Steps (Immediate)

1. **Run existing tests** to establish baseline
2. **Verify worker integration** for all 11 static analyzers
3. **Create capability registry** as single source of truth
4. **Implement hybrid orchestration** in executor (static + AI stages)
5. **Add analysis mode selector** to frontend
6. **Document dynamic analysis gaps** explicitly in capability records
7. **Commit incrementally** with focused tests

---

## 8. Commit Plan

| Commit | Scope | Files |
|--------|-------|-------|
| M44.1 | Capability registry + model sidecar updates | `malguard/ml/capability.py`, `malguard/ml/compatibility.py`, model sidecars |
| M44.2 | Worker integration for all static analyzers | `malguard/execution/worker.py`, all analyzer files |
| M44.3 | Hybrid orchestration in executor | `malguard/execution/executor.py` |
| M44.4 | Frontend analysis mode selector | `malguard/dashboard/templates/upload.html`, `routes.py` |
| M44.5 | Dynamic analysis boundary + honest unavailable | `malguard/execution/contracts.py`, capability docs |
| M44.6 | Tests + validation | All test files |

---

*This inventory will be updated as implementation progresses.*