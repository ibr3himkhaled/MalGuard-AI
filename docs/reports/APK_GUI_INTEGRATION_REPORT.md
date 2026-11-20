# APK GUI Integration Report — `APK_GUI_INTEGRATION_REPORT.md`

**Date:** 2026-11-07
**Status:** COMPLETE

---

## 1. Integration Architecture

The APK v0.3.0 static analysis engine is integrated into MalGuard's existing GUI without creating a standalone application. The integration follows the repository's established architecture: FastAPI backend + Jinja2 templates + vanilla JavaScript frontend.

```
┌─────────────────────────────────────────────────────────────────────┐
│                    MalGuard GUI (dashboard templates)               │
│  upload.html  →  /api/v1/analyze/analyze  →  AnalysisExecutor       │
│                                                                │
│  analysis_detail.html  ←  /api/v1/analyze/{id}  ←  Analysis Store   │
└─────────────────────────────────────────────────────────────────────┘
                                  │
                                  ▼
                    ┌─────────────────────────────────────┐
                    │  AnalysisExecutor._predict()        │
                    │  file_type == "apk" → APK Service   │
                    │  other types → production engine    │
                    └─────────────────────────────────────┘
                                  │
                                  ▼
                    ┌─────────────────────────────────────┐
                    │  ApkInferenceService (src/mobile/)  │
                    │  • ApktoolLamdaExtractor (4,561)    │
                    │  • Project to 4,556 (remove 5 idx)  │
                    │  • CSR matrix → XGBoost v0.3.0      │
                    │  • Threshold 0.25 from sidecar      │
                    └─────────────────────────────────────┘
```

### Isolation Properties

| Property | Implementation |
|---|---|
| v0.3.0 not in production registry | Model loaded directly via `ApkModelLoader`, never registered |
| `is_active: false` preserved | Sidecar verified at load time; never changed |
| `experimental: true` preserved | Sidecar verified at load time; never changed |
| Production models untouched | No imports or references to production model artifacts |
| Production routing unchanged | Only `file_type == "apk"` is diverted; PE/PDF/ELF/Win32/Win64/Universal unaffected |
| No Docker | Not introduced or used |
| No APK execution | Static extraction only via apktool 2.9.3 |

---

## 2. Files Changed

### New Files

| File | Purpose |
|---|---|
| `src/mobile/__init__.py` | Package exports for APK inference |
| `src/mobile/apk_model_loader.py` | Hash-verified v0.3.0 model + sidecar loading |
| `src/mobile/apk_feature_adapter.py` | LAMDA extraction → 4,556-dim CSR projection |
| `src/mobile/apk_inference.py` | End-to-end APK inference service |
| `demo/apk_static_analysis/README.md` | Demo guide |
| `demo/apk_static_analysis/run_demo.py` | CLI demo entry point |
| `demo/apk_static_analysis/sample_report.json` | Example JSON report output |
| `test_apk_integration.py` | Integration test (temporary, removed) |

### Modified Files

| File | Change |
|---|---|
| `malguard/common/types.py` | Added `active_features` and `feature_count` fields to `MLResult` |
| `malguard/execution/executor.py` | Route APK `file_type` through v0.3.0 APK inference service; added `_predict_apk()` method |
| `malguard/core/capability_registry.py` | Updated APK capability entry: v0.3.0 model, 4,556 features, experimental status |
| `malguard/dashboard/templates/analysis_detail.html` | Added active/total feature counts, model status badge, experimental disclaimer for APK results |

### No Changes To

- Production model artifacts (Win32, Win64, ELF, Universal)
- Production thresholds
- Production routing logic
- Existing file type analyzers (PE, PDF, ELF, Script, Archive, OOXML, etc.)
- Git history (no commits or pushes)

---

## 3. GUI Integration Details

### Upload Page (`/dashboard/upload`)

APK was already listed as a supported file type ("Android" group with `.apk` extension). The JavaScript already detects `.apk` files and shows the static analysis mode. No changes were needed to the upload page itself.

### Analysis Flow

1. User selects an APK file via the existing file picker
2. File name and size are displayed in the file info box
3. User clicks "Analyze File" → POST to `/api/v1/analyze/analyze`
4. Server validates, persists, and queues the job
5. Executor routes APK through `_predict_apk()` → `ApkInferenceService`
6. APK service extracts LAMDA features via apktool 2.9.3, projects to 4,556, runs XGBoost v0.3.0
7. Progress is polled via SSE stream; on completion, browser redirects to `/dashboard/analysis/{id}`
8. Analysis detail page shows all result fields including the experimental disclaimer

### Results Displayed

| Field | Source |
|---|---|
| File name | `result.file_name` |
| SHA-256 | `result.sha256` |
| Package name | From extraction metadata (displayed in feature metadata) |
| Application version | From extraction metadata |
| Analysis type | "Static Analysis" |
| Model | "APK Candidate v0.3.0" |
| Model status | "Experimental · Inactive" (amber badge) |
| Total feature count | `result.ml_result.feature_count` (4,556) |
| Active feature count | `result.ml_result.active_features` |
| Malware probability | `result.ml_result.confidence` |
| Detection threshold | 0.25 (from v0.3.0 sidecar) |
| Prediction | Suspicious / Likely Benign / Inconclusive |
| Analysis status | `result.status` |
| Errors | `result.error` or `result.ml_error` |

### Experimental Disclaimer

```
Experimental static malware assessment. This result is not a definitive malware
verdict. Independent validation against modern malware is not yet available.
Probability is not certainty.
```

Displayed prominently in an amber box above the model capability section on the analysis detail page for all APK results.

---

## 4. Security and Isolation

| Requirement | Implementation |
|---|---|
| No APK execution | Static extraction only; apktool runs as subprocess with timeout |
| No APK installation | Never installs or deploys APKs |
| Archive size limits | Enforced by `ApkSecurityLimits` in the extractor |
| Decompression limits | Enforced by `ApkSecurityLimits` |
| Path traversal protection | Blocked path patterns checked in ZIP entries |
| SHA-256 verification | Model artifact and sidecar hashes verified at load time |
| No arbitrary model loading | Only the pinned v0.3.0 artifact is loadable |
| v0.3.0 stays inactive | `is_active: false` verified; never changed |
| No production registration | Model never written to `models/` directory |
| No routing changes | PE/PDF/ELF/Win32/Win64/Universal routing untouched |

---

## 5. Test Results

### Integration Tests (executed)

| Test | Result |
|---|---|
| Valid APK (NewPipe.apk) → Likely Benign, p=0.0278 | ✅ Passed |
| Valid APK (Auditor.apk) → Likely Benign, p=0.0523 | ✅ Passed |
| Valid APK (K-9_Mail.apk) → Likely Benign, p=0.0060 | ✅ Passed |
| Nonexistent file → Failed, Inconclusive | ✅ Passed |
| Malformed file (not a ZIP) → Failed, extraction error | ✅ Passed |
| MLResult.active_features = 66, feature_count = 4556 | ✅ Passed |
| CSR regression tests (14 tests) | ✅ 14/14 passed |
| Ruff lint on all modified/new files | ✅ All clean |

### Test Commands

```powershell
# CSR regression tests
.venv/Scripts/python.exe -m pytest tests/unit/test_apk_candidate_csr_inference/test_csr_contract.py -q

# Ruff lint on integration files
.venv/Scripts/python.exe -m ruff check src/mobile/ malguard/execution/executor.py malguard/common/types.py malguard/core/capability_registry.py demo/apk_static_analysis/run_demo.py

# Manual GUI test
.venv/Scripts/python.exe demo/apk_static_analysis/run_demo.py path/to/sample.apk
```

---

## 6. Remaining Blockers

| Blocker | Detail | Impact |
|---|---|---|
| Independent malware validation | No authorized malware APK binaries (CCCS-CIC, Drebin, AndroZoo all require owner authorization) | Malware recall on modern threats unknown; v0.3.0 remains experimental |
| 2024–2025 test metrics | n=794 and n=23 malware; Wilson CIs wide | Per-year metrics for 2024–2025 statistically unstable |
| GUI end-to-end test | Requires running the full MalGuard server with authentication | Automated GUI test not yet written; manual verification performed via CLI |

---

## 7. Confirmation

All protected production artifacts remain byte-identical:

| Artifact | SHA-256 |
|---|---|
| `apk_candidate_v0.1.0.joblib` | `38235f887ad84c9b1abc3d944d994d8d88e2d77773ed25e5c54baba23a013570` |
| `apk_candidate_v0.1.0.json` | `7bcb80e94fc9b76ce65c8896184077da05e054f346a3d1c7fcd581ced49899f7` |
| `apk_candidate_v0.2.0.joblib` | `7b8a64311ff1884897ee53d9259c14dcfc5d1d724e2d59fcf425846250951c0d` |
| `apk_candidate_v0.2.0.json` | `645d143454390af197e1c9691fbc5f7feb1ffd3ff96ef4d2827996cac22ae988` |
| `apk_candidate_v0.3.0.joblib` | `ee9cd1f4250acced49ca314c2f755468fe95659e1b353d9ef99964b414c16a26` |
| `apk_candidate_v0.3.0.json` | `d58b6061e94d9df5ab516bba1f17416942fda217a4d220884c031b7d1b1df2e9` |

No commits or pushes were made. No destructive Git operations were performed.
