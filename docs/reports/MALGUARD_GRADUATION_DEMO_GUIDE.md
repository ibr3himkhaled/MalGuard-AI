# MalGuard Graduation Demo Guide — `MALGUARD_GRADUATION_DEMO_GUIDE.md`

**Date:** 2026-11-07
**Status:** COMPLETE
**Component:** APK static analysis demo (experimental v0.3.0)

---

## 1. Overview

This guide demonstrates MalGuard's experimental APK static malware detection capability using the v0.3.0 candidate model. The model is **activated but experimental** — it has not been independently validated against modern malware.

---

## 2. Environment Setup

### Prerequisites
- Windows 11 (or Windows 10)
- Python 3.12 with MalGuard virtual environment
- Java 8+ (for apktool 2.9.3) — already installed
- apktool.jar at `experiments/apk_lamda_parity/tools/apktool.jar` — already present

### Activate Virtual Environment
```powershell
D:\MalGuard\.venv\Scripts\Activate.ps1
```

### Start MalGuard Server
```powershell
python -m malguard.api.server_entry
```
Server starts on `http://localhost:8000` (check `config/settings.py` for exact port).

---

## 3. APK Analysis Demo

### 3.1 Access the Upload Page
1. Open browser to `http://localhost:8000/dashboard/upload`
2. Sign in if prompted (or complete first-run setup)

### 3.2 Select an APK File
1. Click the drop zone or click "click to browse"
2. Select an APK file (e.g., `E:\MalGuard_External\android\validation_corpus_v1\benign\app.hypostats_58.apk`)
3. File name and size will appear in the file info box

### 3.3 Start Analysis
1. Click "Analyze File"
2. Progress section appears showing "Queued" → "Processing"
3. Wait for analysis to complete (typically 10-30 seconds per APK)

### 3.3 View Results
On completion, browser redirects to analysis detail page showing:

| Field | Example Value |
|---|---|
| **File** | `app.hypostats_58.apk` |
| **SHA-256** | `56ba09e3fd7c203044533f4fe9691c41075ef1e1c3c23aaba6ecfdeea40dc3c9` |
| **Package** | `N/A (manifest fields not parsed)` |
| **Version** | `N/A` |
| **Model** | `apk_candidate_v0.3.0 v0.3.0 (experimental, active)` |
| **Analysis** | `Static Analysis` |
| **Features** | `4,556 (active: 18)` |
| **Threshold** | `0.250000` |
| **Probability** | `0.0145` |
| **Prediction** | `Likely Benign` |
| **Status** | `completed` |

### 3.4 Understanding the Result

| Prediction | Meaning |
|---|---|
| **Suspicious** | Probability ≥ threshold (0.25) — static features suggest malicious behavior |
| **Likely Benign** | Probability < threshold (0.25) — static features suggest benign application |
| **Inconclusive** | Analysis failed or insufficient features extracted |

**⚠️ Critical Disclaimer (displayed in results):**
> **Experimental static malware assessment. This result is not a definitive malware verdict. Independent validation against modern malware is not yet available. Probability is not certainty.**

---

## 4. CLI Demo (Alternative)

For command-line demonstration:

```powershell
# Analyze single APK with JSON report
D:\MalGuard\.venv\Scripts\python.exe demo/apk_static_analysis/run_demo.py path/to/sample.apk --json report.json
```

### Example Output
```
=== MalGuard APK Static Analysis Demo (v0.3.0) ===

File: app.hypostats_58.apk
SHA-256: 56ba09e3fd7c203044533f4fe9691c41075ef1e1c3c23aaba6ecfdeea40dc3c9
Package: N/A (manifest fields not parsed)
Version: N/A
Model: apk_candidate_v0.3.0 v0.3.0 (experimental, active)
Analysis: static
Features: 4,556 (active: 18)
Threshold: 0.250000
Probability: 0.0145
Prediction: Likely Benign
Status: completed
```

### JSON Report Structure
```json
{
  "file_name": "app.hypostats_58.apk",
  "sha256": "56ba09e3fd7c203044533f4fe9691c41075ef1e1c3c23aaba6ecfdeea40dc3c9",
  "package_name": null,
  "version_name": null,
  "version_code": null,
  "model": "apk_candidate_v0.3.0",
  "model_version": "0.3.0",
  "analysis_type": "static",
  "feature_count": 4556,
  "active_features": 31,
  "probability": 0.0278,
  "threshold": 0.25,
  "prediction": "Likely Benign",
  "confidence_status": "experimental",
  "status": "completed",
  "disclaimer": "This is an experimental static malware assessment, not a definitive malware verdict..."
}
```

---

## 5. Test Samples

### Known-Benign Reference APKs (10 samples)
```
experiments/apk_lamda_parity/reference_apks/
├── AdAway.apk
├── Auditor.apk
├── Fanqiang.apk
├── K-9_Mail.apk
├── Matsuri.apk
├── NewPipe.apk
├── Orbot.apk
├── Simple_Calendar.apk
├── Simple_Gallery.apk
└── Termux.apk
```

### F-Droid Validation Corpus (250 samples, 30 in corpus)
```
E:\MalGuard_External\android\validation_corpus_v1\benign\
```

---

## 6. Known Limitations

| Limitation | Impact |
|---|---|
| **Experimental model** | Not validated against a representative malware corpus; `is_active=true` but `experimental=true` |
| **Malware recall unknown** | A 30-sample feed batch was evaluated; 16/29 in-limit samples could not be parsed. Not a validation study |
| **Benign-only testing** | FPR measured on F-Droid apps only |
| **Size limit** | APKs > 50MB fail extraction (7/30 validation corpus samples failed) |
| **2024-2025 metrics unstable** | LAMDA test sets have very few malware samples (n=23 in 2025) |
| **No dynamic analysis** | Static only — no execution or emulation |

---

## 7. Troubleshooting

| Problem | Solution |
|---|---|
| Server won't start | Activate venv first: `D:\MalGuard\.venv\Scripts\Activate.ps1` |
| apktool fails | Verify Java 8+ and `experiments/apk_lamda_parity/tools/apktool.jar` |
| Analysis stays "queued" | Wait for queued analyses to complete; check server capacity |
| APK not detected | Ensure file has `.apk` extension |
| Model load error | Verify `experiments/apk_candidate_v0.3.0.joblib` exists |
| SHA-256 mismatch | Restore original artifacts; do not modify model files |

---

## 8. What Is NOT Demonstrated

- ❌ Malware detection effectiveness on a representative corpus (only a 30-sample convenience batch has been scored)
- ❌ Dynamic/behavioral analysis
- ❌ Production deployment (model is `experimental: true`, `is_active: true` but not production-validated)
- ❌ Dynamic analysis or emulation
- ❌ Production model replacement (Win32/Win64/ELF/Universal unchanged)

---

## 9. Exact Steps for Graduation Demo

1. **Start server:** `python -m malguard.api.server_entry`
2. **Open browser:** `http://localhost:8000/dashboard/upload`
3. **Sign in** (or complete first-run setup)
4. **Drag & drop** `E:\MalGuard_External\android\validation_corpus_v1\benign\app.hypostats_58.apk`
5. **Click "Analyze File"**
6. **Wait for redirect** to `/dashboard/analysis/<analysis_id>`
7. **Verify result shows:**
   - ✅ "Likely Benign" prediction
   - ✅ Probability < 0.25
   - ✅ Model: `apk_candidate_v0.3.0 v0.3.0`
   - ✅ Experimental disclaimer visible
   - ✅ Active features count (e.g., 31)
   - ✅ Experimental disclaimer banner

---

## 9. Final Notes

- **Model status:** `apk_candidate_v0.3.0` is **ACTIVE** (`is_active: true`) but **EXPERIMENTAL** (`experimental: true`)
- **Threshold:** 0.25 (max-MCC on 2021 LAMDA validation)
- **Malware validation:** SAMPLE ONLY — 30 MalwareBazaar APKs acquired and verified; 13 analyzed, 11 flagged Suspicious; 16 in-limit samples unparseable (`docs/reports/APK_V030_MALWARE_EVALUATION.md`). Not a validation study.
- **Production models:** Win32/Win64/ELF/Universal UNCHANGED
- **No commits/pushes** made during this activation

**Next step for production readiness:** Fix the extraction gaps (encrypted ZIP entries, nested-archive guard, hostile entry names) and evaluate a stratified, labelled corpus obtained with owner authorization; the existing harness already supports it.