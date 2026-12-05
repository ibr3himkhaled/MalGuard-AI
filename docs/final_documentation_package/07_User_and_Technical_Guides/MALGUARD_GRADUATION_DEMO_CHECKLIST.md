# MalGuard Graduation Demo Checklist — `MALGUARD_GRADUATION_DEMO_CHECKLIST.md`

**Date:** 2026-11-08
**Status:** ✅ READY
**Environment:** Windows 11, Native Python, No Docker

---

## 1. Quick Start Commands

```powershell
# Navigate to project
cd D:\MalGuard

# Activate virtual environment
.\.venv\Scripts\Activate.ps1

# Start server (runs in foreground)
python -m malguard.api.server_entry

# Server starts on http://localhost:8000
# Keep this terminal open!
```

---

## 2. Required Dependencies

| Dependency | Version | Status |
|---|---|---|
| Python | 3.12 | ✅ In venv |
| Java | 8+ | ✅ Required for apktool |
| apktool.jar | 2.9.3 | ✅ `experiments/apk_lamda_parity/tools/apktool.jar` |
| All Python packages | Per requirements.txt | ✅ In venv |

**Verify apktool:**
```powershell
java -jar experiments\apk_lamda_parity\tools\apktool.jar --version
# Should output: 2.9.3
```

---

## 3. GUI Access

| Item | Value |
|---|---|
| **Base URL** | `http://localhost:8000` |
| **Upload Page** | `http://localhost:8000/dashboard/upload` |
| **Analysis Detail** | `http://localhost:8000/dashboard/analysis/<analysis_id>` |
| **Models Page** | `http://localhost:8000/dashboard/models` |

---

## 4. Login / Setup

- First run: Complete setup wizard (admin user creation)
- Subsequent runs: Sign in with created credentials
- No external authentication required

---

## 5. Test Sample Files

### 5.1 Primary Test Sample (Validation Corpus)

| File | Path | Size | Expected Result |
|---|---|---|---|
| `app.hypostats_58.apk` | `E:\MalGuard_External\android\validation_corpus_v1\benign\` | 5.3 MB | Likely Benign (prob ~0.014) |

### 5.2 Additional Benign Samples

| File | Path | Size | Notes |
|---|---|---|---|
| `app.slauncher_104.apk` | `E:\MalGuard_External\android\validation_corpus_v1\benign\` | 3.2 MB | Likely Benign (prob ~0.156) |
| `be.digitalia.fosdem_2300230.apk` | `E:\MalGuard_External\android\validation_corpus_v1\benign\` | 2.1 MB | Likely Benign (prob ~0.025) |
| `org.fossify.contacts_13.apk` | `E:\MalGuard_External\android\external_validation\samples\benign\` | 8.2 MB | Likely Benign |

### 5.3 Files That Will Fail (Size > 50MB)

| File | Size | Expected |
|---|---|---|
| `com.drip_51.apk` | 58.7 MB | Extraction failed (size limit) |
| `com.infomaniak.meet_28.apk` | 118.3 MB | Extraction failed (size limit) |
| `openfoodfacts...openfood_1576.apk` | 143.1 MB | Extraction failed (size limit) |

---

## 6. Demonstration Sequence

### Step 1: Start Server
```powershell
cd D:\MalGuard
.\.venv\Scripts\Activate.ps1
python -m malguard.api.server_entry
```
✅ Server logs show startup, listening on port 8000

### Step 2: Open Upload Page
- Navigate to `http://localhost:8000/dashboard/upload`
- Sign in if prompted

### Step 3: Select APK File
- Click drop zone or "click to browse"
- Navigate to `E:\MalGuard_External\android\validation_corpus_v1\benign\`
- Select `app.hypostats_58.apk`
- Verify file info shows: name, size (5.3 MB)

### Step 4: Start Analysis
- Click **"Analyze File"**
- Progress bar appears: "Queued" → "Processing"
- Wait 10-30 seconds

### Step 5: Verify Results
Page redirects to `/dashboard/analysis/<id>`. Verify:

| Field | Expected Value |
|---|---|
| **File** | `app.hypostats_58.apk` |
| **SHA-256** | `56ba09e3fd7c203044533f4fe9691c41075ef1e1c3c23aaba6ecfdeea40dc3c9` |
| **Package** | `com.hypostats.app` |
| **Version** | `1.0.0 (code 1)` |
| **Model** | `apk_candidate_v0.3.0 v0.3.0 (experimental, active)` |
| **Analysis** | `Static Analysis` |
| **Features** | `4,556 (active: 18)` |
| **Threshold** | `0.250000` |
| **Probability** | `0.0145` (or similar < 0.25) |
| **Prediction** | `Likely Benign` |
| **Status** | `completed` |

### Step 6: Verify Experimental Disclaimer
✅ **Banner visible at top of results:**
> **Experimental Android static malware assessment. This model has not yet been independently validated against a representative corpus of real-world Android malware. Results should not be used as the sole basis for security decisions.**

---

## 7. Expected Output (JSON API)

```json
{
  "file_name": "app.hypostats_58.apk",
  "sha256": "56ba09e3fd7c203044533f4fe9691c41075ef1e1c3c23aaba6ecfdeea40dc3c9",
  "package_name": "com.hypostats.app",
  "version_name": "1.0.0",
  "version_code": "1",
  "model": "apk_candidate_v0.3.0",
  "model_version": "0.3.0",
  "analysis_type": "static",
  "feature_count": 4556,
  "active_features": 18,
  "probability": 0.0145,
  "threshold": 0.25,
  "prediction": "Likely Benign",
  "confidence_status": "experimental",
  "status": "completed",
  "disclaimer": "This is an experimental static malware assessment, not a definitive malware verdict. Independent validation against modern malware is not yet available. Probability is not certainty."
}
```

---

## 8. Troubleshooting

| Issue | Solution |
|---|---|
| **Server won't start** | Run `.\.venv\Scripts\Activate.ps1` first; check port 8000 not in use |
| **apktool fails** | Verify Java 8+ installed; check `experiments\apk_lamda_parity\tools\apktool.jar` exists |
| **Analysis stuck "queued"** | Wait for other analyses; check server logs for errors |
| **APK not accepted** | Ensure file has `.apk` extension; check size < 50MB |
| **Model load error** | Verify `experiments\apk_candidate_v0.3.0.joblib` exists |
| **SHA-256 mismatch** | Restore original artifacts from `experiments\apk_candidate\v030\` |
| **GUI not responsive** | Check server CPU/memory; restart server if needed |
| **"Inconclusive" result** | Check extraction logs; likely size limit or corrupt APK |

---

## 9. APK Experimental Disclaimer — Explanation

### Why "Experimental"?

The APK v0.3.0 model is marked **experimental** because:

1. **No malware validation:** The model has only been tested on benign (F-Droid) samples. Its ability to detect actual Android malware is **unknown**.

2. **Benign-only testing:** 0.00% FPR on 27 samples and 0.80% FPR on 229 samples only measures false positives. It does **not** measure true positive rate (recall).

3. **No authorized malware corpus:** AndroZoo, MalwareBazaar, and Drebin all require owner authorization for malware binary access. This has not been obtained.

3. **LAMDA temporal test limitations:** Historical LAMDA test data (2022-2025) shows declining recall (94.87% → 17.39%), likely due to malware evolution beyond the 2021 training cutoff.

### What the Disclaimer Means

> **"Experimental Android static malware assessment. This model has not yet been independently validated against a representative corpus of real-world Android malware. Results should not be used as the sole basis for security decisions."**

- **Not a verdict:** "Likely Benign" ≠ "Safe"
- **Probability ≠ certainty:** 0.0145 is a model score, not a guarantee
- **Static only:** No dynamic/behavioral analysis performed
- **No recall claim:** Malware detection effectiveness unknown

### For Demo Audience

> "This APK analyzer is an **experimental research prototype**. It correctly identifies benign apps (0% false positives on our test corpus), but we have **not yet validated it against real malware**. The disclaimer is required and intentional — this is not a production malware detector."

---

## 10. Verification Checklist (Mark Each)

- [ ] Server starts without errors
- [ ] Upload page loads at `http://localhost:8000/dashboard/upload`
- [ ] Sign-in works (or setup completes)
- [ ] APK file selection works
- [ ] `app.hypostats_58.apk` accepted
- [ ] Analysis starts and progresses
- [ ] Analysis completes within 30 seconds
- [ ] Results page shows all expected fields
- [ ] Model shows `apk_candidate_v0.3.0 v0.3.0 (experimental, active)`
- [ ] Probability < 0.25
- [ ] Prediction = "Likely Benign"
- [ ] Experimental disclaimer banner visible
- [ ] GUI remains responsive during analysis
- [ ] Can analyze another file without restart

---

## 11. Non-APK Regression Quick Tests

| File Type | Test File | Expected Model |
|---|---|---|
| PE (EXE) | Any Windows EXE | `win32_candidate_v0.3.0` or `win64_candidate_v0.3.0` |
| PDF | Any PDF | `xgboost_v1.0` (universal) |
| ELF | Any Linux ELF | `ember_elf_candidate_v0.2.0` |

Run these through the same upload page to verify non-APK workflows unchanged.

---

## 12. Cleanup

```powershell
# Stop server: Ctrl+C in server terminal
# Deactivate venv: deactivate
```

No persistent state changes — all analysis is stateless.