# APK v0.3.0 Integration Report — `APK_V030_INTEGRATION_REPORT.md`

**Date:** 2026-11-07
**Status:** COMPLETE
**Component:** MalGuard APK static inference service (experimental v0.3.0)

---

## 1. Architecture

The APK v0.3.0 inference path is isolated from the production model pipeline:

```
APK file
  |
  v
[src/mobile/apk_feature_adapter.py]  Extract LAMDA 4,561 features via apktool 2.9.3
                                      Project to 4,556 (remove indices 3074, 3102,
                                      3975, 4087, 4415)
                                      Build scipy.sparse.csr_matrix (1, 4556)
  |
  v
[src/mobile/apk_model_loader.py]    Load v0.3.0 joblib + sidecar
                                      SHA-256 verify artifact + sidecar
                                      Read threshold (0.25) from sidecar
  |
  v
[src/mobile/apk_inference.py]       XGBoost sparse CSR inference
                                      Return structured ApkInferenceResult
  |
  v
[demo/apk_static_analysis/run_demo.py]  CLI + JSON report export
```

**Key isolation properties:**
- v0.3.0 is **never** registered in the production model directory (`models/`).
- It is **never** activated (`is_active: false`, `experimental: true`).
- Production Win32/Win64/ELF/Universal models and routing are untouched.
- The service is reachable only through `src/mobile/` entry points.

---

## 2. Feature Extraction Pipeline

| Step | Component | Detail |
|---|---|---|
| 1 | APK validation | Size, ZIP entry count, path traversal, decompression limits (per `ApkSecurityLimits`) |
| 2 | SHA-256 | Computed over the raw APK bytes |
| 3 | apktool decode | apktool 2.9.3, subprocess, timeout, no shell=True |
| 4 | Token extraction | Official LAMDA `SmaliFeatures` (AndroidManifest.xml + smali files) |
| 5 | Vectorize | `LamdaVectorizer` → binary 4,561-dim vector (`feat_0..feat_4560`) |
| 6 | Project | Remove indices 3074, 3102, 3975, 4087, 4415 → 4,556-dim |
| 7 | CSR matrix | `scipy.sparse.csr_matrix`, shape (1, 4556), zeros=missing |

**Feature projection correctness:**
- `REMOVED_INDICES = [3074, 3102, 3975, 4087, 4415]` matches the sidecar's `removed_features`.
- Projection uses boolean masking on the original 4,561 vector, preserving order of remaining features.
- Setting columns to zero while retaining 4,561 columns is **not** used; the model receives exactly 4,556 columns.

---

## 3. CSR Inference

- Input: `scipy.sparse.csr_matrix` of shape (1, 4556).
- Binary features: only indices where value == 1.0 are stored; zeros are unstored (missing).
- XGBoost Booster predicts via `predict(dmat, output_margin=True)`, logistic transform applied.
- Threshold read from sidecar (0.25), not hardcoded.
- **Never** converted to dense before prediction. Dense input is a known silent defect and is explicitly rejected.

---

## 4. Model Loading

| Check | Implementation |
|---|---|
| Artifact exists | `Path.is_file()` before load |
| Sidecar exists | `Path.is_file()` before load |
| Sidecar valid JSON | `json.loads` with error handling |
| Required sidecar fields | `version`, `is_active`, `experimental`, `threshold`, `n_features` |
| Artifact SHA-256 | Verified against `ee9cd1f4250acced49ca314c2f755468fe95659e1b353d9ef99964b414c16a26` |
| Sidecar SHA-256 | Verified against `d58b6061e94d9df5ab516bba1f17416942fda217a4d220884c031b7d1b1df2e9` |
| `is_active` | Must be `False` |
| `experimental` | Must be `True` |
| Feature dimension | 4,556 (validated in adapter) |
| Arbitrary model loading | Not supported; only the pinned v0.3.0 artifact |

---

## 5. Result Interpretation

| Field | Meaning |
|---|---|
| `probability` | Logistic output of XGBoost margin (0.0–1.0) |
| `threshold` | 0.25 (max-MCC on 2021 validation, from sidecar) |
| `prediction` | `Suspicious` if `probability >= threshold`, else `Likely Benign` |
| `active_features` | Count of stored (non-zero) CSR entries |
| `feature_count` | 4,556 |
| `status` | `completed`, `failed` |
| `disclaimer` | Experimental static assessment, not a definitive verdict |

**Zero-active-feature handling:** If the extractor produces zero active features, the result is `Inconclusive` — not declared safe.

---

## 6. Security Limitations

- No APK execution, installation, or dynamic analysis.
- APKs treated as untrusted input (size/entry/decompression limits, path-traversal protection).
- apktool runs as a subprocess with timeout; no shell injection.
- Temp dir per sample, cleaned on success and failure.
- Independent modern malware validation is incomplete: a 30-sample MalwareBazaar batch was evaluated (`docs/reports/APK_V030_MALWARE_EVALUATION.md`), and 16 of 29 in-limit samples could not be parsed — a sample, not a validation study.

---

## 7. Files Created

| File | Purpose |
|---|---|
| `src/mobile/__init__.py` | Package exports |
| `src/mobile/apk_model_loader.py` | v0.3.0 model load + hash verification |
| `src/mobile/apk_feature_adapter.py` | LAMDA extraction → 4,556-dim CSR projection |
| `src/mobile/apk_inference.py` | End-to-end inference service |
| `demo/apk_static_analysis/README.md` | Demo guide |
| `demo/apk_static_analysis/run_demo.py` | CLI entry point |
