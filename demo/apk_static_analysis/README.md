# APK Static Analysis Demo

Graduation demonstration of MalGuard's experimental APK static malware
detection component (candidate v0.3.0).

## What this demo does

1. Accepts an Android APK file path.
2. Validates the APK archive safely (size, entry count, path traversal,
   decompression limits).
3. Computes the SHA-256 hash.
4. Extracts the official LAMDA 4,561 binary features via the apktool 2.9.3
   backend (`ApktoolLamdaExtractor`).
5. Projects to 4,556 features by removing the five documented indices
   (3074, 3102, 3975, 4087, 4415) used by v0.3.0.
6. Constructs a `scipy.sparse.csr_matrix` (absent features stay missing).
7. Loads v0.3.0 (raw XGBoost Booster) with SHA-256 verification.
8. Runs sparse CSR inference and returns a probability, threshold, and
   result category.
9. Exports a JSON analysis report.

## What this demo does NOT do

- Does not execute APK code or install APKs.
- Does not use dynamic analysis or emulators.
- Does not train or modify any model.
- Does not claim malware-recall validation (independent malware APK binaries
  are not authorized for acquisition).
- Does not change production models, thresholds, or routing.

## Prerequisites

- Windows development environment (same as MalGuard).
- Python 3.12 with the MalGuard virtual environment activated:
  `D:\MalGuard\.venv\Scripts\activate`
- Java 8+ (for apktool 2.9.3) — already present in the dev environment.
- `apktool.jar` at `experiments/apk_lamda_parity/tools/apktool.jar` — already present.

## Running the demo

From the MalGuard repository root:

```powershell
D:\MalGuard\.venv\Scripts\python.exe demo/apk_static_analysis/run_demo.py path/to/sample.apk
```

### Example output

```
=== MalGuard APK Static Analysis Demo (v0.3.0) ===
File: sample.apk
SHA-256: a1b2c3d4...
Package: com.example.app
Version: 1.0.0 (code 42)
Model: apk_candidate_v0.3.0 v0.3.0 (experimental, inactive)
Analysis: static
Features: 4,556 (active: 127)
Threshold: 0.250000
Probability: 0.0836
Prediction: Likely Benign
Status: completed

--- Disclaimer ---
This is an experimental static malware assessment, not a definitive malware verdict.
...
```

### Exit codes

- `0` — analysis completed (benign or suspicious).
- `1` — analysis failed or inconclusive.
- `2` — usage error (missing file, bad arguments).

## Exporting reports

Add `--json report.json` to write a machine-readable JSON report:

```powershell
D:\MalGuard\.venv\Scripts\python.exe demo/apk_static_analysis/run_demo.py path/to/sample.apk --json report.json
```

## Known limitations

- v0.3.0 is experimental and inactive; malware-recall validation on modern
  threats remains blocked by authorized dataset access.
- The F-Droid 2026 benign corpus (250 samples) shows an FPR of 0.80%
  (2/250) — this is a diagnostic evaluation, not independent validation.
- 2024–2025 LAMDA test metrics are statistically unstable due to very small
  malware counts (794 and 23 respectively).
- The feature extractor requires apktool and Java; very large or malformed
  APKs are safely rejected before decoding.
