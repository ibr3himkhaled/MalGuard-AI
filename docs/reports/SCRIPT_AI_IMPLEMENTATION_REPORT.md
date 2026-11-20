# MalGuard — SCRIPT AI Detection Engine v0.1.0
## Implementation Report

## 1. Existing Architecture Inspected

Before any modification, the following existing architecture was inspected:

- **Model registry**: `malguard/ml/registry/model_registry.py` — `ModelRegistry` with `register`, `register_experimental`, `load`, `get_active_for_analyzer`, provenance verification, artifact hash binding.
- **Model compatibility matrix**: `malguard/ml/compatibility.py` — `MODEL_COMPATIBILITY` dict mapping `target_analyzer` to `ModelCompatibility` records with `supported_file_types`, `schema_version`, and `rationale`. Previously had `universal`, `apk`, `elf`, `win64`. No `script` entry existed.
- **Inference pipeline**: `malguard/ml/inference.py` — `InferenceService.predict()` with `check()` for compatibility, `MLEngine.predict()` in `malguard/ml/engine.py` for schema-validated scoring.
- **Executor**: `malguard/execution/executor.py` — `_predict()` routes `apk` to a dedicated service, `pe`/`elf` to `MLEngine` via target analyzer, everything else to `universal`. No `script` case existed.
- **Feature extraction**: `malguard/ml/script_features.py` — `extract_script_features(raw, filename)` producing 55 static lexical features; `malguard/ml/script_schema.py` — `FEATURE_NAMES` contract (55 features), `SCHEMA_VERSION = "0.1.0"`, `SCHEMA_ID`.
- **Heuristic script analyzer**: `malguard/analyzers/script/features.py` — rule-based static indicators (no ML).
- **File type detection**: `malguard/common/constants.py` — `FileType.SCRIPT = "script"`, `SCRIPT_EXTENSIONS = {".ps1", ".bat", ".cmd", ".vbs", ".js", ".jse", ".wsf"}`.
- **APK integration pattern**: `src/mobile/apk_model_loader.py`, `src/mobile/apk_inference.py` — dedicated experimental inference service loaded lazily from `experiments/`, bypassing the production model registry.
- **Existing tests**: `tests/unit/test_ml/test_script_candidate.py`, `tests/unit/test_analyzers/test_script_analyzer.py`, `tests/unit/test_ml/test_compatibility_matrix.py`, etc.

No existing functionality was duplicated. The script ML pipeline reuses `malguard.ml.script_features` and `malguard.ml.script_schema`, which already existed.

## 2. Dataset Sources and Exact Identifiers

| # | Dataset | Identifier | Source | License |
|---|---------|------------|--------|---------|
| 1 | Benign and malicious PowerShell scripts | `wwe123/Benign_and_malicious_PowerShell_scripts` | Hugging Face Datasets: `https://huggingface.co/datasets/wwe123/Benign_and_malicious_PowerShell_scripts` | Not specified in dataset card; treated as research-only |

The dataset archive is stored locally at:
`datasets/powershell/raw/ast_ps1_by_label.tar.gz` (5,211,688,057 bytes)

Provenance: `datasets/powershell/raw/PROVENANCE.json`

No additional datasets (JavaScript, Python, Batch, VBScript) were acquired. The task's Phase 2 D says to focus on PowerShell first and only add other languages when sufficient trustworthy samples exist. PowerShell was the only language with sufficient raw-script data.

## 3. Dataset Download Status

The dataset was acquired and validated in a prior sprint (exp-009-script-model). The local archive is present and verified:

- Archive: `datasets/powershell/raw/ast_ps1_by_label.tar.gz`
- Archive SHA-256 digest: `1faaea0e93851f98f74a27e9d64430e1db1da80bd6c56b58c5ffbe7ae12f9fa0`
- Archive size: 5,211,688,057 bytes

## 4. Dataset Licenses and Usage Restrictions

The Hugging Face dataset card for `wwe123/Benign_and_malicious_PowerShell_scripts` does not explicitly state a license. The dataset is treated as research-only. No commercial use is claimed. The model artifact is experimental and inactive (not served in production).

## 5. Raw Sample Counts

| Metric | Value |
|--------|-------|
| Rows before deduplication | 30,595 |
| Distinct SHA-256 after dedup | 26,260 |
| Duplicates removed | 4,313 |
| Label conflict rows excluded | 40 (18 hashes) |
| Rows after deduplication | 26,242 |
| Missing label rows excluded | 0 |
| Empty rows excluded | 0 |

Identity: SHA-256 of raw file bytes. Policy: deduplicated before splitting; first row of each hash group kept; hashes with conflicting labels excluded entirely and counted, never relabelled.

## 6. Usable Sample Counts

| Split | Rows | Positives (malicious) | Negatives (benign) |
|-------|------|----------------------|-------------------|
| Train | 18,369 | 8,730 | 9,639 |
| Validation | 3,937 | 1,871 | 2,066 |
| Test | 3,936 | 1,871 | 2,065 |
| Challenge | 0 | 0 | 0 |

Split strategy: stratified random after deduplication, seed 20261006. The test set was read exactly once (held out until candidate and threshold were fixed).

## 7. Benign/Malicious Distribution

Overall (after deduplication): 12,472 malicious / 13,770 benign (47.5% / 52.5%).

Per split: validation 1,871 / 2,066; test 1,871 / 2,065.

## 8. Label Verification Methodology

- Deduplication by SHA-256 of raw bytes (exact duplicates only).
- Label conflicts (same hash, opposite label) excluded entirely — never relabelled.
- No heuristic or keyword-based labelling; labels come from the source dataset.
- No synthetic or automatically generated samples included in training.

## 9. Duplicate Analysis

- 4,313 exact duplicates removed (14.1% of raw rows).
- 18 hash groups had conflicting labels (40 rows excluded).
- No near-duplicate analysis was performed (exact SHA-256 dedup only).

## 10. Feature Extraction Schema

Schema: `script_static_0.1.0` (SCHEMA_VERSION = "0.1.0"), 55 features, float64.

Extractor: `malguard.ml.script_features.extract_script_features(raw, filename)` — pure function of bytes, no execution, no subprocess, no `eval`/`exec`/`compile`/`__import__`.

Feature groups:

| Group | Count | Features |
|-------|-------|----------|
| File stats | 8 | byte_size, char_count, line_count, avg_line_length, max_line_length, whitespace_ratio, printable_ratio, non_ascii_ratio |
| Lexical | 8 | token_count, identifier_count, numeric_literal_count, string_literal_count, comment_count, comment_ratio, avg_token_length, unique_identifier_ratio |
| Encoding | 8 | byte_entropy, char_diversity, base64_like_count, hex_like_count, long_encoded_string_count, max_encoded_run_length, url_count, ip_address_count |
| Obfuscation | 8 | max_string_length, escape_density, char_code_count, concat_count, replace_chain_count, short_identifier_ratio, format_operator_count, obfuscation_score |
| PowerShell | 16 | ps_invoke_expression_count, ps_encoded_command_count, ps_download_count, ps_process_exec_count, ps_registry_count, ps_credential_count, ps_amsi_count, ps_hidden_window_count, ps_add_type_count, ps_bypass_count, ps_from_base64_count, ps_error_silence_count, ps_wmi_count, ps_com_count, ps_distinct_cmdlets, ps_dangerous_cmdlet_hits |
| Detection | 5 | detect_powershell_score, detect_python_score, detect_batch_score, detect_javascript_score, detect_shell_score |
| Provenance | 2 | has_shebang, utf8_replacement_ratio |

All analysis is static. Bounded scan: 512 KiB window for pattern scans, entropy, and statistics; true byte size always recorded.

## 11. Training Methodology

- **Algorithm**: XGBoost (`xgboost.sklearn.XGBClassifier`)
- **Parameters**: n_estimators=400, max_depth=6, learning_rate=0.3, min_child_weight=1, subsample=1.0, colsample_bytree=1.0, reg_lambda=1.0
- **Random seed**: 20261006
- **Candidate selection**: XGBoost, LightGBM, Random Forest evaluated; XGBoost selected on validation MCC
- **Threshold selection**: Youden's J on validation set, threshold = 0.4617879934803036
- **Threshold selected on**: validation only (never test)
- **Test set access**: exactly 1 read, for final evaluation only

## 12. Model Comparison

| Candidate | Val MCC | Val AUC | Val Threshold | Selected? |
|-----------|---------|---------|---------------|-----------|
| xgboost_d6_lr030 | 0.943434 | 0.994456 | 0.461788 | Yes |
| xgboost_d6_lr010_es | 0.939942 | 0.994594 | 0.311304 | No |
| lightgbm_lr010_es | 0.939578 | 0.994847 | 0.354704 | No |

XGBoost selected on validation MCC at its own validation-chosen threshold.

## 13. Validation Results

Validation set (3,937 rows, 1,871 positive, 2,066 negative), threshold 0.4618:

| Metric | Value |
|--------|-------|
| Accuracy | 0.9716 |
| Precision | 0.9878 |
| Recall | 0.9519 |
| F1 | 0.9695 |
| ROC-AUC | 0.9945 |
| MCC | 0.9434 |
| FPR | 0.0106 |
| FNR | 0.0481 |
| TP | 1,781 |
| FP | 22 |
| TN | 2,044 |
| FN | 90 |

## 14. Independent Test Results

Test set (3,936 rows, 1,871 positive, 2,065 negative), threshold 0.4618 (unchanged from validation):

| Metric | Value |
|--------|-------|
| Accuracy | 0.9718 |
| Precision | 0.9809 |
| Recall | 0.9594 |
| F1 | 0.9700 |
| ROC-AUC | 0.9949 |
| MCC | 0.9436 |
| FPR | 0.0169 |
| FNR | 0.0406 |
| TP | 1,795 |
| FP | 35 |
| TN | 2,030 |
| FN | 76 |

## 15. Threshold Selection

- Threshold: 0.4617879934803036
- Objective: Youden's J
- Selected on: validation set only
- Not reused from APK (APK threshold is 0.25)
- Test set was not used for threshold selection

## 16. Artifact Hashes

| Item | Value |
|------|-------|
| Model name | script_candidate |
| Model version | 0.1.0 |
| Artifact | `experiments/exp-009-script-model/exp-009-script-model.joblib` |
| Artifact SHA-256 | `c362608873cf754dbbf2d73ec41167eabb6085df9b68ff8e08810bf55d6e7fc2` |
| Sidecar | `experiments/exp-009-script-model/script_candidate.sidecar.json` |
| Schema ID | `26869606c400d673` |
| Schema version | 0.1.0 |
| Feature count | 55 |
| Model type | xgboost |
| is_active | false |
| experimental | true |

## 17. Model Routing

- **Compatibility matrix** (`malguard/ml/compatibility.py`): Added `"script"` entry with `supported_file_types = ("script",)`, `schema_version = "0.1.0"`. All other file types explicitly unsupported.
- **Executor** (`malguard/execution/executor.py`): `_predict()` routes `script` file type to `_predict_script()`, which uses the dedicated `ScriptInferenceService` (loaded lazily from `src/mobile/script_inference.py`).
- **No cross-routing**: Script is not routed through APK, Universal, PE, ELF, or PDF. All existing routing is unchanged.
- **Model not active**: `is_active = false`, `experimental = true`. The model is routable (compatibility record exists) but not invoked for verdicts until explicitly activated — same deployment gate as APK v0.3.0 and other experimental candidates.

## 18. GUI Integration

- `malguard/dashboard/templates/analysis_detail.html`: Added experimental script banner (same amber styling as APK) and script model status row, shown when `ml_result.model_name == 'script_candidate_v0.1.0'`.
- Disclaimer displayed: "Experimental static script malware assessment. Results are not a definitive malware verdict and may produce false positives or false negatives. Detection performance varies by script language and available validation data."
- Detected language, model name/version, probability, threshold, active features shown in the result detail.

## 19. Security Controls

- **No script execution**: `malguard/ml/script_features.py` is verified static-only (no `subprocess`, `os.system`, `exec`, `eval`, `compile`, `__import__`, `ctypes`, `importlib`, etc.).
- **Feature extraction is a pure function of bytes**: `extract_script_features(raw, filename)` performs no I/O, no interpreter calls, no subprocess.
- **Bounded processing**: 512 KiB scan cap prevents ReDoS and pathological input from causing unbounded cost.
- **SHA-256 identity**: Samples identified by SHA-256 of raw bytes.
- **No dynamic analysis**: No ADB, no emulator, no Docker, no interpreter invocation.

## 20. Known Limitations

| Limitation | Impact |
|------------|--------|
| PowerShell only | Only PowerShell has training coverage. Python, JavaScript, Batch, VBScript are detected by the static analyzer but receive no ML verdict from this candidate. |
| Experimental and inactive | `is_active = false`. Model is not invoked for production verdicts until explicitly activated. |
| Single dataset source | Training data comes from one Hugging Face dataset (`wwe123/Benign_and_malicious_PowerShell_scripts`). No independent corpus cross-validation. |
| No JavaScript/Python/Batch/VBScript training data | These languages use heuristic static analysis only; no AI model. |
| Dataset license unspecified | The Hugging Face dataset card does not explicitly state a license; treated as research-only. |
| No near-duplicate analysis | Only exact SHA-256 deduplication performed; near-duplicates/variants not analyzed. |

## 21. Remaining Blockers

1. **Model not activated**: `script_candidate v0.1.0` is `is_active = false`. Activation is a separate deployment decision with its own authority, rollback plan, and routing impact.
2. **No JavaScript corpus**: Phase 2 C identified the Mendeley JavaScript dataset (DOI 10.17632/3drdhrxjm7.1) but it is feature-only (SVMlight format), not raw source. Actual JavaScript source samples with trustworthy labels were not acquired.
3. **No Python/Batch/VBScript corpus**: No trustworthy labeled raw-source datasets were identified for these languages within the time budget.
4. **Dataset license**: Unspecified license on the Hugging Face dataset; confirm before any production deployment.

## Training and Inference Reproduction

### Training
The model was trained in a prior sprint (exp-009-script-model). Training code is not in the current `scripts/training/` directory; the trained artifact and sidecar exist at:
- `experiments/exp-009-script-model/exp-009-script-model.joblib`
- `experiments/exp-009-script-model/script_candidate.sidecar.json`

To retrain, a new training script would need to:
1. Extract `datasets/powershell/raw/ast_ps1_by_label.tar.gz`
2. Deduplicate by SHA-256, exclude label conflicts
3. Split stratified 70/15/15 with seed 20261006
4. Extract 55 features via `malguard.ml.script_features.extract_script_features`
5. Train XGBoost (n_estimators=400, max_depth=6, lr=0.3)
6. Select threshold by Youden's J on validation
7. Evaluate once on held-out test

### Inference
```python
import sys
sys.path.insert(0, 'src')
from pathlib import Path
from mobile.script_inference import ScriptInferenceService

svc = ScriptInferenceService()
result = svc.analyze(Path("sample.ps1"))
print(result.status, result.prediction, f"p={result.probability:.4f}", f"lang={result.detected_language}")
```

The service is also integrated into the executor (`malguard/execution/executor.py`) and served for `.ps1`, `.psm1`, `.psd1`, `.py`, `.js`, `.mjs`, `.cjs`, `.bat`, `.cmd`, `.vbs`, `.vbe` uploads through the `script` compatibility contract.

### Test Commands
```bash
# Script feature/schema tests
.venv/Scripts/python.exe -m pytest tests/unit/test_ml/test_script_candidate.py -q

# Script analyzer tests
.venv/Scripts/python.exe -m pytest tests/unit/test_analyzers/test_script_analyzer.py -q

# Compatibility matrix (includes script)
.venv/Scripts/python.exe -m pytest tests/unit/test_ml/test_compatibility_matrix.py -q

# All ML tests
.venv/Scripts/python.exe -m pytest tests/unit/test_ml/ -q
```
