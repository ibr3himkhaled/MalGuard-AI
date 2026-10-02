# MACHINE LEARNING AUDIT — MalGuard AI

**Audit date:** 2026-09-25
**Rule applied:** no metric in this document is inferred. Values are either read from a model artifact, reproduced by running code, or explicitly marked **UNKNOWN**.

---

## 1. Executive Conclusion

The ML subsystem **loads and executes without erroring**, but it does not produce valid malware predictions, because the feature vector built at inference time is not the feature vector the models were trained on.

This is the single most consequential defect in the project. Every downstream artefact — the "Malware / Benign" badge, the risk score, the "confidence" percentage, the PDF report verdict, and the dashboard threat counters — inherits it.

---

## 2. Registered Model Artifacts

Source: `models/*.json` metadata sidecars, read directly.

| Model | File | Size | `target_analyzer` | Active | Accuracy | AUC-ROC | F1 | Precision | Recall | MCC | ms/sample | TP/FP/TN/FN |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| XGBoost | `xgboost_v1.0.joblib` | 4.1 MB | `universal` | **YES** | 0.96218 | 0.99447 | 0.96193 | 0.96855 | 0.95539 | 0.92446 | 0.00170 | 578966 / 18798 / 587202 / 27034 |
| LightGBM | `lightgbm_v1.0.joblib` | 1.0 MB | `universal` | no | 0.94906 | 0.99092 | 0.94853 | 0.95852 | 0.93874 | 0.89831 | 0.00527 | 568876 / 24616 / 581384 / 37124 |
| Random Forest | `random_forest_v1.0.joblib` | **1.4 GB** | `universal` | no | 0.96211 | 0.99379 | 0.96182 | 0.96936 | 0.95440 | 0.92434 | 0.01788 | 578364 / 18282 / 587718 / 27636 |

Test-set size implied by the confusion matrices: **1,212,000 samples** for all three models (consistent across models ⇒ same split).

**Provenance of these numbers:** written by `train_universal.py:412-425` during a previous training run. They are *recorded*, not *reproduced*. See §7 for why they cannot currently be reproduced.

**Not implemented as trained artifacts:** Logistic Regression and SVM exist as wrapper classes (`ml/models/logistic_regression.py`, `svm_model.py`) but **no `logistic_regression_v*.joblib` or `svm_v*.joblib` exists in `models/`** and neither is referenced by any training script in the repository. Status: **code present, never trained, never registered.**

---

## 3. Feature-Schema Mismatch (CRITICAL)

### 3.1 The model's expected schema

`models/xgboost_v1.0.json → feature_names` contains **231 names**, produced by `flatten_features()` in `train_universal.py:55-161` from the EMBER2024 (thrember feature v3) JSONL structure:

```
file_size, entropy, is_pe, start_byte,
hist_0..hist_63, hist_mean/std/max/min,
bent_0..bent_63, bent_mean/std/max/min,
num_strings, avg_string_length, printable_count, string_entropy, pdist_0..9,
str_http://, str_download, str_password, ..., unique_str_count,
num_datadirs, dd_0_size..dd_15_virtual,
machine, num_sections, timestamp, pe_magic, subsystem, dll_chars, image_base,
section_align, file_align, size_of_image, size_of_headers, checksum,
num_sections_real, sec_0_size..sec_4_entropy, vc_0..4_size, overlay_size,
num_imports, num_import_functions, num_exports,
ac_num_certs, ac_self_signed, ac_parse_error,
num_rich_entries, num_pe_warnings, ...
```

### 3.2 What the analyzers actually produce

Measured by importing each extractor and intersecting with `set(model['feature_names'])`:

| Analyzer | Features produced | Name overlap with model schema | Overlapping names |
| --- | --- | --- | --- |
| `extract_pe_features` | 30 | **7** | `file_size`, `entropy`, `num_sections`, `subsystem`, `image_base`, `num_imports`, `num_exports` |
| `extract_script_features` | 19 | **2** | `entropy`, `file_size` |
| `extract_pdf_features` | 16 | **2** | `entropy`, `file_size` |
| `extract_apk_features` | 15 | **1** | `file_size` |
| `extract_archive_features` | 14 | **1** | `file_size` |

`MLEngine._vectorize` (`ml/engine.py:58-64`) allocates `np.zeros(231)` and writes only those overlapping keys. **Between 97 % and 99.6 % of every input vector is a hard-coded zero.**

### 3.3 Reproduced consequence

Controlled in-process probe against the live API (probe artefacts reverted afterwards):

| Uploaded file | Result returned |
| --- | --- |
| `Write-Host "hello world"` saved as `.ps1` | `is_malicious=True`, confidence **0.5223**, model `xgboost`, risk 23.5 / **low** |
| Obfuscated IEX + `DownloadString("http://evil.com/...")` `.ps1` | `is_malicious=True`, confidence **0.8173**, risk 98.2 / critical |
| 66-byte `MZ` stub `.exe` | `is_malicious=False`, confidence **0.32379** |
| ZIP containing `payload.exe` + `doc.pdf` | `is_malicious=False`, confidence **0.32379** *(identical to 16 significant digits)* |

Two structurally unrelated inputs producing an **identical** probability confirms they resolve to the same (effectively constant) region of the model's input space. A trivially benign script is classified malicious.

**Additional cross-check:** a PE analyzer run on a real 37.5 MB executable produced 30 features, of which 7 are consumed — i.e. even for PE files, the intended format, the model sees a ~97 % zero vector.

### 3.4 Secondary schema mismatch: `target_analyzer`

`_run_analysis` calls `ml_engine.predict(result.features, target_analyzer="universal")` (`api/routes/analyze.py:68`) for **every** file type. Simultaneously each analyzer calls `self.ml_engine.predict(features, target_analyzer=self.file_type)` (e.g. `analyzers/pe/analyzer.py:45`) — and since no model is registered for `"pe"`, `"apk"`, `"pdf"`, `"script"` or `"archive"`, that call raises `ModelNotFound`, is swallowed by `except Exception: ml_result = None`, and the value is then overwritten anyway.

There are therefore **two ML evaluation sites per analysis, one of which always fails silently.**

### 3.5 Training-domain mismatch

`train_universal.py:39` declares the training file types:

```python
FILE_TYPES = ["Win32", "Win64", "Dot_Net", "APK", "PDF", "ELF"]
```

There is **no script class and no archive class** in EMBER2024. The "universal" model has never seen a `.ps1`, `.bat`, `.zip` or `.7z` in training, yet it is the only model applied to them. Even with a perfectly aligned feature vector, its output on scripts and archives would be out-of-domain.

---

## 4. Inference Quality & Performance

Measured on this machine (Windows, i5-12400F class, `.venv`):

| Operation | Measurement |
| --- | --- |
| PE feature extraction, 37.5 MB file | **12.61 s**, peak traced allocation **90.4 MB** |
| `MLEngine.predict()` (incl. `get_feature_importance()`) | **50.1 ms per call** |
| Model load (XGBoost) | sub-second |
| Model load (Random Forest, 1.4 GB joblib) | **not attempted** — realistic OOM pressure on a 16 GB machine |

Root cause of the 50 ms: `MLEngine.predict` calls `model.get_feature_importance()` on **every prediction**, which rebuilds a 231-entry dict from `feature_importances_`. Feature importance is a static property of the model and should be computed once at registration.

Root cause of the 12.61 s: `_shannon_entropy` and `_compute_byte_histogram` (`analyzers/pe/features.py:38-60`) both iterate over **every byte of the file in pure Python** (`data.count(x)` for x in 0..255 is itself a full pass → the entropy function performs 256 full passes over the data).

---

## 5. Evaluation Integrity Review

| Check | Finding |
| --- | --- |
| Data leakage | **Cannot be verified from the repository.** `train_universal.py:259` uses `train_test_split(..., test_size=0.1, stratify=...)` on the *training* pool for validation, and evaluates on a separate `*_test.jsonl` pool — that structure is sound. However there is **no SHA-256 de-duplication between train and test**, and `malguard/datasets/pipeline/deduplicator.py` (written for this purpose) is never called by any training script |
| Class imbalance | Handled by stratification only; no class weights, no resampling. EMBER2024 label distribution is **UNKNOWN** to this audit because the PE data is absent |
| Overfitting | Early stopping is configured for XGB (`early_stopping_rounds=30`) and LGBM; RandomForest has none. Train-vs-test gap is **UNKNOWN** — no training log survives (`training_log.txt` is 0 bytes) |
| Underfitting | Not assessable |
| Calibration | **Absent.** No `CalibratedClassifierCV`, no Platt/Isotonic scaling anywhere in the repo. `predict_proba` output is surfaced directly as "Confidence" in the UI, the API and the PDF |
| Evaluation correctness | Metrics are computed on a held-out `*_test.jsonl` split. **Time-based leakage is plausible**: EMBER2024 files are named by week (`2023-09-24_2023-09-30_..._APK_train.jsonl` … `2024-12-08_2024-12-14_..._test.jsonl`) and the split is *chronological*, which is the correct choice. For PE, `train_universal.py` globs `*_train.jsonl`/`*_test.jsonl` — the same convention — so this appears correct |
| Feature consistency train vs inference | **FAILS** — §3 |
| Contamination | **UNKNOWN.** No hash-based dedup is performed between train and test in `train_universal.py` |
| Uncertainty reporting | None; no confidence intervals, no cross-validation in the actual training path (`BenchmarkFramework._cross_validate` exists but is dead code) |

### 5.1 Dead evaluation infrastructure

`malguard/ml/benchmarking/benchmark_framework.py` would provide 5-fold stratified CV, but:

- it is never called by anything;
- `pipeline.run(X_train, y_train, X_test, y_test)` (line 39) binds the **test** set to the `X_val` parameter, so all `val_*` metrics would actually be test metrics.

`malguard/ml/training/pipeline.py` computes a genuinely good metric set (accuracy, precision, recall, F1, MCC, ROC-AUC, PR-AUC, log-loss, inference speed) — but is only invoked from the dead benchmark path and one synthetic unit test.

---

## 6. Training Reproducibility

| Requirement | Status |
| --- | --- |
| Training data available | **NO.** `train_universal.py:38` → `DATA_DIR = Path("E:/EMBER2024")`; drive/path not present. `datasets/ember2024/pe/` is empty |
| Hardcoded output paths | `train_universal.py:374, 395, 400` → `D:/MalGuard/...` (works only on this machine) |
| Dependency versions pinned | **No.** `pyproject.toml` uses `>=` ranges; no lockfile, no `requirements.txt`, no conda env export |
| Random seeds | `random_state=42` set for split and all three estimators — good |
| Training log | `training_log.txt` and `training_err.txt` are **0 bytes** |
| Notebook reproducibility | `colab_train_ember2024.ipynb` is the most viable path: it reads `datasets/ember2024/{file_type}` (relative), registers only `apk` and `pdf`, and contains saved outputs. It does **not** cover PE, and it uses `train_test_split` rather than the dataset's own chronological split |
| Model → app contract | Registry stores `feature_names` in the sidecar — the mechanism to enforce §3 exists and is simply never checked |

**Conclusion:** the published metrics (§2) cannot be regenerated from this repository today.

---

## 7. Where the Model Was (Probably) Trained

Evidence supporting "trained externally, then copied in":

- Confusion-matrix totals of exactly 1,212,000 test samples across all three models.
- `datasets/ember2024/apk/flat/X_train.dat` (4.17 GB) and `X_test.dat` (963 MB) exist — thrember vectorized output for **APK only**, but the registered model's `feature_names` come from `flatten_features()` (JSONL flattening), not from `thrember.PEFeatureExtractor` output (which would be named `f0..f2567`).
- `Ember2024Adapter.metadata()` reports `feature_names=[f"f{i}" ...]` with `n_features=2568`, i.e. **the adapter's declared schema does not match the registered model's 231-name schema either.**

So there are **three mutually incompatible feature schemas** in the project:

1. `models/*.json` → 231 hand-flattened names (used at inference, mis-fed)
2. `Ember2024Adapter` → 2568 `f{i}` names (thrember vector, used by dataset loader)
3. Analyzers → 14–30 domain-specific names (actually produced at inference)

---

## 8. Explainability

| Capability | Status | Evidence |
| --- | --- | --- |
| SHAP local explanation | **Dead code** | `ml/explainability/shap_explainer.py` defines `SHAPExplainer.explain()`; `grep` finds no caller |
| Global feature importance | **Works** | `ml/engine.py:28` → `ModelRecord.get_feature_importance()` → top-20 per prediction |
| UI presentation | **Mislabelled** | `analysis_detail.html:33` renders a panel titled **"SHAP Feature Contribution"** with signed "Output (Malware)" / "Benign" axes, fed by **unsigned impurity importances** (`analysis_detail.html:147-193`). All values are ≥ 0, so every bar renders red |
| "Entropy Analysis" panel | **Mislabelled** | `analysis_detail.html:117-131` prints `feature_importance['entropy']`, `['file_size']`, `['num_sections']` — these are *importance weights*, not entropy/size values |
| Correlation vs. causation wording | Unsafe | UI and PDF present importance as evidence of behaviour without any caveat |

Because of §3, even the global importance shown is importance *of the trained model*, which has no relationship to the features the current input actually carries.

---

## 9. Model Registry Assessment

| Aspect | Status |
| --- | --- |
| Versioned artifacts + JSON sidecar | Works |
| Activation flag per `target_analyzer` | Works (`xgboost` active for `universal`) |
| `activate()` clears the in-process cache | Works — but only for the `ModelRegistry` instance that called it; the `MLEngine` inside `analyze.py` and the `ModelRegistry` inside `models.py` hold separate caches |
| `_load_latest()` sorts versions as **strings** (`model_registry.py:190`) | Will order `v10.0` before `v2.0` — latent bug |
| Integrity (hash of artifact) | Not recorded |
| Provenance (dataset, commit, date, hyperparameters) | Not recorded — only scalar metrics |
| Safe loading | `joblib.load` of arbitrary files — see `SECURITY_AUDIT.md` §6 |

---

## 10. ML Findings Summary

| ID | Severity | Finding | Evidence |
| --- | --- | --- | --- |
| **ML-1** | CRITICAL | Inference feature vector does not match training schema (1–7 of 231 features populated) | §3.1–3.3 |
| **ML-2** | CRITICAL | One "universal" model applied to file types absent from its training distribution (scripts, archives) | `train_universal.py:39`, `analyze.py:68` |
| **ML-3** | HIGH | Two ML evaluation sites per analysis; the analyzer-level one always raises `ModelNotFound` and is swallowed | `analyzers/*/analyzer.py` + `analyze.py:66-72` |
| **ML-4** | HIGH | `predict_proba` presented as calibrated "Confidence" with no calibration step | §5 |
| **ML-5** | HIGH | Training not reproducible: `E:/EMBER2024` absent, PE data empty, no lockfile, 0-byte logs | §6 |
| **ML-6** | HIGH | Reported metrics cannot be verified; no artifact records dataset hash/commit/hyperparameters | §2, §6 |
| **ML-7** | MEDIUM | SHAP module dead while UI advertises SHAP | §8 |
| **ML-8** | MEDIUM | 50 ms inference caused by per-call importance rebuild | §4 |
| **ML-9** | MEDIUM | Three mutually incompatible feature schemas coexist | §7 |
| **ML-10** | MEDIUM | Logistic Regression & SVM: code only, never trained or registered | §2 |
| **ML-11** | MEDIUM | `BenchmarkFramework` dead and mis-binds test → val parameter | §5.1 |
| **ML-12** | MEDIUM | 1.4 GB RandomForest artifact is impractical on a 16 GB host | §4 |
| **ML-13** | LOW | `_load_latest` string-sorts versions | §9 |
| **ML-14** | LOW | No train/test hash de-duplication despite `deduplicator.py` existing | §5 |

---

## 11. Recommended ML Remediation Order

1. **Define a single, versioned feature schema per analyzer** and store it with the model. Make `MLEngine` refuse to run on mismatch (raise, not zero-fill).
2. **Retrain per file-type family**, or explicitly restrict the app to formats the model supports and return *"ML classification not available for this format"* for the rest — never a fabricated prediction.
3. **Align the PE analyzer to the EMBER/thrember feature extractor** (thrember is already installed and is what the adapter uses) so the 231-name schema can actually be populated from a local file.
4. **Persist provenance** with every model: dataset name + version + hash, code commit, hyperparameters, split strategy, dependency versions.
5. **Add probability calibration** (isotonic/Platt on a validation split) before any number is labelled "confidence".
6. **Add the contract test**: `set(analyzer.feature_names) ⊇ set(model.feature_names)` must hold; make it a CI gate.
7. Only then re-benchmark RF / XGB / LGBM / LR / SVM with a shared, documented protocol and per-dataset results.
