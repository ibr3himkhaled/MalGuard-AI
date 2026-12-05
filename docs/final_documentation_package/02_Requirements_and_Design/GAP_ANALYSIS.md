# GAP ANALYSIS — MalGuard AI

**Audit date:** 2026-09-25
**Evidence convention:** every finding cites a file and line, an executed command, or a reproduced probe. Findings that could not be reproduced are explicitly marked **SUSPECTED**.

Severity definitions:
- **CRITICAL** — the application produces wrong/unsafe results, or cannot function.
- **HIGH** — major functionality missing, unreliable, or materially misleading to the user.
- **MEDIUM** — important incompleteness, performance, or maintainability defects.
- **LOW** — cosmetic, minor, optional.

---

## CRITICAL

### C1 — ML inference vector does not match the trained schema
- **Files:** `malguard/ml/engine.py:58-64`, `malguard/analyzers/*/features.py`, `models/*.json`
- **Evidence:** model `feature_names` = 231 names; PE analyzer produces 30 features with **7** name collisions, script 19→**2**, pdf 16→**2**, apk 15→**1**, archive 14→**1**. `_vectorize` zero-fills the rest. Probe: benign `Write-Host "hello world"` → `is_malicious=True`, confidence 0.5223; unrelated `.exe` and `.zip` inputs → identical confidence `0.32379400703133057`.
- **Root cause:** no schema contract between training (`train_universal.py:55-161`) and serving; zero-fill silently masks the mismatch.
- **Fix:** introduce a per-analyzer `FeatureSchema`; `MLEngine` must raise on mismatch instead of zero-filling; add a CI test asserting `analyzer.feature_names ⊇ model.feature_names`.
- **Depends on:** ML-remediation plan (`ML_AUDIT.md` §11).
- **Effort:** M (contract + PE analyzer alignment) / L (guard + test).

### C2 — One model applied to file types it never saw in training
- **Files:** `malguard/api/routes/analyze.py:68`, `train_universal.py:39`
- **Evidence:** `FILE_TYPES = ["Win32","Win64","Dot_Net","APK","PDF","ELF"]` — no scripts, no archives; `target_analyzer="universal"` is used for every upload.
- **Fix:** route only compatible formats to the model; return an explicit *"ML classification unavailable for this format"* state for the rest.
- **Effort:** S–M.

### C3 — Risk engine crashes with `NameError`
- **File:** `malguard/risk/engine.py:93`
- **Evidence (reproduced):** `risk_engine.compute({'dangerous_permissions': 3}, None)` → `NameError: name 'dangerous_permissions' is not defined`. The local variable is `dangerous_perms` (line 86).
- **Impact:** any APK/PDF reporting dangerous permissions makes the whole analysis fail; `_run_analysis` records it as a failed analysis with an empty result.
- **Fix:** use `dangerous_perms`. Add a regression test (none exists — `tests/unit/test_analyzers/test_risk_engine.py` never sets `dangerous_permissions`).
- **Effort:** S.

### C4 — Status polling returns 404 while an analysis is queued/processing
- **Files:** `malguard/api/analysis_store.py:125-127`, `malguard/api/routes/analyze.py:226-231`
- **Evidence (reproduced in isolation):** `store.create('abc'); store.get('abc')` → `None`; the route converts `None` → HTTP 404.
- **Impact:** there is no working way to poll progress. The frontend masks this with an empty `catch(err){}` (`upload.html:146`) and redirects after a fixed timeout.
- **Fix:** represent queued/processing explicitly (return `202` + status), or expose `task_queue.get_status()` on its own endpoint.
- **Effort:** S.

### C5 — No authentication or authorization anywhere
- **Files:** whole application; `grep 'Depends(|APIKey|OAuth' malguard/` → no matches
- **Evidence:** every endpoint — including full analysis history, file hashes and model activation — is reachable by anyone who can reach the port. `settings.secret_key` defaults to `change-this-in-production`.
- **Fix:** at minimum a shared-token/API-key middleware for `/api/v1/*`; proper user model only if multi-user is in scope.
- **Effort:** M.

### C6 — CPU-bound analysis blocks the asyncio event loop
- **Files:** `malguard/api/routes/analyze.py:43-131`, `malguard/analyzers/pe/features.py:38-60`
- **Evidence (measured):** PE feature extraction **12.61 s** and 90.4 MB peak for a 37.5 MB file; inference 50.1 ms; executed inside `async def` with no executor.
- **Impact:** during any large analysis the entire API (health, dashboard, other analyses) freezes. This is the most plausible cause of the reported historical system freezes.
- **Fix:** move analysis to a worker process with a bounded queue and per-job timeout (`settings.analysis_timeout_seconds` is defined but never enforced).
- **Effort:** M.

### C7 — Uploaded files are parsed inside the API process with no isolation
- **Files:** `malguard/api/routes/analyze.py:59`, analyzers (LIEF, `zipfile`, `tarfile`, `py7zr`, `rarfile`, `androguard`)
- **Evidence:** no sandbox, container, subprocess, or resource limit is applied; `security/limits.py` constants are never enforced (`PER_ANALYZER_MAX_SIZE`, `ANALYSIS_TIMEOUT` have no call sites).
- **Impact:** a crafted archive or malformed PE can crash or hang the whole service; this is the highest-risk security exposure in the project.
- **Fix:** run parsing in a restricted worker (separate process with memory/time limits at minimum, container for real isolation).
- **Effort:** L (process isolation) / M–L (container).
- **Note:** the archive analyzer currently reads **metadata only** (no extraction), which materially reduces zip-bomb risk — that property must be preserved.

---

## HIGH

### H1 — UI advertises SHAP; only global impurity importance exists
- **Files:** `malguard/dashboard/templates/analysis_detail.html:33,147-193`; `malguard/ml/explainability/shap_explainer.py` (never called)
- **Evidence:** panel titled "SHAP Feature Contribution" with signed "Output (Malware)"/"Benign" axes is fed by `ml_result.feature_importance` — unsigned `feature_importances_` values. A second panel titled "Entropy Analysis" prints importance weights as though they were entropy values (`:117-131`).
- **Fix:** either wire `SHAPExplainer` properly or rename the panels to "Global Feature Importance (impurity-based)" and add the correlation-vs-causation caveat.
- **Effort:** S (rename) / M (real SHAP).

### H2 — Dataset API reports fabricated health status
- **Files:** `malguard/api/routes/datasets.py:26,47`
- **Evidence:** `healthy=True` hardcoded; executed `validate()` for bodmas/drebin/powershell/contagio_pdf returns `status="unhealthy"`, `total_samples=0`.
- **Fix:** call `adapter.validate()` (cached) and map the real status.
- **Effort:** S.

### H3 — Upload progress is simulated and describes a non-existent ensemble
- **File:** `malguard/dashboard/templates/upload.html:117-147`
- **Evidence:** progress advances via `await sleep(400)` through fixed stages; stage text says `Ensemble: RF + XGBoost + LightGBM`, but only the single active XGBoost model ever runs (`ml/ensemble.py` has zero call sites). Real SSE exists (`api/routes/analyze.py:212`) and is never used.
- **Fix:** drive progress from the SSE endpoint (or polling once C4 is fixed) and state the actual model name.
- **Effort:** M.

### H4 — ML confidence is mis-described for benign predictions
- **File:** `malguard/risk/engine.py:35-46`
- **Evidence (reproduced):** with `MLResult(prediction=0, confidence=0.49, ...)` the finding reads *"predicted malware with 49% confidence"* and contributes 14.7 points.
- **Root cause:** `confidence` is `predict_proba()[0][1]` = P(malware) regardless of the predicted class; the description assumes class 1.
- **Fix:** report `P(predicted class)`; describe direction correctly; only add a positive risk contribution when class 1 is predicted (or document the alternative explicitly).
- **Effort:** S.

### H5 — APK analysis silently degrades to a single feature
- **Files:** `malguard/analyzers/apk/features.py:66-70`, environment
- **Evidence:** `from androguard.misc import AnalyzeAPK` → `ModuleNotFoundError: No module named 'androguard.util'`; package has no dist-info metadata; log line `androguard not installed; returning basic APK features` appears in `logs/malguard.log`. Only `file_size` survives.
- **Fix:** reinstall `androguard` cleanly and pin it; add a startup check that fails loudly instead of degrading.
- **Effort:** S.

### H6 — Database layer exists but is entirely unused
- **Files:** `malguard/db/**` (7 models, `session.py`, `base.py`), `alembic.ini`, `.gitignore:45`
- **Evidence:** `get_db`/`SessionLocal` have no call sites outside `db/session.py`; **no `migrations/versions/` directory**; `.gitignore` explicitly ignores it; docker-compose provisions Postgres which the app never connects to.
- **Fix:** either commit to SQL persistence (stop ignoring `versions/`, generate an initial migration, wire `analysis_store`) or remove `malguard/db/` and the Postgres service.
- **Effort:** M (either direction).

### H7 — Office document formats are not supported at all
- **Files:** `malguard/common/constants.py:44-58`
- **Evidence (reproduced):** uploading `doc.docx` → `422 {"detail":"Unsupported file type: .docx"}`. `.doc/.docx/.xls/.xlsx/.ppt/.pptx` are absent from `ALL_EXTENSIONS`.
- **Fix:** add an office analyzer (OLE/OPCF structural checks, macro presence, external relationships) or state honestly in the UI that Office files are unsupported.
- **Effort:** L for a real analyzer / S for an honest message.

### H8 — `.msi` is accepted but cannot be analysed
- **Files:** `malguard/common/constants.py:45`, `malguard/analyzers/pe/features.py:123-129`
- **Evidence (reproduced):** `lief.parse()` on a compound-file header returns `None` → `extract_pe_features` returns the all-zero default set.
- **Fix:** detect MSI separately (CFB header `\xd0\xcf\x11\xe0`), implement MSI-specific extraction or reject with an informative message.
- **Effort:** S–M.

### H9 — Training and reported metrics are not reproducible
- **Files:** `train_universal.py:38,374,395,400`; `models/*.json`
- **Evidence:** `DATA_DIR = Path("E:/EMBER2024")` does not exist; `datasets/ember2024/pe/` empty; `training_log.txt` is 0 bytes; no lockfile or pinned versions; no dataset hash recorded with the metrics.
- **Fix:** recover PE data, pin dependencies, write a training manifest (data hash, commit, hyperparameters) alongside every model.
- **Effort:** M.

### H10 — 1.4 GB Random Forest artifact
- **File:** `models/random_forest_v1.0.joblib` (1,409,295 KB)
- **Evidence:** file size on disk.
- **Impact:** loading it on a 16 GB host alongside the OS and server risks heavy swapping; it is also not the active model.
- **Fix:** keep only the active model + one lightweight alternative locally; store the rest as release artifacts.
- **Effort:** S.

### H11 — Hardcoded, unverifiable performance claim in the UI
- **File:** `malguard/dashboard/templates/base.html:98`
- **Evidence:** footer states `XGBoost 99.19%`. Recorded metrics are accuracy **96.22 %** and AUC-ROC **99.45 %** — neither equals 99.19 %.
- **Fix:** render the active model's real metrics from the registry.
- **Effort:** S.

### H12 — Model page references a script that does not exist
- **File:** `malguard/dashboard/templates/models.html` (empty state)
- **Evidence:** instructs `python scripts/train_all_models.py`; `scripts/` contains only notebook-patching utilities.
- **Fix:** correct the instruction to the real entry point once one exists.
- **Effort:** S.

### H13 — Quarantine is never used
- **Files:** `malguard/security/quarantine.py`, `quarantine/` (empty)
- **Evidence:** `quarantine_manager` has no call sites; uploaded files are deleted in `_run_analysis.finally` (`analyze.py:130-131`), never quarantined.
- **Fix:** quarantine on malicious verdict (after C1 is fixed — quarantining on a currently meaningless verdict would be harmful), or remove the module.
- **Effort:** S.

### H14 — Rate limiting configured but not implemented
- **Files:** `config/settings.py:34` (`rate_limit_per_minute: int = 30`)
- **Evidence:** no middleware, no `slowapi`, no token bucket anywhere.
- **Fix:** implement per-IP token bucket on `/api/v1/analyze/*`.
- **Effort:** S.

---

## MEDIUM

| ID | Finding | Files / Evidence | Fix | Effort |
| --- | --- | --- | --- | --- |
| M1 | ML failures are silently swallowed — `except Exception: pass` hides missing/corrupt models from users and logs | `api/routes/analyze.py:66-72`, `analyzers/*/analyzer.py` | log + surface as `ml_result=None` with reason | S |
| M2 | Risk level `unknown` is unreachable; failed analyses get score `0.0` / level `low`, i.e. "safe" | `risk/engine.py:246-253`; reproduced `compute({}, None)` → `0.0 low` | add an `insufficient evidence` / `error` state | S |
| M3 | Risk weights are undocumented; the ×1.5 malware / ×1.0 benign multiplier systematically penalises files already flagged and rewards files the model calls benign | `common/constants.py:67-69`, `risk/engine.py:241-244` | document and justify weights; separate "detection" from "severity" | M |
| M4 | PE feature extraction is O(n) in pure Python with 256 full passes for entropy | `analyzers/pe/features.py:38-60`; measured 12.61 s / 37.5 MB | vectorise with `numpy.bincount`, read once | M |
| M5 | Feature importance rebuilt on every prediction (50 ms/call) | `ml/engine.py:28` | cache at registration | S |
| M6 | ~9 GB of byte-identical dataset duplication | SHA-256 equality of `apk/raw` vs `apk/flat` | keep one copy | S |
| M7 | `setup_logging()` appends handlers on every call → duplicated log lines | `common/utils/logger.py:10-24`; observed repeated lines in `logs/malguard.log` | guard with `if not root.handlers` | S |
| M8 | No `.dockerignore` → build context includes `.venv/` + 13.4 GB datasets; `pip install .` runs before source copy | `Dockerfile:5-7` | add `.dockerignore`, reorder | S |
| M9 | docker-compose provisions Postgres/Redis that the application never uses | `docker-compose.yml` | remove or wire up | S |
| M10 | `BenchmarkFramework` is dead and binds `X_test` to the `X_val` parameter | `ml/benchmarking/benchmark_framework.py:39` | fix signature or delete | S |
| M11 | `EnsembleClassifier` is dead code while the UI advertises an ensemble | `ml/ensemble.py`, `upload.html:129` | wire or remove the claim | S |
| M12 | Empty static directories; `config/feature_configs/pe_features.yaml` and `config/logging.yaml` never read | `dashboard/static/{assets,css,js}`, `config/` | delete or use | S |
| M13 | Archive limits (`max_archive_depth`, `max_decompression_ratio`) defined but never enforced | `security/limits.py:21-29` — no call sites | enforce in archive analyzer | S |
| M14 | `_extract_urls` reads the entire APK into RAM (≤200 MB) | `analyzers/apk/features.py:117-127` | stream / cap read size | S |
| M15 | `/dashboard/history` reuses the reports template; no distinct history view, no pagination | `dashboard/routes.py:119-129` | dedicated paginated view | M |
| M16 | Missing pages: Analysis Results (standalone), Dataset Management, Settings, System Health | inventory §3.10 | add per spec §11 | M |
| M17 | Upload page claims "Max size: 100 MB" (config: 200 MB) and "Files are auto-deleted after 24 hours" (no such job; files are deleted post-analysis) | `upload.html:65`, `config/settings.py:31` | correct the text | S |
| M18 | `models.html` claims models are "trained on all file types … scripts & archives" | `models.html:6` | correct wording | S |
| M19 | `analysis_store` persists `"features": {}` — features lost on reload, blocking any post-hoc explanation | `api/analysis_store.py:81` | persist features (or a compact subset) | S |
| M20 | Uploads read fully into RAM before the size check | `api/routes/analyze.py:136,170` | chunked read with early abort | M |
| M21 | `ReportResponse.report_path` leaks absolute server paths | `api/routes/reports.py:26` | return a download URL instead | S |
| M22 | No retention/deletion policy for analyses, reports, or model artifacts | — | configurable TTL | M |
| M23 | No idempotency: the same SHA-256 uploaded twice creates two analyses | `api/routes/analyze.py:140-149` | hash-keyed lookup | S |
| M24 | Health endpoint is static and never checks model/disk/DB/dataset | `api/routes/health.py` | real dependency checks | S |
| M25 | Three mutually incompatible feature schemas coexist (231 / 2568 / analyzer-native) | `models/*.json`, `ember2024_adapter.py:245`, analyzers | unify (root cause of C1) | L |
| M26 | `imblearn` missing and undeclared → `datasets/pipeline/balancer.py` unimportable | import smoke test | install or delete | S |
| M27 | `rarfile` cannot extract on this machine (`unrar`/`7z`/`bsdtar` all absent) | `shutil.which` → all `None` | document as unsupported or bundle a tool | S |
| M28 | `python-magic`, `celery`, `redis`, `aiofiles` declared and installed but never used | grep → 0 matches | remove from deps or use | S |
| M29 | SSE endpoint subscribes after completion may already have happened → no replay | `core/events.py:33-47` | publish current state on subscribe | S |
| M30 | Two ML evaluation sites per analysis; analyzer-level one always fails | `analyzers/*/analyzer.py` vs `analyze.py:68` | single pipeline (see `ARCHITECTURE_REVIEW.md` A1) | M |
| M31 | No train/test hash de-duplication despite `deduplicator.py` existing | `train_universal.py`, `datasets/pipeline/deduplicator.py` | wire it | S |
| M32 | Coverage is unmeasured (`pytest-cov` installed, never invoked) | — | add `--cov` to the test command | S |

---

## LOW

| ID | Finding | Evidence | Effort |
| --- | --- | --- | --- |
| L1 | No `README.md`, no version control, no CI | no `.git`, no `.github/` | S |
| L2 | `ruff`/`mypy` declared but not installed | `python -m ruff` → no module | S |
| L3 | Two overlapping entry points launch the same app (`main.py`, `run.py`); both enable auto-reload whenever `debug=true`, which is the current `.env` value | `main.py:13`, `run.py:31-44`, `.env` | S |
| L4 | Decorative `Math.random()` sparkline in reports table | `reports.html:131` | S |
| L5 | 9 dead one-off scripts in `scripts/`, 0-byte log stubs, orphan `.pyc` at repo root | inventory §4 | S |
| L6 | `train_full_apk.py` references a notebook/pipeline that no longer exists | repo root | S |
| L7 | `malguard.egg-info/`, `.pytest_cache/` committed to the working tree | directory listing | S |
| L8 | `docker-compose.yml` uses obsolete `version: "3.9"` key | file line 1 | S |
| L9 | Duplicate response-mapping implementations with subtly different severity handling | `analyze.py:253-257` vs `dashboard/routes.py:174-178` | S |
| L10 | `GET /api/v1/models/{target_analyzer}` is a greedy catch-all route | `api/routes/models.py:20` | S |
| L11 | `_load_latest` sorts versions as strings → `v10.0` < `v2.0` ordering bug | `model_registry.py:190` | S |
| L12 | `import json` placed after the nested generator that uses it | `analyze.py:216-218` | S |
| L13 | Footer claims "5 Formats" while 19 extensions are accepted | `base.html:102`, `constants.py:44-58` | S |
| L14 | `ML_WEIGHT` constant defined and never used | `common/constants.py:69` | S |
| L15 | `tests/fixtures/{samples,models,datasets}` directories exist but are empty | directory listing | S |

---

## Functional Completeness Matrix (primary workflow)

| Stage | Status | Evidence |
| --- | --- | --- |
| File Upload | **WORKING** | reproduced POST → 200 |
| File Validation | **PARTIAL** | extension/size/traversal enforced; structural validation never invoked (`analyzer_router.analyze` ignores `validation`) |
| File Type Detection | **PARTIAL** | extension-first; magic bytes only for unknown extensions; MIME derived from extension |
| Analyzer Selection | **WORKING** | 5 analyzers dispatched correctly (reproduced: script/pe/archive typed correctly) |
| Feature Extraction | **PARTIAL** | PE/PDF/script/archive work; **APK degraded to 1 feature**; MSI all-zero; Office unsupported |
| ML Inference | **RUNS BUT INVALID** | C1, C2 |
| Risk Analysis | **BROKEN for some inputs** | C3 `NameError`; H4 misleading ML factor; M2 no "unknown" state |
| Results Generation | **WORKING** | API + detail page render real data |
| Report Generation | **PARTIAL** | PDF generated (2 artifacts verified); missing model version, recommendations, disclaimer; M21 path leak |
| Analysis History | **PARTIAL** | JSON store works; **404 while running** (C4); no pagination, no filters server-side |
| Failure handling | **PARTIAL** | exceptions are caught and recorded; but users see `status=failed` with `risk_level=low`, and ML failures are invisible (M1) |

**Malformed / invalid input handling (reproduced):**
- Unsupported extension → 422 with structured error ✔
- 66-byte `MZ` stub → completes with defaults ✔ (but ML still emits a prediction on a zero vector ✘)
- Non-existent file in analyzer (from tests) → warning logged, defaults returned ✔
- Corrupted PE → LIEF prints warnings to stderr, analysis completes ✔
- Corrupted archive → caught, logged, defaults returned ✔
