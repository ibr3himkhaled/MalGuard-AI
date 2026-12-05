# PROJECT INVENTORY — MalGuard AI

**Audit date:** 2026-09-25
**Scope:** Read-only discovery of the existing codebase. No source files were modified during this phase.
**Evidence method:** Direct file inspection, import smoke tests, `pytest` execution, and controlled in-process API probes (probe artifacts were reverted; `data/analyses.json` restored from backup).

---

## 1. Environment Snapshot

| Item | Value |
| --- | --- |
| Working directory | `D:\MalGuard` |
| Version control | **Not a git repository** (no `.git`) |
| Documentation | **No `README.md`, no `docs/` prior to this audit** |
| Python runtime | 3.12.0 (`D:\MalGuard\.venv`) |
| Declared Python | `>=3.11` (`pyproject.toml:5`), Docker image uses 3.11 |
| Package manager | setuptools via `pyproject.toml` (editable install present: `malguard.egg-info/`) |
| Test runner | pytest 9.1.1 — **98 tests collected, 98 passed, 0 failed** (4.76 s) |
| Lint/type tools | `ruff` and `mypy` declared in `pyproject.toml` — **not installed in the venv** |
| Total dataset footprint | **13.42 GB** under `datasets/` |
| Trained model footprint | **~1.42 GB** under `models/` (dominated by `random_forest_v1.0.joblib`) |

### 1.1 Installed vs. Declared Dependencies

`pyproject.toml` declares 24 runtime dependencies. Findings:

| Dependency | Status | Evidence |
| --- | --- | --- |
| `androguard>=3.4.0` | **Broken install** | Package directory exists but has no dist-info metadata; `import androguard` succeeds, `from androguard.misc import AnalyzeAPK` raises `ModuleNotFoundError: No module named 'androguard.util'` |
| `imblearn` (imbalanced-learn) | **Missing, not declared** | `malguard/datasets/pipeline/balancer.py:4` imports it; module import fails. This was already flagged in `REFACTORING_PLAN.md:80` and never fixed |
| `python-magic>=0.4.27` | Installed, **never imported** | `grep 'import magic' malguard/**` → 0 matches; MIME detection is extension-based (`malguard/core/file_type_detector.py:60`) |
| `celery`, `redis` | Installed, **never imported** | 0 matches in application code |
| `aiofiles` | Installed, **never imported** | 0 matches |
| `lief` | Installed as **1.0.0**, declared `>=0.14.1` | Major-version drift from the API the code was written against |
| `ruff`, `mypy` | Declared in `[dev]`, **not installed** | `python -m ruff` → `No module named ruff` |

### 1.2 Import Smoke Test

Walked every module under `malguard.*`:

```
modules with import errors: 2
  ('malguard.datasets.pipeline.balancer', 'ModuleNotFoundError', 'No module named imblearn')
  ('malguard.db.migrations.env', 'AttributeError', "module 'alembic.context' has no attribute 'config'")
```

The second failure is expected outside the Alembic CLI runtime. The first is a real defect.

---

## 2. Existing Architecture Diagram (as implemented)

```mermaid
flowchart TB
    subgraph Client["Browser (Jinja2 + Tailwind CDN + Chart.js + HTMX loaded)"]
        UI["Dashboard templates<br/>index / upload / analysis_detail<br/>reports = history / models / about"]
    end

    subgraph API["FastAPI — malguard/api/server.py"]
        R1["GET /dashboard/* (server-rendered)"]
        R2["POST /api/v1/analyze/upload<br/>POST /api/v1/analyze/analyze"]
        R3["GET /api/v1/analyze/{id}<br/>GET /api/v1/analyze/{id}/stream (SSE)"]
        R4["GET/POST /api/v1/models/*"]
        R5["GET /api/v1/datasets/*"]
        R6["GET /api/v1/reports/*"]
        R7["GET /api/v1/health"]
    end

    UI -->|"fetch() + fake sleep()-driven progress"| R2
    UI --> R1
    R2 --> SAN["security/upload_sanitizer.py<br/>extension + size + path-traversal"]
    SAN --> DET["core/file_type_detector.py<br/>extension first, magic bytes only as fallback"]
    DET -->|"writes file to uploads/"| BG["BackgroundTasks<br/>_run_analysis() — async, but runs CPU work inline"]
    BG --> ROUTER["core/analyzer_router.py"]
    BG --> STORE["api/analysis_store.py<br/>in-memory dict + data/analyses.json"]
    BG --> TASKQ["core/task_queue.py — in-memory status"]
    BG --> EV["core/events.py — in-process SSE bus"]

    subgraph Analyzers["malguard/analyzers/ (static feature extractors)"]
        PE["pe/ — LIEF, 30 features"]
        APK["apk/ — androguard, 15 features<br/>(BROKEN: silently degrades to 1)"]
        PDF["pdf/ — regex on raw bytes, 16 features"]
        SCR["script/ — regex, 19 features"]
        ARC["archive/ — zipfile/rarfile/py7zr/tarfile metadata, 14 features"]
    end

    ROUTER --> PE & APK & PDF & SCR & ARC

    subgraph ML["ML — malguard/ml/"]
        ENG["ml/engine.py MLEngine<br/>target_analyzer='universal'"]
        REG["ml/registry/model_registry.py<br/>joblib + JSON sidecar"]
        MDL["models/*_v1.0.joblib + .json<br/>xgboost ACTIVE, rf, lightgbm"]
        SHAP["ml/explainability/shap_explainer.py<br/>DEAD CODE — never called"]
        ENS["ml/ensemble.py<br/>DEAD CODE"]
        BENCH["ml/benchmarking/, ml/training/, ml/models/*<br/>DEAD CODE (never called by app)"]
    end

    BG --> ENG --> REG --> MDL

    subgraph Risk["Risk — malguard/risk/"]
        RE["risk/engine.py — heuristic additive score<br/>+ ML confidence × 30, ×1.5 if malware"]
        RX["risk/explainer.py — text summary"]
    end

    BG --> RE --> RX

    subgraph Unused["Declared but NOT wired in"]
        DB["db/ — 7 SQLAlchemy models, get_db(),<br/>alembic with NO versions/"]
        QUAR["security/quarantine.py"]
        CEL["celery / redis / rate limiting"]
        AUTH["authentication / authorization — does not exist"]
        DSPIPE["datasets/pipeline/* (balancer fails to import)"]
    end

    R6 --> REPORT["report/generator.py — reportlab PDF"]
    REPORT --> STORE
    UI --> R3
    R3 -.->|"unused by the frontend"| EV
```

---

## 3. Component Inventory

Status legend: **WORKING** · **PARTIAL** · **BROKEN** · **DEAD** (code exists, never invoked) · **MISSING**

### 3.1 Application Entry & Configuration

| Component | Path | Purpose | Status | Dependencies | Known issues |
| --- | --- | --- | --- | --- | --- |
| Uvicorn launcher | `main.py`, `run.py` | Start API server | WORKING | uvicorn, config.settings | `run.py` re-executes inside `.venv` — good; `main.py` does not, so `python main.py` outside the venv fails |
| Settings | `config/settings.py` | pydantic-settings, `MALGUARD_` prefix | WORKING | pydantic-settings, `.env` | `secret_key` default `change-this-in-production` (`.env` identical to `.env.example`, no real secrets committed) |
| Logging | `config/logging.yaml`, `malguard/common/utils/logger.py` | File + console handlers | PARTIAL | — | `setup_logging()` appends handlers on every call without clearing → duplicated log lines observed in `logs/malguard.log`; `config/logging.yaml` is never loaded |
| Docker | `Dockerfile`, `docker-compose.yml` | Container deployment | BROKEN | — | `pip install .` runs **before** source is copied; **no `.dockerignore`** so the build context includes `.venv/` and **13.4 GB** of `datasets/`; `version: "3.9"` obsolete key; `Dockerfile` runs as root |

### 3.2 API Layer

| Endpoint | Path | Status | Notes |
| --- | --- | --- | --- |
| `POST /api/v1/analyze/upload` | `api/routes/analyze.py:134` | PARTIAL | Returns `queued`; background analysis starts; **no auth, no rate limit** |
| `POST /api/v1/analyze/analyze` | `api/routes/analyze.py:168` | PARTIAL | Identical body to `/upload` — duplicated logic; returns a placeholder response with `status="queued"` |
| `GET /api/v1/analyze/{id}` | `api/routes/analyze.py:226` | **BROKEN while running** | `analysis_store.create()` stores `None`; `get()` returns `None` → **HTTP 404 during queued/processing**. Reproduced in isolation: `create('abc'); get('abc') -> None` |
| `GET /api/v1/analyze/{id}/stream` | `api/routes/analyze.py:212` | PARTIAL | SSE works but subscribes *after* the analysis may have finished → client waits for heartbeat timeouts; **frontend never calls it**; `import json` is placed *after* the nested generator that uses it |
| `GET /api/v1/models/` , `/{analyzer}`, `POST /activate` | `api/routes/models.py` | WORKING | `GET /{target_analyzer}` shadows nothing today but is a greedy catch-all route |
| `GET /api/v1/datasets/`, `/{name}` | `api/routes/datasets.py` | **BROKEN (misleading)** | Hardcodes `healthy=True` for every dataset even when `validate()` returns `unhealthy` with 0 samples |
| `GET /api/v1/reports/{id}`, `/download`, `/summary/download` | `api/routes/reports.py` | PARTIAL | Works; `ReportResponse.report_path` **leaks absolute server paths** |
| `GET /api/v1/health` | `api/routes/health.py` | PARTIAL | Static payload — does not check DB, model registry, disk, or dataset availability |

**Missing endpoints:** analysis list/pagination, analysis deletion, retention/cleanup, dataset health (real), model metrics detail, system health, auth/session, batch scan.

### 3.3 Core Pipeline

| Component | Path | Status | Evidence |
| --- | --- | --- | --- |
| File type detection | `core/file_type_detector.py` | PARTIAL | Classification is **extension-first** (`_classify` at line 87); magic bytes only consulted for unknown extensions. MIME string is derived from the extension, not from file content |
| Analyzer router | `core/analyzer_router.py` | PARTIAL | Accepts a `ValidationResult` parameter and **never uses it** (line 32-34) — structural validation is skipped entirely |
| Task queue | `core/task_queue.py` | PARTIAL | In-memory only; **no API exposes it**; lost on restart |
| Event bus | `core/events.py` | PARTIAL | In-process only; no replay of past events; unused by the UI |
| Exceptions | `core/exceptions.py` | WORKING | Mapped to HTTP 400/413/422 in `api/server.py:50-76` |

### 3.4 Analyzers

| Analyzer | Path | Feature count | Status | Notes |
| --- | --- | --- | --- | --- |
| PE (`.exe .dll .sys .scr .ocx .cpl .com .msi`) | `analyzers/pe/` | 30 | PARTIAL | LIEF parsing works on a real 37.5 MB sample; **pure-Python entropy + histogram over every byte twice → 12.61 s, 90 MB peak for 37.5 MB file**. `.msi` returns `lief.parse(...) -> None` → all-zero features. `PEAnalyzer.validate()` exists but **`analyze()` never calls it** |
| APK (`.apk`) | `analyzers/apk/` | 15 declared | **BROKEN** | `from androguard.misc import AnalyzeAPK` fails; log line `androguard not installed; returning basic APK features` is emitted for every APK → effectively **1 usable feature (`file_size`)** |
| PDF (`.pdf`) | `analyzers/pdf/` | 16 | WORKING (heuristic) | Regex over raw bytes; no external PDF parser; no decompression of streams |
| Script (`.ps1 .bat .cmd .vbs .js .jse .wsf`) | `analyzers/script/` | 19 | WORKING (heuristic) | Solid keyword/obfuscation heuristics; language-specific branching keyed off the **file extension** |
| Archive (`.zip .rar .7z .tar .gz`) | `analyzers/archive/` | 14 | PARTIAL | ZIP/TAR read **metadata only** (no extraction → no zip-bomb decompression risk — good). **RAR cannot work: `unrar`/`7z`/`bsdtar` binaries are all absent on this machine.** `nested_archive_depth` actually counts *sibling* archives, not depth |
| Office (`.doc .docx .xls .xlsx .ppt .pptx`) | — | — | **MISSING** | Not in `ALL_EXTENSIONS` → HTTP 422 `Unsupported file type: .docx` (reproduced) |

### 3.5 Machine Learning

| Component | Path | Status | Evidence |
| --- | --- | --- | --- |
| `MLEngine` | `ml/engine.py` | **BROKEN (semantically)** | Loads models and runs, but the vector it feeds does not match training features — see `ML_AUDIT.md` |
| Model registry | `ml/registry/model_registry.py` | WORKING | joblib + JSON sidecar; activation flag works; `get_feature_importance()` recomputed on **every** prediction |
| Registered models | `models/*_v1.0.{joblib,json}` | WORKING (artifacts) | `xgboost_v1.0` active for `target_analyzer="universal"`; RF 1.4 GB; LGBM 1.0 MB; XGB 4.1 MB |
| Model wrappers | `ml/models/*.py` (RF, XGB, LGBM, LR, SVM) | **DEAD** | Never instantiated by the application; only `tests/unit/test_ml/test_models.py` touches LR and RF |
| Training pipeline | `ml/training/pipeline.py` | **DEAD** | Only referenced by `benchmark_framework.py` and one unit test |
| Benchmark framework | `ml/benchmarking/benchmark_framework.py` | **DEAD** | Also mislabels test metrics: `pipeline.run(X_train, y_train, X_test, y_test)` binds `X_test` to the `X_val` parameter (line 39) |
| Ensemble | `ml/ensemble.py` | **DEAD** | `grep` → only its own definition |
| SHAP explainer | `ml/explainability/shap_explainer.py` | **DEAD** | Never called; the UI nevertheless renders a panel titled **"SHAP Feature Contribution"** |
| Training scripts (repo root) | `train_universal.py`, `train_full_apk.py` | PARTIAL | Hardcoded `DATA_DIR = Path("E:/EMBER2024")` (`train_universal.py:38`) and `D:/MalGuard/...` output paths — **not reproducible on this machine** |
| Notebooks | `colab_train.ipynb`, `colab_train_ember2024.ipynb`, `train_models.ipynb` | PARTIAL | Contain saved outputs from prior runs; `colab_train_ember2024.ipynb` uses relative `datasets/ember2024/{file_type}` and covers only `apk`/`pdf` |
| One-off scripts | `scripts/fix_*.py`, `debug*.py`, `check_*.py`, `verify_*.py`, `test_replace.py` | **DEAD/JUNK** | Notebook-patching utilities from a previous session; not part of the product |

### 3.6 Datasets

| Adapter | Path | Data present | Status |
| --- | --- | --- | --- |
| `ember2024_apk` | `datasets/adapters/ember2024_adapter.py` | **Yes** — 8.1 GB (raw) + 8.1 GB (flat, byte-identical duplicate) + `X_train.dat` 4.17 GB | PARTIAL |
| `ember2024_pdf` | same | **Yes** — plus duplicated under `flat/train/` and `flat/test/` | PARTIAL |
| `ember2024_pe` | same | **No** (`datasets/ember2024/pe` is empty) | MISSING |
| `ember`, `bodmas`, `sorel`, `drebin`, `cic_maldroid`, `contagio_pdf`, `powershell_malware` | `datasets/adapters/*` | **No** — all directories empty (`file_count=0`) | MISSING (adapters only) |

`register_default_datasets()` registers **10** adapters; **8 have zero samples**. The API still reports them as `healthy=True`.

Dataset hygiene issues confirmed:
- `datasets/ember2024/apk/raw/…jsonl` and `…/flat/…jsonl` are **SHA-256 identical** → ~8 GB duplicated.
- Nested empty dirs `datasets/ember2024/ember2024/`, `datasets/ember2024/pdf/flat/{train,test}/` duplicate the flat files again.
- `datasets/ember2024/_hfcache/…incomplete` — a truncated HuggingFace cache blob left behind.

### 3.7 Risk & Explainability

| Component | Path | Status | Evidence |
| --- | --- | --- | --- |
| Risk engine | `risk/engine.py` | **BROKEN** | Line 93 references undefined `dangerous_permissions` → `NameError` whenever an APK/PDF reports dangerous permissions. Reproduced: `risk_engine.compute({'dangerous_permissions': 3}, None)` → `NameError` |
| Risk explainer | `risk/explainer.py` | PARTIAL | Produces one flat string from score + level (`explainer.py:9`); the result is computed in `_run_analysis` (`analyze.py:80`) and returned by the API, but **no template renders `result.explanation`** — 0 matches across `dashboard/templates/`. No per-factor narrative reaches the user |
| Calibration | — | **MISSING** | No `CalibratedClassifierCV`, no Platt/Isotonic — raw `predict_proba` is presented as "Confidence" |
| SHAP / local explanation | — | **MISSING at runtime** | Dead module (see 3.5) |
| Global importance | `ml/engine.py:28` | WORKING but mislabelled | Impurity-based importance returned per prediction and rendered under a SHAP heading |

### 3.8 Database & Reporting

| Component | Path | Status | Evidence |
| --- | --- | --- | --- |
| SQLAlchemy models (7) | `db/models/*.py` | **DEAD** | `get_db()` / `SessionLocal` have **zero** call sites outside `db/session.py` |
| Alembic | `alembic.ini`, `db/migrations/` | **BROKEN / intentionally disabled** | **No `versions/` directory**, and `.gitignore:45` explicitly ignores `malguard/db/migrations/versions/` → no migration can ever be versioned |
| Actual persistence | `api/analysis_store.py` | WORKING (fragile) | In-process dict + full rewrite of `data/analyses.json` on every save under a `threading.Lock`; **`"features": {}` is always written** (line 81) so features are lost on reload; no index, no query, no retention |
| PDF report (single) | `report/generator.py:29` | WORKING | reportlab; verified artifact exists: `reports/report_fbb0156e2619fcb5.pdf` (2.7 KB) |
| PDF report (summary) | `report/generator.py:76` | WORKING | `reports/summary_20260820_122545.pdf` |
| Report contents | — | PARTIAL | Missing: model version, risk-explanation factor *severity* row, recommendations, and a disclaimer. Values do come from real analysis results (no fabrication) |

### 3.9 Security

| Component | Path | Status | Evidence |
| --- | --- | --- | --- |
| Upload sanitizer | `security/upload_sanitizer.py` | WORKING | Extension allow-list, size cap, path-traversal regex; covered by 6 passing tests |
| Resource limits | `security/limits.py` | **DEAD** | `is_within_archive_depth`, `is_within_decompression_ratio`, `PER_ANALYZER_MAX_SIZE` are never enforced by any analyzer (`max_file_size` class attribute is set but never checked) |
| Quarantine | `security/quarantine.py` | **DEAD** | `quarantine_manager` has no call sites; `quarantine/` directory is empty |
| Rate limiting | `settings.rate_limit_per_minute` | **MISSING** | No middleware, no `slowapi` |
| Authentication / authorization | — | **MISSING** | `grep Depends(|APIKey|OAuth` → no matches |
| CORS | `api/server.py:42` | **INSECURE** | `allow_origins=["*"]` combined with `allow_credentials=True` |
| Sandbox / isolation | — | **MISSING** | Uploaded files are parsed **in-process** by LIEF, regex engines and `zipfile` |
| Dependency scanning | — | **MISSING** | No `pip-audit`/`safety` in CI or dev deps |

### 3.10 Frontend

| Page | Route | Template | Status |
| --- | --- | --- | --- |
| Dashboard | `/dashboard` | `index.html` | WORKING — real data from `analysis_store`; Chart.js charts driven by real counts |
| Upload / Analysis | `/dashboard/upload` | `upload.html` | PARTIAL — drag-and-drop works; **progress bar is `sleep()`-simulated**, not driven by backend events; claims "Ensemble: RF + XGBoost + LightGBM" (only one XGBoost runs) |
| Analysis result | `/dashboard/analysis/{id}` | `analysis_detail.html` | PARTIAL — panel titled **"SHAP Feature Contribution"** actually shows global impurity importance; "Entropy Analysis" block prints feature-importance numbers as if they were entropy values |
| Reports | `/dashboard/reports` | `reports.html` | PARTIAL — filters are client-side; "Date Range" `<select>` has **no handler**; decorative `Math.random()` sparkline (line 131) |
| History | `/dashboard/history` | reuses `reports.html` | PARTIAL — **no distinct history view**, no pagination |
| Models | `/dashboard/models` | `models.html` | PARTIAL — claims "trained on all file types … PE, APK, PDF, scripts & archives" (false: no script/archive training data); empty-state tells users to run `scripts/train_all_models.py` **which does not exist** |
| About | `/dashboard/about` | `about.html` | WORKING |
| Analysis Results (standalone) | — | — | **MISSING** (result page is combined with explainability) |
| Dataset Management | — | — | **MISSING** |
| Settings | — | — | **MISSING** |
| System Health | — | — | **MISSING** |
| Static assets | `dashboard/static/{assets,css,js}` | — | **EMPTY directories** — all styling comes from `cdn.tailwindcss.com` |
| Footer claims | `base.html:98-102` | — | "XGBoost 99.19%" matches **no** recorded metric (accuracy 96.22 %, AUC 99.45 %); "5 Formats" understates the 19 accepted extensions |

### 3.11 Tests

| Suite | Files | Count | Status |
| --- | --- | --- | --- |
| Unit — analyzers | `tests/unit/test_analyzers/*` (7 files) | 57 | PASS |
| Unit — security | `tests/unit/test_security/test_upload_sanitizer.py` | 6 | PASS |
| Unit — ML | `tests/unit/test_ml/*` (2 files) | 3 | PASS (synthetic 10-feature data only — **no test touches the real registered models**) |
| Integration | `tests/integration/*` (3 files) | 23 | PASS |
| **Total** | 12 files | **98** | **98 passed** |
| Fixtures | `tests/fixtures/{samples,models,datasets}` | 0 files | **Empty directories** |
| Coverage | not measured (`pytest-cov` installed, never invoked) | — | **UNKNOWN** |

Notable coverage gaps: no test for `dangerous_permissions`, no test that ML features align with model schema, no report-generation test, no SSE test, no performance test, no malformed/corrupted-input test beyond a 66-byte `MZ` stub.

---

## 4. Abandoned / Superseded Artifacts

| Artifact | Evidence | Recommendation |
| --- | --- | --- |
| `REFACTORING_PLAN.md` | Describes a target architecture; Phase 1.3 lists bugs that are **still present** | Keep as historical reference; supersede with `docs/audit/RECOVERY_ROADMAP.md` |
| `scripts/fix_*.py`, `debug*.py`, `check_*.py`, `verify_*.py`, `test_replace.py` | Notebook-patching utilities | Archive or delete after confirming no references |
| `notebook_err.txt`, `notebook_log.txt`, `training_err.txt`, `training_log.txt` | All **0 bytes** | Delete |
| `__pycache__/train_universal.cpython-312.pyc` at repo root | Orphan bytecode | Delete |
| `datasets/ember2024/apk/raw/*.zip` (765 MB + 173 MB) | Already-extracted ZIPs retained next to extracted content | Verify extraction, then delete |
| `models/feature_importance.png`, `training_results.png` | Generated by `train_universal.py` | Keep as training artifacts, but regenerate together with the model |
| `.pytest_cache/`, `malguard.egg-info/` | Build caches | Already git-ignored (but there is no git) |

---

## 5. Data & Artifact Inventory

```
D:\MalGuard
├── malguard/            54 Python modules — application package (source of truth)
├── config/              settings.py, logging.yaml, feature_configs/pe_features.yaml (unused by code)
├── tests/               98 tests, 12 files, empty fixtures
├── models/              3 trained model pairs + 2 PNGs (~1.42 GB)
├── datasets/            13.42 GB — only ember2024/{apk,pdf} populated
├── uploads/             1 residual 37.5 MB .exe from a previous run
├── reports/             2 generated PDFs
├── quarantine/          empty
├── data/analyses.json   4.9 KB — persisted analysis history
├── logs/malguard.log    374 KB / 3075 lines — 1763 WARNING|ERROR lines (mostly test noise)
├── scripts/             9 dead one-off utilities
├── *.ipynb, train_*.py  3 notebooks + 2 training scripts at repo root
└── Dockerfile, docker-compose.yml, alembic.ini, pyproject.toml, .env(.example)
```

---

## 6. Summary of Inventory Findings

- **Working end-to-end:** upload → type detection → analyzer dispatch → static feature extraction (PE/PDF/script/archive) → risk computation (except the `dangerous_permissions` crash) → JSON persistence → PDF report → server-rendered dashboard.
- **Present but non-functional:** ML inference (feature-schema mismatch, see `ML_AUDIT.md`), APK analysis (broken `androguard`), dataset API health flags, status polling, SSE stream, DB layer, quarantine, resource limits, SHAP, ensemble, benchmarking.
- **Absent:** authentication, authorization, rate limiting, Office-document support, real multi-dataset training data (8/10 datasets), migration history, README, git history, static assets, Settings/System Health/Dataset Management pages.
