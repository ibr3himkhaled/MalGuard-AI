# ARCHITECTURE REVIEW — MalGuard AI

**Audit date:** 2026-09-25
**Mode:** Read-only review of the as-built system.

---

## 1. Intended vs. Actual Architecture

`REFACTORING_PLAN.md` describes a target with dependency injection (`deps.py`), a single `schemas.py`, SQLAlchemy-backed persistence, Celery/Redis background workers, and SSE-driven UI updates.

**What actually exists:**

| Planned (REFACTORING_PLAN.md) | Actual | Delta |
| --- | --- | --- |
| `api/deps.py` dependency injection | Not present; `MLEngine()`, `ModelRegistry()`, `DatasetManager()` instantiated at **module import time** in at least 4 places (`api/routes/analyze.py:40`, `api/routes/models.py:9`, `api/routes/datasets.py:10`, `dashboard/routes.py:139`) | Missing |
| Single `schemas.py` | `malguard/api/schemas/__init__.py` (single file — this one was done) | Done |
| SQLAlchemy persistence | 7 models written, **zero call sites**, no migration versions | Not done |
| Background workers / Celery | FastAPI `BackgroundTasks` only; `celery`/`redis` installed but unused | Not done |
| SSE progress | `core/events.py` implemented; **frontend never subscribes** | Half done |
| Ensemble RF+XGB+LGBM | `ml/ensemble.py` written; **never instantiated**; UI claims an ensemble runs | Not done (but advertised) |
| SHAP explainability | Module written; **never called**; UI advertises SHAP | Not done (but advertised) |
| Risk key mismatch fix (`network_indicators` → `num_network_indicators`) | Partially fixed: `risk/engine.py:99` now checks both | Done |
| `imblearn` dependency fix | **Still broken** | Not done |
| Quarantine wired into analyze flow | **Still not wired** | Not done |
| Hardcoded paths removed | **Still present** (`train_universal.py:38`, `:374`, `:395`, `:400`) | Not done |
| Dead code removal (`train_full_apk.py`, `_debug_labels.py`) | `train_full_apk.py` still present; more dead code added since | Not done |

**Verdict:** the codebase is roughly at the state described by `REFACTORING_PLAN.md` Phase 1, with Phase 2 and Phase 3 partially scaffolded but not wired. Nothing in the plan has been marked complete.

---

## 2. Runtime Architecture as Built

```
                 ┌──────────────────────────────────────────────┐
                 │  Single uvicorn process (asyncio event loop)  │
                 └──────────────────────────────────────────────┘
                                     │
   Browser ── HTML (Jinja2, Tailwind CDN) ──► FastAPI routes
   Browser ── fetch() JSON ─────────────────► /api/v1/*
                                     │
                     BackgroundTasks (same event loop!)
                                     │
              ┌──────────────────────┼───────────────────────┐
              ▼                      ▼                       ▼
      analyzer_router.analyze   MLEngine.predict      risk_engine.compute
      (SYNCHRONOUS, blocks      (SYNCHRONOUS)          (SYNCHRONOUS)
       the event loop)
              │
              ▼
      analysis_store.save ──► rewrites data/analyses.json in full
```

### 2.1 Critical property: everything runs on one event loop

`_run_analysis` (`api/routes/analyze.py:43`) is `async def`, but every operation it performs is **blocking and CPU-bound**:

| Step | Measured cost |
| --- | --- |
| SHA-256 of a 37.5 MB file | ~0.1 s |
| PE feature extraction (pure-Python entropy + byte histogram over every byte, twice) | **12.61 s**, peak traced allocation **90.4 MB** |
| Model inference incl. per-call feature-importance rebuild | **50.1 ms/call** |

Because this runs inside an `async def` without `run_in_executor`, **the whole server is frozen for the duration**. During a single large PE upload, `/api/v1/health`, the dashboard, and every other analysis stop responding. This is the most likely explanation for the "severe system freezes" reported during previous work.

**Recommended shape (for the roadmap):** move analysis to a worker process (ProcessPoolExecutor or a real task runner) with a bounded queue, and keep the API process free of CPU work.

### 2.2 Memory behaviour

- `await file.read()` (`api/routes/analyze.py:136,170`) loads the **entire upload into RAM** before any size check is applied to the stream — a 200 MB limit is enforced *after* the bytes are already allocated.
- `_extract_urls()` in `analyzers/apk/features.py` calls `Path(...).read_bytes()` on the whole APK (up to 200 MB).
- `analysis_store._save_to_disk()` serialises and rewrites the **entire** analysis history on every save, under a `threading.Lock`, inside the event loop.
- `random_forest_v1.0.joblib` is **1.4 GB**. Loading it on a 16 GB machine alongside the OS and the server is a realistic OOM risk.

---

## 3. Modularity & Maintainability

### 3.1 What is good

- Clear package split: `analyzers/`, `core/`, `ml/`, `risk/`, `security/`, `db/`, `datasets/`, `report/`, `api/`, `dashboard/`.
- Consistent dataclasses (`common/types.py`) shared across layers.
- Custom exception hierarchy mapped to HTTP status codes in one place.
- Analyzers share a `BaseAnalyzer` contract and are dispatched through a single router — adding a format is a localized change.
- Settings are centralised and env-driven.

### 3.2 Structural problems

| # | Problem | Evidence | Impact |
| --- | --- | --- | --- |
| A1 | **Duplicated analysis logic** — `PEAnalyzer.analyze()` (and every other analyzer) independently runs ML + risk + explanation, and then `api/routes/analyze.py:_run_analysis` runs ML + risk + explanation **again** and overwrites the result | `analyzers/pe/analyzer.py:38-72` vs `api/routes/analyze.py:59-80` | Two divergent code paths; the analyzer's ML result (target `"pe"`) always fails to resolve and is discarded |
| A2 | **Duplicate upload endpoints** with byte-identical bodies | `analyze.py:134` vs `analyze.py:168` | Drift risk |
| A3 | **Duplicate page routes** — `/dashboard/history` renders `reports.html` with the same data | `dashboard/routes.py:106-129` | No distinct history view |
| A4 | **Two response-mapping implementations** of `AnalysisResult → AnalysisResponse` | `analyze.py:234-269` and `dashboard/routes.py:155-189` | Already subtly different (`isinstance(f.severity, str) is False` vs `not isinstance(...)`) |
| A5 | **Model registry instantiated in 4 modules** with independent caches | `grep "ModelRegistry()"` | Activation in one place is not reflected in the others until process restart; `ml_engine` in `analyze.py` is bound at import time |
| A6 | **`config/feature_configs/pe_features.yaml` is never read** | no YAML loader in the package | Dead configuration |
| A7 | **`config/logging.yaml` is never read** | `setup_logging()` builds handlers manually | Dead configuration |
| A8 | **Dead modules constitute ~25 % of the package** | `ml/models/` (5), `ml/training/`, `ml/benchmarking/`, `ml/ensemble.py`, `ml/explainability/`, `db/` (9), `security/quarantine.py`, `security/limits.py` enforcement | Reader cannot tell what is real |

### 3.3 Scalability

| Dimension | Current ceiling | Bottleneck |
| --- | --- | --- |
| Concurrent analyses | Effectively **1** | Blocking work on the event loop |
| Horizontal scaling | **Not possible** | In-memory `analysis_store`, `task_queue`, `event_bus` are per-process |
| History size | Degrades linearly | Full JSON rewrite per save; full scan per dashboard render (`dashboard/routes.py:69-86` iterates all analyses × 10 days) |
| Dataset size | 13.4 GB on disk, unused | No lazy/streaming loader wired into the app |

---

## 4. Data Architecture

```
Current:   AnalysisResult ──► analysis_store (dict) ──► data/analyses.json (full rewrite)

Planned:   AnalysisResult ──► SQLAlchemy ──► PostgreSQL
                                     ▲
                        alembic migrations (versions/ is git-ignored!)
```

Problems:

1. **`features` are deliberately not persisted** — `_serialize_result` writes `"features": {}` (`api/analysis_store.py:81`). Any post-hoc re-scoring, SHAP explanation, or re-analysis is impossible.
2. **No `model_version` recorded per analysis.** `MLResult.model_version` exists in memory but the schema (`AnalysisResponse`) exposes `model_name` only; the stored JSON does keep `model_version`, but there is no index or query by model.
3. **No retention policy.** Analyses, reports and uploads accumulate forever. Uploads are deleted after analysis (`_cleanup_file`), reports are not.
4. **No file-sample record.** The DB layer has `FileSample`, `RiskFinding`, `FeatureImportance`, `BenchmarkResult`, `ModelMetadata`, `DatasetVersion` — none are used.
5. **JSON is not safe for concurrent multi-process writes.** The lock is per-process only.

---

## 5. Request/Response Architecture

| Concern | Status |
| --- | --- |
| Request validation | Pydantic body models for models/datasets; **file uploads rely on the manual sanitizer** (adequate) |
| Response consistency | Mixed: `UploadResponse` vs `AnalysisResponse` for the same operation; errors returned as `{"detail","error"}` but FastAPI's own validation errors use a different shape |
| Status polling | **Broken** — 404 while queued (see `GAP_ANALYSIS.md` C4) |
| Progress | Frontend simulates progress with `sleep()`; real SSE exists but is unused |
| Pagination | **Missing** everywhere |
| Idempotency / dedup by SHA-256 | **Missing** — the same file uploaded twice creates two analyses |
| OpenAPI | Available at `/docs` automatically; no examples, no response_model for health |
| Background processing | `BackgroundTasks` — runs in-process, dies with the process, no retry, no visibility |

---

## 6. Security Architecture

See `SECURITY_AUDIT.md` for the full analysis. Architecturally:

- **No trust boundary.** Uploaded bytes are parsed by LIEF, `zipfile`, `tarfile`, `py7zr`, `rarfile` and regex engines **inside the API process**, with no sandbox, no seccomp/container isolation, no per-analysis timeout enforcement (`analysis_timeout_seconds` is defined and never applied).
- **No authentication layer** exists to insert authorisation into.
- **No rate limiting** despite `settings.rate_limit_per_minute`.
- Analysis results are readable by anyone who can reach the port (including full SHA-256 and file names of every historical analysis).

---

## 7. Testing Architecture

- Test layout (`tests/unit`, `tests/integration`, `tests/conftest.py`) is conventional and works.
- Tests are **behavioural at the HTTP boundary** but almost never assert on the *correctness* of the detection itself.
- `conftest.py` points at `tests/fixtures/samples`, which exists but contains **no files**; all fixtures synthesise bytes inline.
- There is no contract test asserting that a model's `feature_names` equals what an analyzer produces — the single most valuable test for this project is absent.

---

## 8. Deployment Architecture

| Artifact | Status |
| --- | --- |
| `Dockerfile` | `pip install .` before `COPY . .` → package build runs against an empty tree; Python 3.11 vs local 3.12; runs as root; **no `.dockerignore`** → build context includes `.venv/` and 13.4 GB of datasets |
| `docker-compose.yml` | Declares Postgres + Redis, but the app **never connects to either**; `depends_on: service_healthy` gives a false sense of a working data tier |
| `alembic.ini` | Points at `localhost:5432`; no versions exist |
| CI | **None** (no `.github/`, no pipeline config) |
| Local run | `run.py` correctly re-executes inside `.venv` — this is the reliable entry point |

---

## 9. Architecture Recommendations (ordered)

1. **Separate the analysis worker from the API process.** This single change fixes responsiveness, enables timeouts, and creates a place to add sandboxing.
2. **Establish one analysis pipeline** used by both the API and the analyzers (delete the duplicated ML/risk/explanation block from `BaseAnalyzer.analyze()` implementations).
3. **Introduce a `FeatureSchema` contract**: every analyzer declares its feature names; the registry refuses to run a model whose schema does not match. This makes finding C1 a *test failure* instead of a silent wrong answer.
4. **Decide on persistence**: either commit to SQLite/PostgreSQL + Alembic (and stop git-ignoring `versions/`), or delete `malguard/db/` entirely. Do not keep both.
5. **Make model registry a single shared instance** with explicit cache invalidation on activation.
6. **Delete or clearly quarantine dead modules** so the package reflects reality.
7. **Add a health endpoint that reports truth**: model loadable, dataset present, disk space, worker alive.
