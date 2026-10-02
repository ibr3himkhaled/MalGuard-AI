# SECURITY AUDIT — MalGuard AI

**Audit date:** 2026-09-25
**Method:** static review of `malguard/` + `config/` + `Dockerfile` + `docker-compose.yml`, plus read-only probing of the running code. No destructive testing, no exploitation, no payload generation.

**Overall assessment:** the app is a single-tenant, localhost-trusted prototype. As shipped it has **no access control, no rate limiting, no resource isolation, and a default secret key**. It must not be exposed to an untrusted network.

---

## 1. Threat Model (as the code stands today)

| Actor | Capability | Result |
| --- | --- | --- |
| Unauthenticated remote user (if port exposed) | Full read/write of every analysis, full report download, trigger unlimited analyses | **Total compromise of the service and its data** |
| Unauthenticated remote user | Upload crafted PE/APK/PDF/ZIP → parsed in-process by LIEF/androguard/py7zr | **Remote crash or hang of the whole service** (availability attack) |
| Unauthenticated remote user | Repeated uploads of 200 MB files | **Disk exhaustion** + event-loop starvation |
| Local user able to write `models/` | Plant a malicious `.joblib` | **Arbitrary code execution** on next model load (see §6) |

---

## 2. Authentication & Authorization — ABSENT

- `grep 'Depends(|HTTPBearer|APIKeyHeader|OAuth|login' malguard/` → **no matches**.
- **Every** endpoint is anonymous: `POST /api/v1/analyze/upload`, `GET /api/v1/analyze/{id}`, `GET /api/v1/reports/summary/download`, `POST /api/v1/models/activate/{ma}`, `GET /api/v1/datasets`.
- Model activation (`models.py`) lets an anonymous caller change which model serves all traffic.
- There is no user model, no session, no roles.

**Impact:** any network reachability equals full control of the service.
**Fix (M):** API-key or bearer-token middleware on `/api/v1/*`; keep `/dashboard` behind the same gate. Multi-user auth is out of scope for a graduation prototype — an API key plus a documented trust boundary is sufficient.

---

## 3. Session / Secret Handling

| Check | Finding | Evidence |
| --- | --- | --- |
| Secret key | `settings.secret_key` default = `change-this-in-production` | `config/settings.py:18` |
| `.env` value | **Same default placeholder** (`secret_key_is_default_placeholder=True`) | read from `.env` at audit time (value not reproduced here) |
| Debug mode | `MALGUARD_DEBUG=true` in `.env`, default `True` | `config/settings.py:17`, `.env` |
| Use of the key | **The secret key is never used** — no JWT, no session, no signing anywhere | `grep settings.secret_key` → only the definition |
| `.env` in VCS | `.gitignore:2` ignores `.env` (correct), but the repo is **not a git repo**, so nothing is actually protected | directory listing |

**Impact:** currently inert (nothing signs anything), but it becomes a live vulnerability the moment auth is added.
**Fix (S):** generate a real key at deploy time; fail startup if it equals the placeholder when `env=production`.

---

## 4. CORS & Browser-Side Exposure

`malguard/api/server.py:42-48`:

```python
allow_origins=["*"],
allow_credentials=True,
allow_methods=["*"],
allow_headers=["*"],
```

- `allow_origins=["*"]` **combined with** `allow_credentials=True` is an unsafe combination: browsers reject the credentialed wildcard *spec-side*, but Starlette still reflects a concrete `Origin` with `Access-Control-Allow-Credentials: true` in several code paths, which turns any reflected origin into a credentialed cross-origin caller.
- All methods/headers are open.

**Impact:** if the dashboard is ever served behind a cookie-based auth (or the API key is stored in JS), any website can call the API as the victim.
**Fix (S):** `allow_origins` = explicit list from settings; drop `allow_credentials` unless cookies are actually used.

---

## 5. Input Validation & Upload Handling

### 5.1 What works (verified by reading + earlier probes)

| Control | Status | Location |
| --- | --- | --- |
| Extension allow-list (19 extensions) | **Enforced**, rejects `.docx` etc. with 422 | `security/upload_sanitizer.py:14-19`, `common/constants.py:44-58` |
| Max size (200 MB) | **Enforced** → 413 | `upload_sanitizer.py:22-26`, `settings.py:31` |
| Path traversal in filename | **Enforced**: blocks `../`, `..\`, and any name where `Path(name).name != name` | `upload_sanitizer.py:11,29-35` |
| Randomised on-disk name | `sha256 + uuid4[:8] + suffix` — attacker cannot choose the path | `analyze.py:141,175` |
| Report filename sanitisation | Report path derived from `result.sha256[:16]` (hex only) → **no traversal** | `report/generator.py:25,89` |

### 5.2 Gaps

| ID | Severity | Finding | Evidence | Fix |
| --- | --- | --- | --- | --- |
| SEC-1 | HIGH | **Full file buffered in RAM** before any check — `await file.read()` then `len(data)`; a 4 GB body is fully materialised first | `analyze.py:136,170` | stream to disk in chunks with an early size abort |
| SEC-2 | HIGH | **No structural validation is applied** — `file_type_detector.detect_from_bytes()` returns a `ValidationResult`, but `analyzer_router.analyze(path, validation)` ignores `validation` entirely (see `ARCHITECTURE_REVIEW.md`) | `analyze.py:145,59` | actually apply it |
| SEC-3 | MEDIUM | **Extension-first type detection**: a `.exe` containing ZIP bytes is treated as PE | `core/file_type_detector.py` | magic-byte primary, extension secondary |
| SEC-4 | MEDIUM | **MIME type is derived from the extension**, not from content | `file_type_detector.py` (`ALL_EXTENSIONS`-driven mapping) | use `python-magic` (already installed, unused) |
| SEC-5 | MEDIUM | **ZIP contents are never extracted** — good — but `max_archive_depth` and `max_decompression_ratio` are defined and never enforced; if extraction is ever added they become live | `settings.py:32-33`, `security/limits.py:21-29` (no call sites) | enforce before adding extraction |
| SEC-6 | MEDIUM | **`tarfile` and `py7zr` parsers are imported** and run on attacker-controlled input in-process; no member-size or count limits | `analyzers/archive/features.py` | cap members, total uncompressed size, and nesting |
| SEC-7 | MEDIUM | **`Content-Disposition` filename built from the user-supplied `file_name`** — if `file_name` contains CR/LF or quotes, header injection is possible depending on Starlette's quoting | `routes/reports.py:63` | pass a fixed ASCII filename |
| SEC-8 | LOW | **Error details leaked to clients** — `500 detail=f"Failed to generate summary: {e}"` exposes internal exception text | `routes/reports.py:28,48,67` | generic message + server-side log |

---

## 6. Unsafe Deserialization (Model Loading)

- `ModelRecord` artifacts are loaded with `joblib.load` (`ml/registry/model_registry.py`), which is pickle-based → **arbitrary code execution on load**.
- `settings.model_dir = ./models` is a plain directory with no write protection and no integrity hash recorded in the sidecar JSON.
- `models/*.json` records metrics but **no SHA-256 of the `.joblib`**.

**Impact:** anyone who can write to `models/` (or supply a model via any future upload path) executes code as the service user.
**Fix (M):** record and verify a SHA-256 per artifact before loading; make `models/` read-only at deploy; longer-term, switch to a non-pickle format (ONNX / `skops`).

---

## 7. Denial of Service

| Vector | Severity | Evidence | Notes |
| --- | --- | --- | --- |
| **Blocking analysis in the event loop** | **CRITICAL** | `analyze.py:43` `async def` runs 12.61 s of CPU synchronously (measured) | This *is* the DoS: one 200 MB PE freezes the entire API, including `/health` |
| **No concurrency limit** | HIGH | `core/task_queue.py` is a status map only — **no semaphore, no queue bound**; `BackgroundTasks.add_task` is unbounded (`analyze.py:152,186`) | N parallel uploads → N parallel 12 s blocking analyses |
| **No rate limiting** | HIGH | `rate_limit_per_minute=30` defined (`settings.py:34`) but `grep 'rate_limit|slowapi'` → **0 call sites** | |
| **No per-analysis timeout** | HIGH | `analysis_timeout_seconds=300` defined, never enforced | |
| **Disk exhaustion** | MEDIUM | 200 MB per upload; `uploads/` is never swept; no quota | one 37.5 MB sample is *currently still on disk* (see §10) |
| **`task_queue._tasks` and `analysis_store._store` grow unbounded** | MEDIUM | `task_queue.py:22`, `analysis_store.py:107` — no eviction | memory grows with every analysis |
| **`analyses.json` rewritten in full on every save** | MEDIUM | `analysis_store.py:120-123` — `json.dumps` of the whole store, non-atomic write | O(n) per analysis; a crash mid-write corrupts the file, and `_load()` **silently swallows the exception** (`analysis_store.py:117`) → total silent data loss |

---

## 8. Data Protection

| Check | Finding |
| --- | --- |
| Uploaded samples deleted after analysis | Yes — `_cleanup_file` in `finally` (`analyze.py:130-131`). **But** deletion is best-effort and only runs if the background task actually runs; there is no startup sweep for orphans |
| Quarantine of malicious files | **Never used** (`security/quarantine.py` has no call sites; `quarantine/` is empty) |
| Reports stored in plaintext | Yes — `reports/*.pdf` world-readable on disk, containing SHA-256, filename, verdict |
| Analysis data stored in plaintext JSON | Yes — `data/analyses.json` (33 KB), full records including filenames and hashes |
| TLS | **None.** `uvicorn` over plain HTTP, `host=0.0.0.0` (`settings.py:19`) |
| Security headers | **None** — no CSP, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy` anywhere |
| Secrets in logs | Not observed; log contains filenames and errors, which is PII-adjacent |
| Log injection | `logger.info(f"Task {task_id} started")` / `f"Analysis {analysis_id} failed"` interpolate raw strings — low risk because IDs are server-generated UUIDs; **user filenames** are logged in `_cleanup_file` (`analyze.py:35`) without escaping |
| Sensitive path disclosure | `ReportResponse.report_path` returns an **absolute server path** (`routes/reports.py:42`) |

---

## 9. Docker / Deployment

`Dockerfile`:

| Line | Issue | Severity |
| --- | --- | --- |
| 1 | Base `python:3.11-slim` — **the venv is Python 3.12**; minor ABI/version drift vs. what was tested | MEDIUM |
| 12 | `COPY pyproject.toml .` then `pip install .` **before** `COPY . .` — `pip install .` needs the package source, so this step fails or installs an incomplete package | HIGH |
| 14 | `COPY . .` with **no `.dockerignore`** → build context includes `.venv/`, `datasets/` (13.4 GB), `models/` (1.4 GB), `logs/`, `data/` | HIGH |
| 16 | `mkdir -p datasets` but the image copies `datasets/` from host anyway | LOW |
| — | No `HEALTHCHECK`, no `USER` (runs as **root**), no read-only filesystem, no resource limits | HIGH |
| — | No pinned base-image digest | MEDIUM |

`docker-compose.yml`:

| Issue | Severity |
| --- | --- |
| `version: "3.9"` is obsolete | LOW |
| **Postgres service provisioned but the application never connects to a database** (dead `malguard/db`) | HIGH |
| **Redis service provisioned but never used** (`redis_url` has no call sites; `celery`/`redis` packages installed, never imported) | HIGH |
| No resource limits, no restart policy, no secrets management (credentials inline) | MEDIUM |

**Net effect:** `docker compose up` does not produce a working application.

---

## 10. Findings Register

| ID | Severity | Finding | File:Line | Fix | Effort |
| --- | --- | --- | --- | --- | --- |
| SEC-01 | CRITICAL | No authentication or authorization on any endpoint | all routes | API-key middleware | M |
| SEC-02 | CRITICAL | Attacker-controlled files parsed in-process with no isolation, no timeout, no memory cap | `analyze.py:43-59` | sandboxed worker process | L |
| SEC-03 | CRITICAL | Blocking CPU work freezes the whole service (measured 12.61 s) | `analyze.py:43` | move off-loop + concurrency cap | M |
| SEC-04 | HIGH | CORS `allow_origins=["*"]` + `allow_credentials=True` | `server.py:44-45` | explicit origin list | S |
| SEC-05 | HIGH | Default secret key + `debug=true` in `.env` | `settings.py:17-18` | generate/fail-fast | S |
| SEC-06 | HIGH | No rate limiting despite `rate_limit_per_minute` | `settings.py:34` | token bucket | S |
| SEC-07 | HIGH | No analysis timeout despite `analysis_timeout_seconds` | `settings.py:35` | enforce | S |
| SEC-08 | HIGH | Unbounded concurrent background analyses | `analyze.py:152,186`, `task_queue.py` | `asyncio.Semaphore` | S |
| SEC-09 | HIGH | Full upload buffered in RAM before size check | `analyze.py:136,170` | chunked read | M |
| SEC-10 | HIGH | `joblib.load` of unverified artifacts = code execution | `model_registry.py` | SHA-256 verify + read-only dir | M |
| SEC-11 | HIGH | Docker image builds incorrectly; no `.dockerignore`; runs as root; no HEALTHCHECK | `Dockerfile:12-14` | fix order, add ignore, non-root user | M |
| SEC-12 | HIGH | Compose provisions unused Postgres/Redis | `docker-compose.yml` | remove or wire | S |
| SEC-13 | MEDIUM | No security headers (CSP / X-Frame-Options / nosniff) | `server.py` | add middleware | S |
| SEC-14 | MEDIUM | Plaintext analysis + report storage, no TLS | `data/`, `reports/` | document + TLS at edge | S |
| SEC-15 | MEDIUM | `analyses.json` non-atomic full rewrite; load errors silently swallowed | `analysis_store.py:117,123` | atomic write + loud failure | S |
| SEC-16 | MEDIUM | Absolute server path returned in API response | `reports.py:42` | return URL | S |
| SEC-17 | MEDIUM | `Content-Disposition` from user filename | `reports.py:63` | fixed name | S |
| SEC-18 | MEDIUM | Extension-first detection; MIME from extension | `file_type_detector.py` | magic-byte primary | M |
| SEC-19 | MEDIUM | Archive limits defined but unenforced; `tar`/`7z` parsing uncapped | `limits.py`, `archive/features.py` | enforce caps | S |
| SEC-20 | MEDIUM | Quarantine module never used | `security/quarantine.py` | wire post-fix of C1 | S |
| SEC-21 | MEDIUM | No startup sweep of `uploads/`; **one 37.5 MB sample currently persists** | `uploads/` | sweep on boot + TTL | S |
| SEC-22 | MEDIUM | No security headers / TLS / HSTS | — | reverse proxy config | S |
| SEC-23 | MEDIUM | Unbounded in-memory stores (`task_queue`, `analysis_store`) | `task_queue.py:22`, `analysis_store.py:107` | eviction / persistence | M |
| SEC-24 | LOW | Exception text returned in 500 responses | `reports.py:28,48,67` | generic message | S |
| SEC-25 | LOW | User filenames written to logs unescaped | `analyze.py:35` | sanitize | S |
| SEC-26 | LOW | Duplicated `AnalysisStatus` enums in two modules | `task_queue.py:13`, `constants.py:22` | single source | S |

---

## 11. Positive Controls Observed

These exist and work, and should be preserved:

1. **Filename traversal defence** — three-layer (`regex` + `Path.name` equality) — `upload_sanitizer.py:29-35`.
2. **Extension allow-list** with structured 422 errors — `server.py:50-55`.
3. **Size limit → structured 413** — `server.py:57-62`.
4. **Randomised, hash-derived on-disk names** — no attacker-controlled path.
5. **Report paths derived from hex SHA-256 only** — no traversal in report serving.
6. **Archive analysis is metadata-only** (no extraction) — the strongest practical zip-bomb mitigation present.
7. **Uploaded samples are deleted post-analysis** by default.
8. **Structured exception handlers** instead of raw tracebacks in responses.
9. **`.env` excluded from VCS ignore rules** (`.gitignore:2`).

---

## 12. Recommended Order of Security Fixes

1. **Rate limit + concurrency semaphore + off-loop execution** (SEC-03/06/07/08) — removes the availability attack, which is trivially exploitable today.
2. **API-key middleware** (SEC-01) — makes everything else matter.
3. **CORS restriction + security headers + non-default secret** (SEC-04/05/13).
4. **Chunked upload + startup sweep + atomic persistence** (SEC-09/15/21).
5. **Model artifact integrity** (SEC-10).
6. **Docker hardening** (SEC-11/12) — non-root, `.dockerignore`, fixed build order, HEALTHCHECK.
7. **Sandboxed analysis worker** (SEC-02) — the largest remaining structural change; can follow the `ARCHITECTURE_REVIEW.md` A4 recommendation.
