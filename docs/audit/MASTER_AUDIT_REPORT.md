# MASTER AUDIT REPORT — MalGuard AI

**Project:** MalGuard AI — AI-Powered Malware Detection & Risk Analysis Platform (graduation project)
**Location:** `D:\MalGuard` · **Not a git repository**
**Audit window:** 2026-09-25 · **Mode:** read-only — no application code was modified
**Deliverables:** 11 documents in `docs/audit/`

---

## 1. Executive Summary

MalGuard AI is a FastAPI + Jinja2 platform that accepts a file upload, detects its type, dispatches one of five analyzers, runs an ML prediction, computes a multi-factor risk score, renders an explainability page, and generates a PDF report. The skeleton is coherent, the code is readable, and the test suite passes: **98/98 tests in 4.78 s**.

**The platform does not currently produce valid malware verdicts.**

The active model expects a 231-name EMBER feature schema. The analyzers produce 14–30 differently-named features. Between **97 % and 99.6 % of every vector fed to the model is a hard-coded zero**. The consequences are not theoretical:

| Probe | Result returned by the live API |
| --- | --- |
| `Write-Host "hello world"` saved as `.ps1` | `is_malicious = **True**`, confidence 0.522 |
| Obfuscated `IEX` + `DownloadString("http://evil.com/…")` | `is_malicious = True`, confidence 0.817 |
| 66-byte `MZ` stub `.exe` | confidence **0.32379400703133057** |
| ZIP containing `payload.exe` + `doc.pdf` | confidence **0.32379400703133057** — *identical to 16 significant digits* |

Two structurally unrelated inputs resolving to the same probability is the signature of a model that is not seeing the input. Meanwhile the risk engine raises `NameError: name 'dangerous_permissions' is not defined` for any APK/PDF reporting dangerous permissions, `GET /api/v1/analyze/{id}` returns **404 for the entire queued/processing window**, and a single 37.5 MB PE upload blocks the asyncio event loop for **12.61 seconds** with a **90.4 MB** peak allocation — freezing every other request including `/health`.

There is **no authentication of any kind**, CORS is `allow_origins=["*"]` with `allow_credentials=True`, the secret key is the literal default `change-this-in-production`, rate limiting and analysis timeouts are configured but never implemented, and attacker-controlled files are parsed in-process with no isolation.

The user interface compounds this by asserting things the repository contradicts: a footer claim of **"XGBoost 99.19 %"** (the artifact records 96.22 % accuracy / 99.45 % AUC), an About page claiming **Python 3.14** (the venv is 3.12.0), **"2,381 PE Features"** (the model schema is 231; the analyzer emits 30), **Plotly** (not a dependency), **SHAP Explainability** (dead code), an upload note promising files are **"auto-deleted after 24 hours"** (no such job exists), a progress bar announcing **"Ensemble: RF + XGBoost + LightGBM"** while running one XGBoost model through `setTimeout`, and a panel titled **"SHAP Feature Contribution"** fed by unsigned impurity importances — which, being all ≥ 0, render every bar on the "Malware" side.

**Verdict:** a well-shaped prototype whose *presentation* largely shipped while its *correctness* did not. Roughly a third of the in-repo `REFACTORING_PLAN.md` was completed, and the missing portion is concentrated in exactly the parts that make the system trustworthy.

**Recommended posture:** approve the 12-milestone recovery in `RECOVERY_ROADMAP.md`. The system is recoverable without a rewrite; the critical path is a feature-schema contract (M3), execution isolation (M4), and a truthfulness pass (M2) — in that order after immediate stabilisation (M1).

---

## 2. Scope & Method

| In scope | Out of scope |
| --- | --- |
| Full source review of `malguard/`, `config/`, `train_*.py`, `scripts/`, `tests/`, `Dockerfile`, `docker-compose.yml` | Exploitation, payload generation, destructive testing |
| Read-only reproduction of defects against the live code | Network/infrastructure penetration testing |
| Executed test run, coverage run, import smoke test | Verification of metrics requiring the absent PE dataset |
| Measurement of inference and extraction latency | Anything requiring modification of application code |

**Commands executed for evidence** (all read-only):

```
python -m pytest -q                                   → 98 passed, 4.76 s
python -m pytest -q --cov=malguard                    → 53 % total coverage
python -c "import malguard, ..."                      → 2 failing modules (imblearn, alembic-context)
python -c "from malguard.risk.engine import ...; ..." → NameError: dangerous_permissions
python -c "store.create('abc'); store.get('abc')"     → None  (⇒ 404)
[PE feature extraction timing on a 37.5 MB file]      → 12.61 s, 90.4 MB peak
[MLEngine.predict timing]                             → 50.1 ms / call
[set(model.feature_names) ∩ set(extractor output)]    → 7 / 2 / 2 / 1 / 1 of 231
```

*Probe artefacts were reverted; `data/analyses.json` was restored from backup and verified. One 37.5 MB upload in `uploads/` remains as a pre-existing artefact and is scheduled for cleanup at M1.*

---

## 3. Consolidated Findings Register

**Totals as listed below: 7 CRITICAL · 14 HIGH · 90 MEDIUM · 19 LOW**, plus 6 planning findings (FR-*). IDs are grouped by domain; several IDs in different documents describe the same root cause (e.g. C1 = ML-1 = TST-1) and are cross-referenced rather than merged.

### 3.1 CRITICAL

| ID | Finding | Primary evidence | Fix in |
| --- | --- | --- | --- |
| **C1** | ML inference vector does not match the trained schema (1–7 of 231 features populated; zero-fill masks it) | `ml/engine.py:58-64`; probe table §1 | M3 |
| **C2** | One "universal" model applied to file types absent from its training distribution (scripts, archives) | `train_universal.py:39`, `analyze.py:68` | M3 |
| **C3** | Risk engine raises `NameError: dangerous_permissions` | `risk/engine.py:93` (reproduced) | M1 |
| **C4** | `GET /api/v1/analyze/{id}` returns 404 throughout queued/processing | `analysis_store.py:125-127` + `analyze.py:226` (reproduced) | M1 |
| **C5** | No authentication or authorization on any endpoint | `grep 'Depends('` → 0 matches | M5 |
| **C6** | Blocking CPU work in `async def` freezes the whole service (12.61 s measured) | `analyze.py:43`, `pe/features.py:38-60` | M4 |
| **C7** | Attacker-controlled files parsed in-process with no isolation, timeout, or memory cap | `analyze.py:59`; `limits.py` has 0 call sites | M4 |

### 3.2 HIGH

| ID | Finding | Fix in |
| --- | --- | --- |
| H1 | UI advertises SHAP; only unsigned impurity importance exists | M2 / M6 |
| H2 | Dataset API hardcodes `healthy=True` for 8 empty datasets | M8 |
| H3 | Upload progress simulated; claims a non-existent ensemble; ignores real SSE | M10 |
| H4 | ML confidence mis-described as "predicted malware" for benign predictions | M6 |
| H5 | `androguard` broken → APK analysis degrades to `file_size` only | M1 |
| H6 | Database layer entirely unused; no migrations; `versions/` git-ignored | M7 |
| H7 | Office formats rejected with 422 and never advertised | M12 / F-8 |
| H8 | `.msi` accepted but `lief.parse` returns `None` → all-zero features | M12 / F-8 |
| H9 | Training and published metrics not reproducible (`E:/EMBER2024` absent) | M9 |
| H10 | 1.4 GB Random Forest artifact on a 16 GB host | M2 / M11 |
| H11 | Footer claims "XGBoost 99.19 %" — matches no recorded metric | M2 |
| H12 | Models page references non-existent `scripts/train_all_models.py` | M2 |
| H13 | Quarantine module never called | M5 |
| H14 | Rate limiting configured, never implemented | M5 |

### 3.3 MEDIUM (90 entries)

**ML & data — 21:** ML-4 uncalibrated `predict_proba` shown as "Confidence" · ML-5 training not reproducible · ML-6 metrics unverifiable, no provenance · ML-7 SHAP dead · ML-8 50 ms/call from per-prediction importance rebuild · ML-9 three incompatible feature schemas · ML-10 LR/SVM code-only, never trained · ML-11 `BenchmarkFramework` dead and mis-binds test→val · ML-12 RF artifact impractical · ML-13 string-sorted model versions · ML-14 no train/test hash de-duplication · DS-1 no PE data on disk · DS-2 8/10 datasets empty · DS-3 API lies about health · DS-4 no script/Office datasets · DS-5 ~9 GB duplicated data · DS-6 no leakage control · DS-7 adapter schema (2568) ≠ model schema (231) · DS-8 `imblearn` missing/undeclared · DS-9 random split on chronological data · DS-10 stale HF cache + nested empty dirs.

**Backend — 32:** M1 swallowed ML failures · M2 failed analyses scored `0.0 / low` · M3 undocumented risk weights and ×1.5/×1.0 asymmetry · M4 O(n) pure-Python entropy (256 passes) · M5 importance rebuilt per prediction · M6 dataset duplication · M7 duplicate log handlers · M8 no `.dockerignore`, broken Dockerfile order · M9 unused Postgres/Redis in compose · M10 dead+buggy benchmark · M11 dead ensemble · M12 empty static dirs, unread configs · M13 archive limits unenforced · M14 APK reads whole file into RAM · M15 history reuses reports template · M16 four spec pages missing · M17 wrong size/retention text · M18 wrong models-page claim · M19 features never persisted · M20 full upload in RAM before size check · M21 absolute server path in API · M22 no retention policy · M23 no idempotency by hash · M24 static health endpoint · M25 three incompatible schemas · M26 `imblearn` unimportable · M27 no RAR extractor on host · M28 four unused installed dependencies · M29 SSE has no replay · M30 duplicate ML evaluation sites · M31 deduplicator unwired · M32 coverage unmeasured.

**Security — 20:** SEC-04 CORS wildcard + credentials · SEC-05 default secret + `debug=true` · SEC-06 no rate limit · SEC-07 no timeout · SEC-08 unbounded concurrent analyses · SEC-09 upload buffered in RAM · SEC-10 `joblib.load` of unverified artifacts = code execution · SEC-11 Dockerfile broken, runs as root, no HEALTHCHECK · SEC-12 unused compose services · SEC-13 no security headers · SEC-14 plaintext storage, no TLS · SEC-15 non-atomic JSON rewrite, silent load failure · SEC-16 absolute path disclosure · SEC-17 `Content-Disposition` from user filename · SEC-18 extension-first detection, MIME from extension · SEC-19 archive caps unenforced · SEC-20 quarantine unused · SEC-21 no upload sweep (37.5 MB orphan present) · SEC-22 no TLS/HSTS · SEC-23 unbounded in-memory stores.

**Frontend — 11:** FE-09 history duplicates reports · FE-10 no pagination · FE-11 "Recent Scans" oldest-first · FE-12 Date Range filter inert · FE-13 `Math.random()` sparkline · FE-14 CDN without SRI, offline-broken · FE-15 HTMX unused · FE-16 accessibility gaps · FE-17 `risk-unknown` unstyled, excluded from chart · FE-18 all dashboard headline stats derive from the broken verdict · **FE-21 risk explanation computed and returned but never rendered in any template**.

**Testing — 6:** TST-6 no perf/concurrency regression test · TST-7 security tests limited to the sanitizer · TST-8 no frontend tests · TST-9 degenerate fixtures, empty `tests/fixtures/*` · TST-10 no CI, `ruff`/`mypy` never installed · TST-11 reports/SSE/datasets/quarantine untested.

### 3.4 LOW (19 entries)

**GAP L1–L15:** no README / no VCS / no CI · `ruff`/`mypy` declared but absent · **two overlapping entry points (`main.py`, `run.py`), both enabling auto-reload while `debug=true`** · decorative `Math.random()` sparkline · 9 dead one-off scripts + 0-byte log stubs + orphan `.pyc` · `train_full_apk.py` references a removed notebook · `malguard.egg-info/` + `.pytest_cache/` in tree · obsolete compose `version` key · duplicate response-mapping implementations · greedy catch-all model route · string version sorting · `import json` placed after its nested use · "5 Formats" vs 19 extensions · unused `ML_WEIGHT` constant · empty `tests/fixtures` dirs.

**Frontend:** FE-19 inconsistent error/loading states · FE-20 wrong upload endpoint, wrong format count, version mismatch, duplicate mapping.

**Testing:** TST-12 coverage 53 % with no gate · TST-13 Starlette deprecation warnings on every run.

### 3.5 Planning findings (FR-1 … FR-6)

FR-1 ~⅓ of `REFACTORING_PLAN.md` shipped, missing parts concentrated in correctness · FR-2 an explicit `inconclusive` verdict is the highest-value new capability · FR-3 SSE, quarantine, SHAP, ensemble, dataset-health are **already written and unwired** — finishing is cheaper than writing · FR-4 multi-format ML blocked on data, not code · FR-5 adopting Celery/Redis/SQLAlchemy with no stated requirement adds risk while the DB layer is dead · FR-6 UI polish should be last.

---

## 4. Functional Completeness

| Stage | Status |
| --- | --- |
| File upload | ✅ working (reproduced) |
| File validation | ⚠️ extension/size/traversal enforced; structural validation never invoked |
| Type detection | ⚠️ extension-first; MIME derived from extension |
| Analyzer selection | ✅ 5 analyzers dispatch correctly |
| Feature extraction | ⚠️ PE/PDF/script/archive work; **APK degraded to 1 feature**; MSI all-zero; Office unsupported |
| ML inference | ❌ **runs but invalid** (C1, C2) |
| Risk analysis | ❌ crashes for dangerous-permissions inputs (C3); mis-describes ML factor (H4) |
| Results generation | ✅ API + detail page render real data |
| Report generation | ⚠️ PDFs generated (2 verified on disk); missing model version, recommendations, disclaimer; leaks server path |
| Analysis history | ⚠️ JSON store works; **404 while running** (C4); no pagination |
| Explainability | ⚠️ panels render but mislabel impurity importance as SHAP; risk explanation never displayed |
| Failure handling | ⚠️ exceptions caught and recorded — but users see `status=failed` + `risk_level=low`, and ML failures are invisible |

**Not implemented from the original plan:** DB integration, quarantine wiring, SHAP wiring, ensemble wiring, HTMX, pagination, CSV export, dark mode, dependency injection module, dead-code removal, hardcoded-path removal.

---

## 5. Evidence Appendix (reproductions)

| # | Command / probe | Outcome |
| --- | --- | --- |
| 1 | `python -m pytest -q` | **98 passed** in 4.76 s |
| 2 | `python -m pytest -q --cov=malguard` | **53 %** coverage, 1593/3366 statements missed |
| 3 | `risk_engine.compute({'dangerous_permissions': 3}, None)` | `NameError: name 'dangerous_permissions' is not defined` |
| 4 | `analysis_store.create('abc'); analysis_store.get('abc')` | `None` → route returns 404 |
| 5 | `set(models/xgboost_v1.0.json[feature_names]) ∩ extractor output` | PE 7, script 2, pdf 2, apk 1, archive 1 (of 231) |
| 6 | Upload `Write-Host "hello world"` → `.ps1` | `is_malicious=True`, conf 0.5223, risk 23.5/low |
| 7 | Upload obfuscated IEX script | `is_malicious=True`, conf 0.8173, risk 98.2/critical |
| 8 | Upload 66-byte `MZ` stub vs ZIP | conf **0.32379400703133057** for both |
| 9 | PE extraction, 37.5 MB file | **12.61 s**, **90.4 MB** peak |
| 10 | `MLEngine.predict()` | **50.1 ms** per call |
| 11 | Upload `doc.docx` | HTTP **422** `Unsupported file type: .docx` |
| 12 | `adapters[].metadata()` for bodmas/drebin/powershell/contagio_pdf | `file_count=0`, `unhealthy` — API still reports `healthy=True` |
| 13 | SHA-256 of `apk/raw/*.jsonl` vs `apk/flat/*.jsonl` | **identical** (~9 GB duplicated) |
| 14 | `shutil.which('unrar'\|'7z'\|'bsdtar')` | all `None` → RAR unusable |
| 15 | `python -m ruff` / `mypy` | **no module** — declared, never installed |
| 16 | `.env` secret key | equals default placeholder `change-this-in-production` |
| 17 | `grep 'Depends(\|APIKeyHeader\|OAuth' malguard/` | **0 matches** |
| 18 | `grep 'rate_limit\|slowapi' malguard/` | **0 call sites** |
| 19 | `grep hx-\|htmx templates/` | **0 attributes** — HTMX loaded, unused |
| 20 | `grep 'explanation' dashboard/templates/` | **0 matches** — computed, returned, never shown |
| 21 | `models/` sizes | RF **1,409,295 KB**, XGB 4.1 MB, LGBM 1.0 MB |
| 22 | byte scan of `malguard/**` for U+00E2 | **0 files** — no encoding corruption present in source |

---

## 6. Decision Requested

The audit phase is complete. **No implementation has started.** Approval is requested on:

1. **Acceptance of the findings** in §3 — in particular that C1/C2 constitute a correctness failure of the core feature, not a tuning issue.
2. **Adoption of `RECOVERY_ROADMAP.md`** M1→M12 as the implementation sequence, including the milestone gates G1–G12.
3. **The M3 decision point** — if aligning the PE analyzer to the EMBER 231-name schema proves too costly, accept the fallback of a system that returns `inconclusive` for formats it cannot serve, rather than shipping a fabricated verdict.
4. **The M7 decision point** — commit to SQL persistence *or* delete `malguard/db/**` and the Postgres service. Keeping both is not acceptable.
5. **Scope boundaries** in `FEATURE_RECOMMENDATIONS.md` §3 — specifically: no Celery/Redis, no archive extraction, no live malware acquisition, no new datasets before the schema contract exists.

---

## 7. Deliverables Index

| # | Document | Contents |
| --- | --- | --- |
| 1 | `PROJECT_INVENTORY.md` | Component inventory, architecture diagram, environment snapshot, dead-code list |
| 2 | `ARCHITECTURE_REVIEW.md` | Intended vs actual, event-loop analysis, modularity/scalability/security/testing/deployment review, 7 recommendations |
| 3 | `GAP_ANALYSIS.md` | 7 C / 14 H / 32 M / 15 L findings with evidence, fix, effort; functional completeness matrix |
| 4 | `ML_AUDIT.md` | Model artifacts, feature-schema mismatch, evaluation integrity, reproducibility, explainability, registry, 14 findings |
| 5 | `DATASET_STRATEGY.md` | What is present (13.42 GB, 2 usable datasets), per-dataset assessment, adapter review, 5-phase strategy |
| 6 | `SECURITY_AUDIT.md` | Threat model, auth/CORS/secrets/input/deserialization/DoS/data/Docker review, 26 findings, positive controls |
| 7 | `FRONTEND_REVIEW.md` | Page inventory, 21 findings incl. XSS, fake progress, mislabelled panels, false claims |
| 8 | `TESTING_STRATEGY.md` | Measured 98 tests / 53 % coverage, what is and is not protected, 13 gaps, 5-layer strategy |
| 9 | `FEATURE_RECOMMENDATIONS.md` | Plan-vs-reality table, P0–P3 recommendations, explicitly-recommended-against list |
| 10 | `RECOVERY_ROADMAP.md` | M1–M12 with gates G1–G12, risk register, definition of done |
| 11 | `MASTER_AUDIT_REPORT.md` | This document |
