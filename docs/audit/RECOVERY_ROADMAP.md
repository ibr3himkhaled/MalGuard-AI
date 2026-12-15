# RECOVERY ROADMAP — MalGuard AI

**Audit date:** 2026-09-25
**Status:** approved and in progress. **M1 (Stabilise) completed and Gate G1 passed on 2026-09-25. M2 (Honesty Pass) completed and Gate G2 passed on 2026-09-25. M3–M6 completed, gates passed. M7 (Persistence Decision) completed and Gate G7 passed on 2026-09-26. M8 (Dataset Recovery & Honesty) completed and Gate G8 closed on 2026-09-27. M9 (Reproducible ML) completed and Gate G9 closed on 2026-09-27** — one command regenerates the per-format recorded metrics from hash-verified data, delta 0.0; it also found that every corpus row is duplicated exactly twice (640,000 rows are 320,000 distinct samples) and that the training script is no longer re-runnable. **M9.1 (Sample-Count Remediation) completed on 2026-09-28** — `num_samples` now means distinct samples throughout, the legacy training script can no longer write to the production model directory, and the pooled 1,212,000-row metrics are preserved but marked unverified and withheld; full suite 1014 passed, all 6 production artifacts unchanged, no retrain. M9.1 does not authorise a retrain. **M10 (Frontend Completion) executed on 2026-09-28 and completed with two documented gaps; Gate G10 is NOT passed** — 3 of its 4 clauses are met (server-side pagination/filtering/search verified by 131 tests, no `Math.random` in templates, risk explanation rendered) and the fourth, "dashboard renders with the network disabled", is unmet because **FE-14 CDN vendoring was not delivered**, so Tailwind Play and Chart.js are still fetched from jsDelivr and `style-src` still permits `'unsafe-inline'`. FE-09 and FE-16 are partial. M10 also fixed a live cross-user report-disclosure vulnerability and two latent honesty bugs (`risk_score` conflating 0.0 with "never measured"; a `model_signal`/`model_output` CHECK/ORM/engine disagreement), full suite 1235 passed, all 8 protected artifacts unchanged, no browser verification performed. **M10.1 (Frontend Completion, Recovery & Hardening) completed on 2026-09-29; Gate G10 is now CLOSED on all four clauses** — FE-14 vendored every external frontend dependency (Tailwind compiled, Chart.js, Inter subsets self-hosted) and emptied all three CSP origin tuples; a production-database incident was recovered to an empty, verified, revision-`8c1d4f2a9b30` state (SHA-256 `06f2f6cc…d964949`); the stale-schema startup contract, the seed timestamp bug, and a credential-store isolation gap were fixed; the M10 migration was corrected after rehearsal on a populated copy showed it rewrote rows before widening its CHECK; a guarded 10,000-row history benchmark passed the 500 ms unfiltered p95 budget (admin p95 27.8 ms); and **the real-browser run found two silent script-load-order bugs that every static and Node layer had passed** — `MG.recallPending()` throwing on every upload page load, and the dashboard charts never drawing — both now fixed and pinned by 9 mutation-checked tests. Full suite **1306 passed**, production `malguard.db` and `users.json` unchanged. **A second browser pass later the same day found a third silent defect and closed the last CSP exception.** Removing `'unsafe-inline'` from `style-src` was supposed to be tidying, but a nonce in `style-src` causes `'unsafe-inline'` to be *ignored* — so the three `style="width: N%"` attributes that exception existed for had been refused all along, and every additivity and feature-importance bar on the result page was rendering at its default width (30 bars measured at two widths, 0 and 100) while the number printed beside it stayed correct. Nothing asserted that a bar was drawn. The widths now ride in a per-request nonce'd `<style>` block; `style-src` is `'self'` plus a nonce with no exception, pinned by two static tests and by a browser check that compares each bar's painted width against the share its own rule declares (worst drift 0.02px). Two further defects in earlier M10.1 code were found and fixed the same way: a bearer-authenticated request clobbered a live session's CSRF cookie, and a test fixture still encoded a verdict rule that had since been made authoritative. A second harness, `scripts/verify_browser_workflows.py`, now drives real Chrome through the complete upload-to-terminal-state path, the failed and never-scored presentations, interrupted-upload recovery, session expiry and re-login, two role-scoped sessions, and history filtering, deep pages and malformed input — 55/55 checks at 10,000 rows, deep page 398/403, 0 external requests, no page errors. Full suite **1322 passed**, production `malguard.db` and `users.json` unchanged by hash. **M11 (Deployment & Quality Gates) executed and G11 is OPEN** - lint and types clean, coverage 82 %, worker subprocess coverage raised from 0 % to 95 %, seven CI jobs authored, and the Docker daemon found not running. **M11.1 (Environmental Verification) executed on 2026-10-03** - the repository is now under version control on `main` (456 tracked files, no remote), and the clean checkout is verified green: **1074 passed, 360 skipped, 0 failed** on a fresh clone with its own virtualenv. That last number was not a formality; the suite had **65 failures on any clean checkout**, all of them asserting properties of the deliberately-untracked deployment rather than of the code, which meant G11's "CI green on a clean checkout" clause was unreachable rather than merely unmet. Those tests now skip where the artefacts are absent - a skip, not a pass - and run unchanged where they exist. A second defect surfaced the same way: an unanchored `models/` rule had excluded `malguard/db/models/` and `malguard/ml/models/` from the baseline commit, so a clone could not import the ORM at all; both that and the suite failure are now pinned by tests. G11 remains **OPEN** on exactly one clause: **CI has still never run on a runner**, because there is no remote and none may be created from here. The other two blockers are closed. The Docker daemon turned out to be installed and merely stopped; it was started, and the image was rebuilt **from the clean checkout** and verified — non-root uid 10001, no data or secrets in the image, `docker compose up --build` healthy and serving, storage surviving restart and `down`/`up`, shutdown handler running to completion, real Chrome rendering 6/6 dashboard pages with 0 external requests, and all **180** tracked source files in the image byte-identical to the build checkout. The image is not bit-reproducible by digest, and 147 of those files differ from the committed blobs only in line endings because the clone had `core.autocrlf=true` and the repository has no `.gitattributes`. Clean-checkout coverage was measured at **77.93 %**, so the coverage clause is now met in the environment where it matters, not just in the deployment-present one. Closing G11 now needs a provider credential and a push, not engineering: expected green figures are 1074 passed, 360 skipped, coverage 77.93 %. All 10 protected artefacts are byte-identical, production sits at revision `8c1d4f2a9b30` with 0 analyses and 0 users, no model was retrained and no migration was run. M12 onward are still unexecuted.

---

## 0. Ground Rules for the Recovery Phase

1. **Read-only audit is complete.** All 11 deliverables in `docs/audit/` were produced from the code as found; no application code was modified.
2. **One milestone at a time**, each with an explicit verification gate that must pass before the next begins.
3. **Every fix lands with a regression test.** A fix without a test that fails before and passes after does not count as done.
4. **No new features until M5.** Credibility first.
5. **Nothing is claimed in the UI that the system does not actually do** — this rule is enforced at M2 and re-checked at M12.

---

## Milestone Map

| # | Milestone | Closes | Primary evidence of completion |
| --- | --- | --- | --- |
| M1 | Stabilise | C3, C4, M1, M2, M24, TST-3 | `pytest` green with 4 new regression tests |
| M2 | Honesty pass | FE-01, FE-06, FE-07, FE-08, H11, H12, M17, M18, L13 | Manual page-by-page claim audit |
| M3 | Feature-schema contract | **C1, C2**, ML-1, ML-3, M25, TST-1 | Contract test gate |
| M4 | Execution isolation | **C6, C7**, SEC-02/03/07/08, M4 | 12 concurrent analyses, API stays responsive |
| M5 | Security baseline | C5, SEC-04/05/06/13/15/21, H14 | Security test suite |
| M6 | Explainability & verdicts | H1, H4, FE-04, FE-05, F-1, F-7 | Panels match their labels |
| M7 | Persistence decision | H6, SEC-15, M19, M22 | Either DB wired or `db/` removed |
| M8 | Dataset recovery & honesty | DS-1..DS-9, H2, F-11 | 10/10 adapters report true status — **gate closed 2026-09-27** |
| M9 | Reproducible ML | H9, ML-5, ML-6, F-6 | One command regenerates recorded metrics — **gate closed 2026-09-27**; found 2× row duplication and a non-rerunnable pipeline |
| M9.1 | Sample-count remediation | H9, ML-5 | Counts corrected at distinct/row level, training entry point contained — **closed 2026-09-28** |
| M9.2 | Vectorizer recovery | H9, ML-5, F-6 | `thrember` recovered, hash-pinned, behaviourally verified; clean env 1054 passed — **closed 2026-09-28** |
| M10 | Frontend completion | FE-09, FE-10, FE-11, FE-12, FE-13, FE-17, F-3 | History with pagination works — **met**; G10 as a whole **not** passed (FE-14 outstanding) |
| M11 | Deployment & quality gates | SEC-11/12, M8, M9, M26–M29, L1, L2, TST-10 | `docker compose up` works; `ruff`+`mypy`+CI green — compose, lint, types, coverage and clean checkout **met**; **CI runner not met**, so G11 is **OPEN** |
| M12.1 | Detection capability: dataset, features, protocol, experiment | M9-LEAK-001 (split-side), ML-2, ML-4, ML-7 | One command; paired controlled experiment — **delivered 2026-10-03**, production untouched |
| M12.2 | PE Sprint 2: `.NET` + Win64, subtype safety, reproducibility | Subtype routing, schema repairs, ablation | One command; 3-arm ablation; subtype gate — **delivered 2026-10-03**, production untouched |
| M12.3 | PE Sprint 3: subtype truth, capability metadata, safe routing | Subtype support claims, `universal` exemption, challenge FNR decomposition | Feature-derived inventory; honest capability records; experimental router — **delivered 2026-10-04**, production untouched |
| M12.4 | PE Sprint 4: Win32 training corpus suitability | Win32 claimability, leakage, temporal structure, schema fit | 11.48 GiB corpus fetched to `E:`, integrity-verified, zero leakage — **decision C**, production untouched |
| M12.5 | PE Sprint 5: the Win32 model, trained and evaluated | M12.4 priority 1; Win32 routing gap | `win32_candidate` v0.1.0 trained, evaluated on 346,553 test rows and on challenge data, routed behind subtype-aware gating — **delivered 2026-10-04**, **experimental, not production-active** |
| M12.6 | Capability contract and central routing | `universal` exemption, every-`*.json` discovery, unregistered routing rule | One capability contract (format / subtype / three axes); one router with a stated deterministic rule; honest refusals in UI and report — **delivered 2026-10-05**, **production models untouched** |
| M12.7 | PE Sprint 7: Win64 + .NET subtype models | M12.6 priority 1 (the refused-subtype gap) | `win64_candidate` v0.1.0 and `dotnet_candidate` v0.1.0 trained from the existing local corpus, evaluated on own-subtype test + challenge, routed by detected PE subtype — **delivered 2026-10-05**, **both experimental, neither production-active**, no download, no product-code change |
| M12 | Final review & demo prep | Everything remaining | Full regression + claim audit + report |

### Live measurements and release blockers (recorded during M1 / M2)

These are observed measurements, not hypothetical audit findings. They stay here
until the milestone that owns them closes.

- **C6 confirmed live.** During the M1 verification a `GET /api/v1/analyze/{id}`
  issued at t = 597 ms did not return until t = 5407 ms — a **4.8 s event-loop
  stall** caused by CPU-bound analysis running on the request/`BackgroundTasks`
  path. Nothing in M1, M2 or M3 removes this; only **M4** does.
- **Release blockers still open:** no authentication (C5 / SEC-01), no rate
  limiting (SEC-06), no execution isolation (C7), no enforced analysis timeout
  (`settings.analysis_timeout_seconds` is currently dead), and CORS configured
  with `allow_origins=["*"]` plus `allow_credentials=True`.
  **This system must not be described as production-ready while any of these are open.**
- **Ordering constraint:** M4 (execution isolation) must land **before** the
  application is run with concurrent production uploads. M6 stays a separate
  milestone, but its explainability/verdict work must also be scheduled before
  concurrent production traffic is enabled. **Both M4 and M6 are now complete**,
  so this constraint is satisfied. **D3 persistence was closed by M7 on
  2026-09-26** — the SQL path is live, migrated and verified. **`SEC-20`
  (quarantine) is now the only open item from this list before production
  traffic.**

---

## M1 — Stabilise (do first; nothing else is safe until this lands)

**Scope**

| Fix | File |
| --- | --- |
| `dangerous_perms` variable name | `malguard/risk/engine.py:93` |
| Queued/processing state retrievable — return `202` + status, or expose `task_queue.get_status()` on its own route | `api/analysis_store.py:125`, `api/routes/analyze.py:226` |
| Replace `except Exception: pass` with logged, surfaced failure | `api/routes/analyze.py:66-72` |
| Add an `inconclusive`/`error` risk state so failed analyses are not scored `0.0 / low` | `risk/engine.py:246` |
| Real dependency checks in `/api/v1/health` | `api/routes/health.py` |
| Guard `setup_logging()` against duplicate handlers | `common/utils/logger.py:10-24` |
| Delete the orphaned 37.5 MB upload in `uploads/` (audit artefact) + add a startup sweep | `uploads/` |

**Tests to add:** regression for the `dangerous_permissions` path; queued-state retrievable; store round-trip; corrupted `analyses.json` handled loudly.

**Gate G1:** `pytest -q` green including ≥4 new tests; `POST /upload` → `GET /{id}` returns a non-404 status while running; `risk_engine.compute({'dangerous_permissions': 3}, None)` no longer raises.

---

## M2 — Honesty Pass (pure removal/correction; low risk, high credibility)

**Scope**

- FE-01 XSS: replace `innerHTML` sinks with `textContent` (`upload.html:105,125,152`).
- FE-06 `about.html`: correct Python version, drop Plotly/SHAP claims, use real accuracy (96.22 %) or remove the number, fix "2,381 PE Features", fix "5 Formats", drop the non-existent capabilities.
- FE-07 `upload.html:65`: real size limit (200 MB), real retention behaviour, real extension list.
- FE-08 `models.html:9,88`: correct training claim, remove reference to `scripts/train_all_models.py`.
- H11/H12/M17/M18/L13: footer metric from the registry; format count from `ALL_EXTENSIONS`.
- FE-04/FE-05 quick fix: **rename** the panels now ("Global Feature Importance (impurity-based)", "Model Feature Weights"); full SHAP wiring deferred to M6.
- FE-02 quick fix: remove the "Ensemble: RF + XGBoost + LightGBM" string.

**Gate G2:** every template string checked against a fact table (no metric, count, capability or limit hardcoded); XSS filename `<img src=x onerror=alert(1)>.exe` renders as literal text in the progress panel.

---

## M3 — Feature-Schema Contract (the central fix)

**Scope**

1. Define a `FeatureSchema` per analyzer: the exact ordered list of names it produces.
2. Persist the required schema with the model (it already is — `models/*.json:feature_names`).
3. `MLEngine._vectorize` **raises on mismatch** instead of zero-filling (`ml/engine.py:58-64`).
4. Single evaluation site: remove the always-failing analyzer-level `predict()` calls, or make the pipeline the only caller.
5. Route by compatibility: formats the model cannot serve return `inconclusive` (F-1), never a fabricated probability.
6. Realign the PE analyzer to the model's 231-name schema (EMBER/thrember feature extraction) — or, if that is too large for M3, land steps 1–5 first so the system *refuses* rather than lies, and schedule the PE alignment as **M3b**.
7. `target_analyzer` compatibility matrix exposed in the API and UI (F-4).

**Tests:** the contract test from `TESTING_STRATEGY.md` §3 T-1, run in CI.

**Gate G3:** uploading `Write-Host "hello world"` no longer yields `is_malicious=True`; unrelated `.exe`/`.zip` no longer produce byte-identical confidences; the contract test fails on a deliberately broken schema and passes on the fixed one.

> **Decision point:** M3 is the largest single change. If the EMBER PE feature alignment proves too costly, the acceptable fallback is a system that reports `inconclusive` for formats it cannot serve. What is *not* acceptable is shipping C1.

---

## M4 — Execution Isolation

**Scope**

1. Move `_run_analysis` off the event loop into a bounded worker (`ProcessPoolExecutor` with `max_workers=N`, or a dedicated thread pool with a semaphore — Celery/Redis explicitly **not** required).
2. Enforce `settings.analysis_timeout_seconds` (currently dead).
3. Enforce `security/limits.py` constants.
4. Chunked upload with early size abort (SEC-09); stop reading the whole body into RAM.
5. Vectorise PE entropy/histogram with `numpy.bincount` (M4) — 256 full passes → 1 pass.
6. Cache `get_feature_importance()` at registration (M5) — 50 ms → ~0.
7. Cap `task_queue`/`analysis_store` growth (SEC-23).

**Gate G4:** with 12 concurrent 37 MB uploads in flight, `GET /api/v1/health` responds in < 200 ms throughout; peak RSS bounded; a deliberately hanging analysis is terminated at the configured timeout; PE extraction for a 37.5 MB file well under the current 12.61 s.

---

## M5 — Security Baseline

**Scope:** SEC-01 (API-key middleware), SEC-04 (CORS origin list), SEC-05 (fail-fast on default secret when `env=production`), SEC-06 (rate limiter), SEC-13 (security headers), SEC-15 (atomic `analyses.json` write), SEC-16/17 (path + `Content-Disposition`), SEC-18 (magic-byte detection), SEC-20 (quarantine wiring — now meaningful because M3 landed).

**Tests:** auth rejection, rate-limit 429, CORS origin echo, XSS round-trip, artifact-hash verification.

**Gate G5:** `pytest` security suite green; unauthenticated call to `/api/v1/analyze/upload` → 401; 31st request in a minute → 429; response headers include `X-Content-Type-Options` and a CSP.

> **Status: COMPLETE — G5 PASS (4/4).** Report: `M5_COMPLETION_REPORT.md`.
> 515 passed / 2 warnings, security suite 237 passed, coverage 69 %, M5-touched
> scope lint-clean, 78/78 live checks against `uvicorn`, production history
> byte-identical. All four G5 criteria verified.
>
> Nine defects were found and fixed during M5 verification, including four in the
> final pass: **no security headers at all** (the fourth G5 criterion was
> genuinely unmet), a **ReportLab markup-injection** sink in report generation,
> a **report directory that was never created at write time**, and the
> **absolute-path leak / uploader-echoing `Content-Disposition`** (SEC-16/17).
>
> **SEC-20 (quarantine) remains open and is deliberately deferred.** The audit
> says "wire post-fix of C1" but never defines the trigger, and every plausible
> trigger silently changes which files get analysed. `QuarantineManager` is
> intact; closing it needs a decided trigger policy and belongs with M7/M8.
> See `M5_COMPLETION_REPORT.md` §6 for the full limitation list, including
> per-process rate limiting. The `'unsafe-inline'` once left in `style-src`
> pending FE-14 vendoring **is now closed**: FE-14 delivered in M10.1, and the
> last exception -- three `style="width: N%"` attributes whose values are
> computed per finding -- was removed at the same time. Removing it exposed a
> defect rather than causing one: a nonce in `style-src` causes
> `'unsafe-inline'` to be *ignored*, so those attributes had been refused all
> along and every data bar on the result page had been rendering at its default
> width. Only measuring a bar in a real browser found it. `style-src` is now
> `'self'` plus a nonce with no exception, pinned by two static tests and by the
> declared-share-vs-painted-width check in `scripts/verify_browser_workflows.py`.

---

## M6 — Explainability & Verdicts

**Scope:** wire `ml/explainability/shap_explainer.py` (TreeExplainer) **or** permanently drop the word SHAP everywhere; correct the ML-confidence description so it reports P(predicted class) (H4); implement F-1 verdict states; real entropy/size values in the detail panel (FE-05).

> The M2 pass already renamed the panel away from SHAP and made the four verdict
> states visible in the UI. The underlying explainability wiring still belongs to
> M6, and M6 must be scheduled before concurrent production uploads are enabled
> (see the ordering constraint in the Milestone Map).

**Gate G6:** a benign file's explanation no longer reads "predicted malware"; every panel label matches the quantity it displays; signed contributions are genuinely signed.

> **Status: COMPLETE - G6 PASS (3/3).** Report: `M6_COMPLETION_REPORT.md`.
> 568 passed / 5 warnings, coverage 72 %, security suite 237 passed, M4 isolation
> + security 261 passed, M6-scope lint clean, 40/40 live checks against `uvicorn`.
>
> The choice was to wire SHAP for real, not to drop the word: verified TreeSHAP
> on registered tree models, in log-odds units with a disclosed zero-feature
> baseline, additivity enforced. M3's D2 contract is intact — out-of-schema input
> still refuses to be scored. The four verdict states (F-1) are implemented across
> the store, API, dashboard and PDF, and ML confidence now reads as
> P(predicted class) (H4).
>
> Nine further defects were found and fixed during verification, including
> `generate_summary_pdf` averaging crashed analyses' `0.0` into the risk average
> — the exact confusion the verdict contract exists to prevent. `SEC-20`
> (quarantine) remains open, as at M5. D3 persistence stays deferred to M7.
> See `M6_COMPLETION_REPORT.md` 6 for the full limitation list.

---

## M7 — Persistence Decision

**Scope:** choose one —
- **(a) Commit to SQL:** stop ignoring `malguard/db/migrations/versions/`, generate an initial migration, wire `analysis_store` through `get_db`, drop the JSON file store.
- **(b) Delete the DB layer:** remove `malguard/db/**`, `alembic.ini`, the `database_url` setting, and the Postgres service from `docker-compose.yml`; keep (and harden) the JSON store with atomic writes + TTL.

Also: persist features (M19) if explainability needs them across restarts; add retention policy (M22).

**Gate G7:** exactly one persistence path exists and is tested; `docker-compose.yml` contains no unused service.

> **Status: COMPLETE — G7 PASS (2/2).** Report: `M7_COMPLETION_REPORT.md`.
> Option **(a)**, commit to SQL. 667 passed, 76 % coverage, M5 security 238
> passed, M4 isolation + security 241 passed, M7-scope `ruff` and `mypy` clean,
> `alembic check` reports no drift, and the production legacy file is
> byte-identical after the full suite.
>
> The store kept its whole public API and `AnalysisResult` return type, so the
> routes, the dashboard and the M4 executor were not rewritten — a dict became a
> transactional schema. The JSON path survives only inside the one-shot importer,
> and a test walks the AST of `analysis_store` to keep it that way. The initial
> migration `1ec6034b4791` creates 16 application tables.
>
> The substantive result is that the honest answers M2 and M6 established are now
> **representable**: `is_malicious` is nullable, `risk_assessments.scored`
> separates "no score" from `0.0`, and `analyses.interrupted` distinguishes a
> crash from a failure. None of those fit in a list of dicts.
>
> Migration of the 152 existing records was verified end to end against a copy:
> validate → dry run (0 rows written) → import (152; 140 ML-backed, 12
> static-only) → verify (0 mismatches) → idempotent re-import → rollback
> (exactly 152, source untouched) → re-import. `legacy_imports` records the exact
> ids written, so rollback cannot touch a row created after the import.
>
> M19 landed as optional, **off by default**, digest-anchored feature storage
> with age and count retention (M22), and `/api/v1/health` now reports the
> database including schema currency.
>
> Defects found and fixed during verification are listed in the report §5,
> including a shutdown-ordering bug that left the SQLite file locked on Windows
> and a real detached-instance bug in the feature vector reads.
>
> **G7's second criterion (`docker-compose.yml` contains no unused service) was
> initially not met** and the check was nearly skipped: verifying it meant
> grepping for actual use, which found `redis` still provisioned with an unused
> `redis_url` setting, an unused dependency, and a `MALGUARD_REDIS_URL` line in
> `.env` whose own comment read "declared, not used". All removed. `api` and `db`
> remain, and `db` is now genuinely wired. **`SEC-20` (quarantine) remains open**,
> as at M5 and M6: `QuarantineManager` is intact and `file_samples.quarantined`
> now has somewhere to record the answer, but the trigger policy is still
> undecided. `celery`/`aiofiles`/`python-magic` (M28) stay with M11. M8 remains the
> milestone where the about page's accuracy claim has to become supportable or be
> removed.

---

## M8 — Dataset Recovery & Honesty

**Scope:** `DATASET_STRATEGY.md` D1 (de-duplicate ~9 GB, manifest, remove stale cache/nested dirs) → D2 (recover EMBER2024 PE) → D4 (wire `deduplicator`, fix or remove `balancer`); make `/api/v1/datasets` report real `validate()` status (H2) and build F-11.

**Gate G8:** all 10 adapters report their true status; no byte-identical file pair remains; `datasets/MANIFEST.json` records SHA-256 + row count + label histogram per source.

**Status: 3 of 3 met — G8 CLOSED 2026-09-27.** See `M8_FINAL_GATE_REPORT.md`
and `datasets/DEDUPLICATION_REPORT.md`.

- **Met — true status.** 10/10 adapters report a real state: 2 `available`
  (`ember2024_apk`, `ember2024_pdf`), 8 `missing`. `available` is no longer
  reachable as a verdict, `validation_pending` + `truncated` replace silent
  partial passes, and unknown counts stay `null` end to end.
- **Met — manifest.** 142/142 files hashed, **10,797,760,166 bytes**, plus a
  `sources` block with per-source SHA-256, row count, and label histogram for
  all 10 adapters. APK 512,000 rows (256k/256k); PDF 128,000 (64k/64k).
  The APK/PDF counts were previously recorded as 1,024,000 and 384,000; those
  figures counted each row twice under `apk/` and three times under `pdf/`
  because the census walked the flat/ copies as well as `raw/`.
- **Met — de-duplication.** **194** redundant files, **3,612,226,926 bytes**
  (not the ~9 GB estimate), removed after an out-of-tree recovery copy was
  written and re-verified. They came from `shutil.copy2` into
  `ember2024/*/flat/`; `raw/` is canonical. The regenerated manifest now
  reports **0 duplicate groups / 0 redundant bytes**, and the held-out
  evaluation reproduces bit-for-bit. See `DEDUPLICATION_REPORT.md`.
- **Also corrected:** M8 working notes said the collection was 13.4 GB and that
  archives were unverified. Both were wrong; the collection is 14.4 GB and the
  manifest now hashes archives by default (`--check` previously could not
  detect a changed archive).
- **Regression found and fixed while closing the gate:** the adapter copied all
  64 raw splits into `flat/` *before* checking whether the `.dat` features
  already existed, so any training preparation would have restored 2.6 GB of
  duplicates. Vectorization now stages JSONL in a disposable directory and
  keeps only the `.dat` output. Six regression tests pin it.
- **Not done:** EMBER2024 PE is still not recovered; `balancer` is unwired and
  `imblearn` is absent. Neither blocks G8.

---

## M9 — Reproducible ML

**Scope:** F-6 evaluation entry point; training manifest (data hash, commit, hyperparameters, dependency versions) written next to every model; pin dependencies (lockfile); move `train_universal.py` off `E:/EMBER2024` and `D:/MalGuard/...`; delete or regenerate the 0-byte training logs; add the contract test for metrics.

**Gate G9:** one documented command regenerates the metrics in `models/xgboost_v1.0.json` from hash-verified data (or the recorded metrics are replaced by what *can* be reproduced, with the old ones removed).

**Status: gate met on the first branch — G9 CLOSED 2026-09-27.** See
[`M9_COMPLETION_REPORT.md`](M9_COMPLETION_REPORT.md).

```
python -m scripts.evaluation.evaluate_model --model xgboost --format pdf --compare-sidecar
python -m scripts.evaluation.evaluate_model --model xgboost --format apk --compare-sidecar
```

Both reproduce every comparable recorded metric with delta `0.0`, from
hash-verified data, with a non-zero exit code on mismatch. The second branch
(replacing unreproducible figures) was *not* needed for the per-format
class-A metrics, and was **not** applied to the pooled ones — see below.

- **Met — evaluation entry point.** `scripts/evaluation/evaluate_model.py`:
  split files hash-verified before scoring, aggregate split digest, expected
  file-count check, threshold recorded with its source, confusion cells named
  and cross-checked against `n`, undefined metrics emitted as `null` with a
  reason (never `0.0` via `zero_division`), tolerance-based comparison reported
  both ways, environment versions captured. Exit `0` match / `1` mismatch / `2`
  digest mismatch, so it is a CI gate.
- **Met — the metrics are genuinely reproducible.** APK and PDF class-A keys in
  `provenance.metrics` match exactly: APK accuracy `0.8788125`, AUC
  `0.9532965442708333`, F1 `0.8769539925965097`, MCC `0.7579709196157741`;
  PDF accuracy `0.9423333333333334`, AUC `0.9801176388888889`, F1
  `0.9402314734841941`, MCC `0.8868629431063326`.
- **Met — new finding, higher severity than expected: every row is duplicated
  exactly twice.** All 128 files, `{2: N}` multiplicity with no exceptions, so
  640,000 rows are **320,000 distinct samples**. Uniform weighting, so the point
  estimates are unchanged (verified to `0.0`) and **M8's metric values stand**;
  what is wrong is the sample count attached to them. Any CI or power figure
  built on `n` is 2× off. M8's manifest counts rows and inherited this.
  See `M9-LEAK-001` in `docs/ml/DATA_LEAKAGE_AUDIT.md`.
- **Met — new finding: the pipeline is not re-runnable.** The feature schema is
  inferred from `train_files[0]` (line 198). Only APK and PDF remain locally, and
  those records carry 193 keys, so re-running today would build a **193-feature**
  model incompatible with the shipped 231-feature contract. The 38 PE-only keys
  (`dd_*`, `sec_*`, `vc_*`) came from formats that are gone. Recorded as P-1 in
  `TRAINING_PIPELINE.md`; the line was deliberately **not** changed, because
  altering it would change what the script produces relative to the artifacts it
  must explain.
- **Met — selection leakage confirmed in source.** `train_universal.py` picks
  the winner with `max(results, key=auc_roc)` over test-split scores, then
  activates it. The published `test_auc_roc` is the max of three optimistic
  estimates. `M9-LEAK-002`. Was already in each sidecar's `provenance.defects`
  from M8; M9 re-detects it mechanically from source so artifact and audit
  cannot drift.
- **Met — presentation now governed by one rule.**
  `malguard/ml/metric_display.py`: class A/B may be shown with scope, class C/D
  may not, pooled figures never render under a per-format label, and a generic
  headline will not silently substitute a per-format number. Applied to the
  footer, about page, models page and `/api/v1/models/`. Raw `metrics` blocks
  are unchanged for existing consumers; a `display` block is added.
- **Met — registry hardened.** `register()` refuses silent overwrite, refuses
  overwrite of an *active* model, refuses `activate=True`, and requires full
  provenance (`dataset_manifest_digest`, `code_commit`, `train_artifact_digest`,
  `config_digest`, `feature_names`, `feature_schema_id`, `trained_at`,
  `random_seed`). `register_experimental()` writes to `models/experiments/`
  under a relaxed requirement.
- **Fixed — `config_digest` was self-referential.** `asdict(self)` recursed
  into nested configs, and the digest depended on a second, path-dependent
  key exclusion. Same config, different digest, depending on the caller.
  `validate_split_consistency` had the same class of bug: it compared `Path`
  *names*, so `a/train.jsonl` and `b/train.jsonl` passed. Both fixed with tests.
- **Scope items not done, stated plainly:** no lockfile, and
  `train_universal.py` still hardcodes `E:/EMBER2024` and `D:/MalGuard/models`
  — the second is the *production* model directory, written via `joblib.dump`
  (line 411) with a hand-built sidecar (line 425) that contains no provenance.
  The script imports `ModelRegistry` and uses only `activate()`/`list_models()`,
  so **every M9 registry guard is bypassed by the existing pipeline.** The
  guards protect a future entry point, not this one. The 0-byte logs were not
  regenerated. Full requirements for a replacement entry point are specified in
  `TRAINING_PIPELINE.md`; writing it is a retrain-adjacent change and was not
  undertaken. G9 is about reproducing *metrics*, which is met.
- **Explicitly not done:** the pooled 1,212,000-row figures were **not**
  deleted or replaced. G9's second branch would license it, but deleting a
  recorded number is a different decision from reproducing one, and it needs
  explicit approval. They remain, labelled class C, and are withheld from
  display. This supersedes the M8 note that removal "requires explicit
  decision" — the decision has now been *deferred*, deliberately.
- **Not done — PE.** `datasets/ember2024_pe/` does not exist and
  `datasets/ember2024/pe/raw/` is empty. PE remains extractor
  characterization only. See `docs/ml/PE_EVALUATION_STATUS.md`.
- **Protected state held.** No retrain, no overwrite, no activation. All three
  model binaries and all three sidecars match their pre-M9 SHA-256s; corpus
  manifest digest unchanged at `2b92489b…` (142 files,
  10,797,760,166 bytes). `flat/*.jsonl` count 0. Pre-M9 checkpoint
  `E:\MalGuard_checkpoints\m9_start_20260927_055243.zip`
  (`952f31f3ec8d6e7999a29a67456a498c228478c36d15808fb4cce603ca38b629`).
- **Tests.** Full suite **922 passed, 0 failed**; 132 of those are new M9 tests
  (19 of them against the real 10 GB corpus). `ruff` clean on all 13 M9 files.
  `mypy` reports 5 errors, all pre-existing in untouched `middleware.py` and
  `auth.py`; no M9 file has a type error.

---

## M9.1 — Sample-Count Remediation

**Scope:** correct the inflated sample counts M9 found, contain the legacy
training entry point, and record the pooled metrics honestly. **Completed
2026-09-28.** Full detail in
[`M9_1_COMPLETION_REPORT.md`](M9_1_COMPLETION_REPORT.md).

M9 measured the 2x duplication but did not fix the reporting. M9.1 did. No
retrain, no protected artifact touched, no M9 metric retracted.

- **Counts corrected.** All 128 corpus files are two identical halves
  (`files_where_raw_and_canonical_disagree = 0`), so `640,000` rows are
  `320,000` distinct samples, multiplicity exactly 2.0, cross-split and
  cross-format overlap 0, labels balanced at both levels. `num_samples` now
  means distinct samples, with `num_rows`, `duplicate_multiplicity` and a prose
  note published alongside. Corrected through
  `malguard/datasets/validation.py`, `malguard/datasets/base.py`,
  `malguard/common/types.py`, the health report, the dataset API,
  `scripts/ml/stamp_provenance.py` and three dataset documents. Point
  estimates are
  unaffected; only claimed precision changes. See
  [`docs/ml/DATASET_CARDINALITY_CORRECTION.md`](../ml/DATASET_CARDINALITY_CORRECTION.md).
- **Training script contained.** `train_universal.py` had `E:/EMBER2024` for
  input and wrote to `D:/MalGuard/models` — a routine run would have
  overwritten the production models in place. Now: no hardcoded paths, output
  isolated under `experiments/`, pre-existing output refused, production
  activation gated behind `--allow-production-write`, `--dry-run` writes
  nothing, missing features rejected instead of zero-filled (38 legitimately
  optional PE-structural keys handled explicitly), recursive discovery after
  the flat glob was found to match 0 of 52 files, train/test overlap refused.
  Dry run on the real corpus: exit 0, nothing written, 231 features,
  520,000 → 260,000 train and 120,000 → 60,000 test. See
  [`docs/ml/TRAINING_ENTRYPOINT_SAFETY.md`](../ml/TRAINING_ENTRYPOINT_SAFETY.md).
- **Pooled metrics preserved, not endorsed.** All 11 metrics per model over
  `1,212,000` pooled rows are retained verbatim, marked unverified and
  withheld, in `docs/audit/evidence/m9_1/historical_metrics.json` with a
  `--check` mode. Distinct pooled count is unknown and is not estimated.
- **Two defects deliberately left open.** Test-set model selection
  (`train_universal.py:491` selects on test AUC, reported again at line 520)
  cannot be fixed without a retrain; `scripts/ml/train_universal_safe.py`
  remains a validation-only scaffold. Both are prerequisites for M10-scale
  retraining, not M9.1 scope.
- **Environment pinned, and the vectorizer gap now closed by M9.2.** At the time
  of M9.1, `requirements.lock.txt` pinned 178 packages but `thrember==0.1.0` was
  not on PyPI and was installed from a temp directory that no longer exists, so
  it was unreinstallable and survived only in the existing `.venv`. Clean-env
  suite at that point: 1001 passed, 7 failed, 6 errors — all 13 the PE/EMBER
  extraction tests needing `thrember`. M9.2 recovered and pinned it; see
  [M9.2](#m92--vectorizer-recovery) below. The `.venv` is no longer the only
  environment that can regenerate EMBER2024 features.
- **Verification.** Full suite **1014 passed, 0 failed, 0 errors**; 92 new
  M9.1 tests (74 unit, 18 integration). `ruff` and `mypy` clean on all changed
  files. Manifest 142/142 and 10,797,760,166 bytes with digest match; all 6
  production model and sidecar SHA-256s unchanged. A regression introduced
  during M9.1 — removing `safe_float`/`flatten_features` from the training
  script and breaking the conftest parity fixture — was caught by the full
  suite and fixed with delegating wrappers.

---

## M9.2 — Vectorizer Recovery

**Scope:** recover the EMBER2024 `thrember` feature vectorizer immutably, prove it
behaviourally identical to the original, and make the environment rebuildable.
**Completed 2026-09-28.** Full detail in
[`M9_2_COMPLETION_REPORT.md`](M9_2_COMPLETION_REPORT.md).

M9.1 closed every defect it could reach except one: the vectorizer itself. This
was the load-bearing one. No model could be re-evaluated, audited or retrained
while the package that produces their features was uninstallable — and the
failure was silent, because it imported fine.

- **Source recovered, not substituted.** The surviving installation was backed
  up first and verified against pip's own `RECORD` from both locations (24
  comparisons, 0 mismatches). The original source was then diffed against that
  backup: five modules, exact match. Pinned at
  `0ef753e81d98bf209f71b03cd331dfc190b5b54d` on
  `https://github.com/FutureComputing4AI/EMBER2024.git`; two commits carry
  byte-identical sources, so the reference cannot drift. Rebuilt into a
  vendored Apache-2.0 wheel, sha256 `412109e…`, payload byte-identical to the
  original install.
- **Compatibility proven behaviourally.** 18 reference cases record exact
  float32 digests, counts, labels and raised exceptions, generated from the
  *original* environment and reproduced in the clean one: 2568 features, 18
  cases identical. Ordered layout pinned — 1872 PE-structural, 696 non-PE — plus
  seven failure modes, because a more robust replacement is still an
  incompatible one. This is not the 231-feature universal contract, which is a
  derived order-sensitive projection (schema `9e8169dd826762ec`).
- **Environment rebuilt from committed files.** Clean-environment suite
  **1054 passed, 0 failed, 0 errors**, against M9.1's 1001/7/6. Isolation
  verified rather than assumed: no project `.venv` on `sys.path`, user site
  disabled, `thrember` resolved from the new venv.
- **Three defects found that a passing install would have hidden.**
  `androguard` was present with *no dist-info at all*, so M9.1's `pip list`
  dump silently omitted a direct dependency that code actually imports. The
  installer itself was unpinned, and Python 3.12's default pip 23.2.1 **cannot
  parse the new lock at all** — found by running it, not by reasoning. And a
  single pip `--hash` option silently forces `--require-hashes` mode on the whole
  file, rejecting every unhashed PyPI pin; the local wheel digest is now
  verified cryptographically instead, and catches a single flipped bit.
- **Verification.** Compatibility suite 40 passed; vectorizer identity 10 files
  identical / 7 expected differences / **0 unexpected**; lockfile audit 0
  malformed with all 31 direct dependencies present; environment vs lock 0
  mismatched; `ruff` and `mypy` clean on all M9.2 files; manifest 142/142; all
  6 production model and sidecar SHA-256s unchanged. Zero new lint or type
  findings.
- **Deliberately not fixed.** The vectorizer's failure modes are pinned as the
  contract rather than fixed, since models depend on them. `train_universal.py:491`
  still selects on test AUC — unfixable without an authorised retrain.
  `train_universal_safe.py` remains a validation-only scaffold. The pre-existing
  121 ruff findings and 30 mypy errors are M11 work.
- **Still unvalidated, and stated as such.** No local data for Win32, Win64,
  .NET or ELF, and **no labelled PE evaluation set**. PE compatibility is proven;
  PE accuracy is not measurable here and no figure is offered. The six-format
  historical metrics stay unverified and withheld. Retraining is now *possible*
  and still *unauthorised*; the preconditions are listed in the M9.2 report.

---

## M10 — Frontend Completion

**Scope:** FE-09 real history view; FE-10 server-side pagination; FE-11 correct "Recent Scans" ordering; FE-12 implement or remove Date Range; FE-13 remove `Math.random()` sparkline; FE-17 `risk-unknown` styling + chart slice; FE-14 vendor CDN assets into the empty `static/`; FE-15 drop HTMX; FE-16 accessibility pass; FE-19 consistent error/loading states; FE-20 correct upload endpoint + version mismatch; FE-21 render the risk explanation that is already computed.

**Gate G10:** history page paginates and filters server-side; `grep Math.random` returns nothing in templates; `grep explanation dashboard/templates/` returns a match; dashboard renders with the network disabled.

**Status (2026-09-28): executed. G10 NOT passed — 3 of 4 clauses met.**

| Clause | Result |
| --- | --- |
| History paginates and filters server-side | Met |
| No `Math.random` in templates | Met |
| Risk explanation rendered | Met |
| Renders with the network disabled | **Not met — blocked on FE-14** |

**Status (2026-09-29): M10.1 executed. G10 CLOSED — 4 of 4 clauses met.**

| Clause | Result | Evidence |
| --- | --- | --- |
| History paginates and filters server-side | Met | 131 tests + guarded 10,000-row benchmark |
| No `Math.random` in templates | Met | template scan |
| Risk explanation rendered | Met | `RESULT_PRESENTATION.md` |
| Renders with the network disabled | **Met** | real Chrome, 6/6 pages 200, **0** external requests; charts proven painted |

M10.1 delivered FE-14 (every external frontend dependency vendored, all three
CSP origin tuples emptied, `script-src` reduced to `'self'` + nonce), and then
found and fixed things the roadmap had not anticipated:

- **A production-database incident**, recovered to an empty, verified,
  revision-`8c1d4f2a9b30` state. Production deliberately stays at M8.
- **A migration defect** in `f1a7c93be204` that could never have succeeded on a
  database with evidence rows — it rewrote `model_output` to `model_signal`
  before widening the CHECK that permits those values. Found by rehearsing on a
  *populated* copy, which is the only way it could be found. Fixed to widen →
  rewrite → narrow, downgrade symmetric, 12 migration tests.
- **A credential-store isolation gap.** `--database` redirects SQLite, but auth
  is backed by `data/users.json`; a guarded benchmark's seed step wrote two
  accounts into the production credential store, which would have bypassed
  first-run state. `require_disposable_stores()` now refuses this. Accounts
  deleted and `users.json` emptied.
- **Two silent script-load-order bugs**, invisible to every static and Node
  layer that had passed: `MG.recallPending()` threw on every upload page load
  (resume-a-pending-upload was dead), and the dashboard's charts never drew
  (`new Chart` ran before a `defer`red Chart.js). Only the real browser could
  see these. Both fixed and pinned by 9 mutation-checked tests.
- **The seed timestamp bug**, a `docs/frontend/_seed_manifest.json` credential
  leak, the `MALGUARD_REQUIRE_DISPOSABLE_DB` semantics, and the
  stale-schema startup contract (`MALGUARD_MIGRATE_ON_STARTUP`, default `false`).

Full suite **1306 passed** at the time of this entry; production `malguard.db`
and `users.json` unchanged by hash across every operation. Still open, and not
claimed: migrating production to `f1a7c93be204` (separate authorisation), the
first-run administrator, populated-history rendering in a browser, the terminal
upload states in the UI, and browser-verified accessibility.

Per-item disposition: FE-10, FE-11, FE-12, FE-13, FE-15, FE-17, FE-19, FE-20,
FE-21, F-3 fixed. FE-09 partial (both routes still render `reports.html`).
FE-16 partial (markup asserted in tests, never verified in a browser).
**FE-14 not done**, and it is the sole blocker on the fourth clause plus the
`style-src` `'unsafe-inline'` carry-over noted in §M5.

> **Superseded on 2026-09-29, later the same day.** FE-14 was delivered in
> M10.1 and `style-src` no longer carries `'unsafe-inline'`, so both of the
> above are closed. The "still open" list is now down to two: the production
> migration (separate authorisation) and the first-run administrator. Populated
> history at 10,000 rows and the terminal upload states are now driven in real
> Chrome by `scripts/verify_browser_workflows.py` (55/55 checks, deep page
> 398/403, 0 external requests, no page errors). Browser-verified
> accessibility remains genuinely open. See `M10_1_COMPLETION_REPORT.md`.

M10 additionally found and fixed a cross-user report-disclosure vulnerability
(`/api/v1/reports/{id}`, its download, and the summary PDF were readable by any
authenticated user; the summary PDF contained every user's history), and two
latent honesty defects — `risk_score` rendering `0.0` for analyses that were
never scored, and a `risk_findings.evidence` CHECK/ORM/engine disagreement over
`model_output` vs `model_signal` that would have failed at runtime.

See `M10_COMPLETION_REPORT.md`, `docs/frontend/HISTORY_AND_PAGINATION.md`,
`docs/frontend/RESULT_PRESENTATION.md`, and
`docs/frontend/BROWSER_VERIFICATION.md`.

---

## M11 — Deployment & Quality Gates

**Scope:** fix `Dockerfile` (build order, `.dockerignore`, non-root `USER`, `HEALTHCHECK`, Python version match); remove unused Postgres/Redis **or** the code that ignores them; install `ruff` + `mypy` and make them pass; add `.github/workflows/ci.yml` running `ruff`, `mypy`, `pytest --cov --cov-fail-under=70`; initialise git; add `README.md`; remove dead code (`ml/ensemble.py` or wire it, `ml/benchmarking`, `train_full_apk.py`, 0-byte logs, orphan `.pyc`, `malguard.egg-info`, empty `static/` subdirs, unused `python-magic`/`celery`/`redis`/`aiofiles` deps or use them).

**Gate G11:** `docker compose up --build` serves a working dashboard; CI green on a clean checkout; `ruff check .` and `mypy malguard` clean; coverage ≥ 70 %.

**Status (2026-10-03): M11 executed, M11.1 executed in two passes. G11 OPEN on
one clause.** M11 delivered the deployment documentation, the seven-job CI
workflow, lint and types clean, subprocess coverage for `worker.py` raised from
0 % to 95 %, the accessibility audit and the SEC-20 finding. M11.1 then took the
three environmental blockers one at a time:

- **Clean checkout — MET, and it was not working.** Cloning the repository and
  running the suite there produced **65 failures out of 1434**. All 65 asserted
  properties of the *deployment* (`models/`, `data/`,
  `datasets/MANIFEST.json`, `.env`) rather than of the code, so they were
  unfalsifiable on any fresh clone and would have failed identically on every CI
  runner. Guards in `tests/conftest.py` now skip them where the artefacts are
  absent — a skip, never a pass, because "there is no production database here"
  is not "the production database is unmodified". Verified on a fresh clone with
  its own virtualenv: **1074 passed, 360 skipped, 0 failed**; lint and types
  clean; Alembic chain linear with `No new upgrade operations detected`.
- **Lint, types, coverage — MET in both environments.** `ruff check .` clean and
  mypy clean over 198 files, in the working tree and again in the fresh clone.
  Coverage **81.65 %** with the deployment present and **77.93 %** on the clean
  checkout, both above the 70 % gate; the clean-checkout figure is the one that
  counts for G11.
- **Docker — MET, verified.** The daemon turned out to be installed and merely
  stopped, so this blocker was environmental rather than real. It was started
  and the image rebuilt **from the clean checkout**: non-root uid 10001, no data,
  secrets, tests or datasets in the image, `docker compose up --build` healthy
  and serving, storage surviving restart and `down`/`up`, shutdown handler
  running to completion, real Chrome rendering 6/6 dashboard pages with 0
  external requests, and all **180** tracked source files in the image
  byte-identical to that checkout. Two deviations recorded rather than hidden:
  the build is not bit-reproducible by digest, and 147 of those 180 files carry
  CRLF because the build clone had `core.autocrlf=true` and the repository has
  no `.gitattributes`, so a Linux runner would produce a different image from
  the same commit.
- **CI runner — NOT MET, and this is the only remaining blocker.** No remote
  exists and none was created, because that is outside what this phase is
  authorised to do. Re-checked at the end: `git remote -v` empty, `.git/config`
  has no `[remote]`, no `gh` CLI, no `GITHUB_*`/`GITLAB_*`/`ACTIONS_*`/`RUNNER_*`/
  `CI` environment variable, no registered self-hosted runner. Two real defects
  were found by inspection and fixed — the `test` job did not set the isolation
  flags the documentation said it did, and every job installed with
  `--require-virtualenv` in a step where no virtualenv exists — but inspection is
  not execution. The lock file did resolve cleanly on `linux/amd64` during the
  image build, which retires the predicted first-run failure but is Debian, not
  `ubuntu-latest`, and is still not a CI result.

**Needed to close G11:** create a GitHub remote, push, and run the workflow,
recording the runner OS, Python version, per-job results, test count and
coverage. The expected green figures for that run are **1074 passed, 360 skipped,
coverage 77.93 %** — the 360 skips should remain skips. This is an operator
action requiring a provider credential, not engineering work. Full evidence in
`docs/audit/M11_1_COMPLETION_REPORT.md` §A–E.

---

## M12 — Final Review & Demo Preparation

**Scope:**
- Full regression run against the original functional checklist.
- Re-run every reproduction probe from `GAP_ANALYSIS.md` and confirm each CRITICAL/HIGH is closed or explicitly accepted with justification.
- Page-by-page claim audit (repeat of G2 against the final build).
- Prepare the demonstration script: one benign file, one malicious file, one unsupported/inconclusive file — showing honest states for all three.
- Write the final report: what was built, what was found, what was fixed, what remains, and the honest measured metrics.

**Gate G12:** all 11 audit documents updated with a "resolved / accepted / deferred" status per finding ID; no CRITICAL finding left unaddressed.

---

## M12.1 — Detection Capability: Dataset, Features, Protocol, Experiment

**Delivered 2026-10-03.** Scope was explicitly restricted to the core ML path
(dataset → extraction → schema → training → evaluation → artifact → inference).
All infrastructure work stayed deferred; **G11 remains OPEN and untouched.**

**Deliverables:** [`docs/ml/CORE_DATASET_EXPANSION.md`](../../ml/CORE_DATASET_EXPANSION.md) ·
[`CORE_FEATURE_ENGINEERING.md`](../../ml/CORE_FEATURE_ENGINEERING.md) ·
[`TRAINING_PROTOCOL.md`](../../ml/TRAINING_PROTOCOL.md) ·
[`TRAINING_EXPERIMENT_001.md`](../../ml/TRAINING_EXPERIMENT_001.md)

### What was found

The headline was not a missing feature. It was that **the corpus is physically
duplicated 2×**: 646,315 rows → **326,268 distinct samples**, 320,047 rows
removed (49.5 %). M9.1 fixed the *reporting* of this; M12.1 fixed the *consequence*.
A naive random split places both copies of most samples on opposite sides of the
train/validation boundary, so the validation figure M9 produced was optimistically
biased by an unquantified amount. De-duplication now runs **before** splitting,
and cross-split duplicates measure **0**.

Three further defects, each found by reading the extractor against a real record:

| Defect | Effect |
| --- | --- |
| `coff.get("time_date_stamp")` — thrember emits `timestamp` | `timestamp` was **0.0 for every PE ever seen** |
| `section.get("virtual_size")` — thrember emits `vsize` | `vc_0_size`/`vc_1_size` were **0.0 for every PE** |
| optional header read from the record root, not `header.optional` | the whole 20-column block was read out of `None` |
| `hash()` on the two thrember string fields | salted per process — **splits unfalsifiable across restarts**, invisible offline |

`timestamp` is now the **highest-importance feature in the trained model**
(0.02847 gain share, rank 1 of 373). A column that carried no information is the
one the model leans on most.

> **Corrected in M12.2.** Gain share is not evidence of usefulness. The M12.2
> ablation isolated the repairs and found that populating `timestamp` and the
> four other wrong-field columns correctly moves test AUC by **+0.00006**
> [+0.00002, +0.00011], with MCC and FPR moving the *wrong way*. The repairs buy
> no benign-vs-malicious discrimination. They do buy a large gain on malformed
> PEs (challenge `unknown` FNR 0.77816 → 0.18659). See `PE_ABLATION_STUDY.md` §4.1.

Two more honesty defects, both in code that *looked* like it was reporting:

- **`delong_auc` returned `p=None` for every input**, not just near-identical
  models. The covariance was an outer product (`[[a²,ab],[ab,b²]]`), rank 1 by
  construction, so the singular-matrix guard fired universally. The first full
  run recorded `p: null` and that was **accepted as a finding**. Separately,
  `_placement_values` returned a scalar instead of per-sample values, which
  invalidated the covariance a second way. Rewritten and verified against
  brute-force pairwise counts to 6.9e-18.
- **`wrote_production_model_dir` was a hardcoded `False`** and `MCC` returned
  `0.0` when undefined. Both now report what they measured (`nan`, and a
  path-derived answer).

### What was built

- **Dataset** — EMBER2024 `.NET` (PE) + challenge, 1.19 GB, Apache-2.0,
  128 files. Chosen over Win64 (8.2 GB) and full PE (23.1 GB) on size and on the
  fact that EMBER's extractor *is* the one the contract targets. The adapter
  gained `pe_subtypes` and `include_challenge`, because the existing
  `download()` had no way to avoid a **23 GB** fetch.
- **Schema `1.1.0`**, id `b8ea3cc711f85c2b` — **373 features** (231 inherited
  prefix-identical + 142 new), float64. Added **alongside** `1.0.0`, not over it:
  `MLEngine._schema_for` hard-bound `universal` to the 231-name contract, so
  bumping in place would have stopped the active production model loading.
- **Training protocol** — one command
  (`python -m scripts.ml.train_pe_experiment`), no flag that writes to production,
  no flag that activates. Test isolation is **structural**:
  `SplitBundle.rows("test")` raises, `test_rows()` demands a `TestPurpose` and
  writes to a `SelectionLedger`, and `assert_test_untouched` rejects any selection
  decision filed under a lawful purpose.
- **130 new tests** across 13 groups; full ML suite **290 passed, 1 xfailed**.

### Result

EMBER2024 `.NET`, 326,268 distinct samples, seed 20261003,
fingerprint `9a415e762b2e4a96cf381d385963aa00`.

| | Validation | **Final test** | Challenge |
| --- | ---: | ---: | ---: |
| ROC AUC | 0.99877 | **0.99735** | `nan` |
| MCC | 0.96980 | **0.95202** | `nan` |
| F1 | 0.98491 | **0.97610** | 0.95585 |
| FPR | 0.01615 | **0.02768** | `nan` |
| FNR | 0.01405 | **0.02033** | **0.08456** |

Artifact `06ec5c819d786ca994d9d73fcc8186085f63a28ae1a2c556a65e9bf5c86306f7`.

**Paired controlled comparison** against v1.0.0's 231 features on the *identical*
59,953 rows and identical split fingerprint: ΔAUC **+0.000310**, ΔMCC **+0.002290**,
DeLong **p = 1.13e-07**, paired bootstrap **p = 0.0005**, both CIs above zero.
FNR improved **14.2 % relative** (0.02370 → 0.02033); FPR worsened 4.1 %.

**No model was activated.** All three production digests verified unchanged, and
`UNIVERSAL_SCHEMA` still hashes to `9e8169dd826762ec`.

### Honest limitations carried forward

1. **`.NET` only** — 8.2 GB of Win64 unused. This is a .NET detector, not a PE detector.
2. **Challenge FNR 0.08456 — 4.2× the test FNR.** 534 files missed that ~70 AV
   products had already missed. The model is close to the AV consensus on what AV
   labels, and materially behind it on what AV does not.
3. **The improvement is significant but small** (ΔAUC 0.03 %), and the 5 repaired
   columns are confounded with the 142 new features in one comparison.
4. **Not bit-reproducible at fixed seed** (multi-threaded histogram accumulation).
5. **The deployed `xgboost_v1.0` was never measured under this protocol**, so
   "beats production" is not a claim this run supports.

**Gate G12.1:** met for the core ML path. Activation remains unauthorised.

---

## M12.2 — PE Sprint 2: `.NET` + Win64, subtype safety, reproducibility

**Status:** complete. **No model activated; no production artifact touched.**
**Deliverables:** `docs/ml/PE_SPRINT_2_REPORT.md`, `PE_ABLATION_STUDY.md`,
`PE_SUBTYPE_SUPPORT.md`, `PE_REPRODUCIBILITY.md`.
**Tests:** 161 new across three files; full ML suite **502 passed, 1 xfailed**.

### The premise corrections

Three beliefs this milestone inherited were wrong, and two of them were wrong in
the direction of over-claiming:

| Inherited belief | What was actually true |
| --- | --- |
| Feature generation uses runtime-randomised `hash()` | It has used SHA-256 `stable_string_key` since before baseline `4fe92f0`. `hash()` was historical *training* code only. Determinism was **verified**, not repaired. |
| Artifacts are not bit-reproducible at fixed seed (multi-threaded accumulation) | **True of the file, false of the model.** Cause: the payload embeds `trained_at`. All three estimators are bit-reproducible in every condition tested. |
| Cross-split duplicates are 0 only because de-duplication ran first | EMBER2024's splits are **sample-disjoint before de-duplication**. Measured 0 on raw sidecars. |

The genuine defect was next door to the first premise: `machine` and `subsystem`
were perfectly deterministic and perfectly meaningless, carrying opaque hash
values where canonical PE/COFF codes belong. Schema **1.1.0 → 1.2.0**
(`4e90a866324b0758`), two values changed, no names or ordering, 1.1.0 not silently
mutated.

### Result

`exp-002-pe-dotnet-win64` — EMBER2024 `.NET` + Win64, 192 source files,
1,926,315 rows → **966,261 distinct** (49.84% removed), seed `20261004`, split
fingerprint `e38d1046d06bda0b6c513ef9aa97001e`, temporal at week granularity.
Train 660,000 / validation 120,000 / test 179,946 / challenge 6,315.

| Arm | Cols | Val AUC | Test AUC | Test MCC | Test FPR | Test FNR | Challenge FNR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `v1_0_0` | 231 | 0.99715 | 0.99690 | 0.95064 | 0.02388 | 0.02548 | 0.42328 |
| `control` | 231 | 0.99717 | 0.99696 | 0.94979 | 0.02557 | 0.02464 | 0.39715 |
| `extended` | 373 | 0.99770 | **0.99775** | **0.95786** | **0.02028** | **0.02187** | **0.37530** |

Paired, 400 stratified bootstrap replicates: repairs alone **+0.00006** AUC
(three of seven metrics move the wrong way); the 142 new features **+0.00078**
[+0.00070, +0.00087]. Test informed no selection; selection was validation ROC AUC
and `ablation.json` records `winner_declared: false`.

**No winner was declared.** The ablation runner is written so it cannot emit one.

### Three findings that change the roadmap

1. **The challenge set is 74% untrained subtypes.** Feature-detecting the subtype
   (the EMBER2024 challenge filenames carry none) shows win32 50.86% and
   malformed 22.91% — backed by **4 and 70 distinct training samples**. M12.1's
   challenge FNR of 0.08456 was measured on the same 6,315 rows; the
   `.NET`+Win64 candidate scores **0.37530, 4.4× worse**. Adding 513,107 Win64
   samples made evasion performance worse because the evasive set is mostly not
   `.NET` and not Win64. Restricted to supported subtypes it is 0.29288 — still
   13.4× the test FNR. **M12.1's challenge FNR was never a subtype-blind number
   and neither is this one.**

2. **Production misses 88.9% of Win64 evasive samples.** `xgboost_v1.0`, scored
   under this protocol on identical rows: Win64 challenge FNR **0.88943**. All
   three shipped models declare `target_analyzer: "universal"` and are therefore
   **exempt from the new subtype gate** — a Win64 upload is scored today with no
   per-subtype check. Deliberate exemption, uncomfortable number. Reported, not
   changed.

3. **The candidate significantly beats production and is still not deployable.**
   Paired: AUC **+0.00320** [+0.00302, +0.00340], FNR −0.10080 — but FPR
   **+0.01312**, significantly *worse*. The incumbent's apparent 3.5× FPR
   advantage is a threshold artefact: it shipped at an untuned `0.5` while the
   candidates used Youden's J, which maximises `TPR − FPR`. At **equal** FPR the
   candidate misses **2.5× less malware** (0.02187 vs 0.05492).

### Routing safety

`malguard/ml/pe_subtypes.py`. A PE model may only be asked about a subtype it was
trained **and** evaluated on; everything else returns "I do not know". Detection
is CLR-first (an AnyCPU assembly and a native AMD64 binary are both
`IMAGE_FILE_MACHINE_AMD64`). A missing CLR header is not a negative one. An empty
declaration means **supports nothing**. Supported: `dotnet`, `win64`. Refused:
`win32`, `unknown`, anything undeclared.

A real bug: `ModelRegistry.register` wrote the declaration to the sidecar but not
to the cached in-memory record, so a freshly registered PE model refused every PE
upload for its whole lifetime in the registering process and worked in the next
one. It passed a naive round-trip test because that test built a second registry.

### Audit findings that are not model results

- **Benign share is exactly 0.5000 in every train and test file.** Per-file 50/50
  construction; false-alarm rates describe the corpus, not deployment.
- **The challenge set spans all 64 weeks**, including every training week. Not
  temporally separated; must never be pooled with a temporal split.
- **Multiplicity-1 distinct samples = 6,315 = exactly the challenge count.**
  Every train/test sample appears ≥2×; row counts overstate evidence 2×.
- **`.NET` is the harder subtype** — FPR 0.03068 against Win64's 0.01509, on the
  subtype production actually targets.

### Honest limitations carried forward

1. **Win32 cannot be supported from this corpus.** 4 distinct training samples.
   EMBER2024's PE side has no `Win32_*` files. A separate source is required.
2. **The 142 new features regress the malformed-PE bucket** (challenge `unknown`
   FNR 0.18659 → 0.59572) while improving win32 and win64. Unexplained.
3. **Youden's J is the wrong threshold objective** if false alarms cost anything.
4. **No temporal holdout for the challenge set**, so it cannot be used for
   selection without leaking.
5. **Cross-machine and cross-version bit-identity are not claimed.**
6. **`NONDETERMINISTIC_PAYLOAD_KEYS` is hand-maintained**; a new wall-clock field
   silently breaks digest reproducibility.
7. **Production sidecar `schema_id` uses a different digest scheme**
   (`d0382dd831d6348a`, 16-hex) than the current universal digest
   (`9e8169dd826762ec`, 64-hex). Feature lists verified identical, so scoring is
   valid; the inconsistency is recorded, not fixed.

### Next, in priority order

1. **Acquire a Win32-labelled source.** The single largest gap: 50.86% of the
   challenge set, 4 training samples behind it.
2. **Re-threshold on a real cost ratio.** Discrimination is settled; the operating
   point is a product decision.
3. **Investigate the malformed-PE regression** from the 142 features.
4. **Build an evasion-aware training signal.** The test→challenge gap is a
   coverage problem, not a capacity one.
5. **Re-audit the `universal` exemption** against the 0.88943 Win64 figure.

**Gate G12.2:** met for the ML path. **Activation remains unauthorised** — the
candidate is better than production *and* has 2.8× its false-positive rate at the
selected operating point, which is not a deployable trade.

---

## M12.3 — PE Sprint 3: subtype truth, capability metadata, safe routing

**Delivered 2026-10-04.** Production untouched: no model activated, no sidecar
rewritten, `MLEngine` unmodified. Full suite **1,866 passed, 1 xfailed** (baseline 1,776 + 90
new). Full detail in `docs/ml/PE_SPRINT_3_REPORT.md`.

### The premise corrections

1. **"EMBER2024's PE side has no `Win32_*` files" — withdrawn.** It is false. `Win32_train.zip`
   (11.48 GiB) and `Win32_test.zip` (2.42 GiB) are published at `joyce8/EMBER2024`, Apache-2.0, at
   the same pinned revision (`3d23efe…`) as the `.NET` and Win64 corpora already accepted. M12.2's
   limitation 1 was wrong on the facts, and the reason it went unnoticed is that nobody had listed
   the repository tree. `Win32_test.zip` is now fetched, validated and on disk.
2. **"The candidate's 0.08456 challenge FNR" — it is not the candidate's.** That is M12.1's figure.
   The Sprint 2 candidate is **0.37530** on the same 6,315 rows — 4.4× worse.
3. **That 0.08456 is an operating point, not a model property.** M12.1 buys it with a **0.26406
   test FPR** — 26.4% of benign PE files quarantined — using a threshold chosen by Youden's J on a
   `.NET`-only validation set and applied to a corpus that is 65% Win64. Re-thresholded to equal
   false-alarm cost, **M12.1 goes from best (0.08456) to worst (0.49755)** and the production
   incumbent goes from worst (0.44386) to best (0.29200). The ranking inverts.

### What was measured

* **Subtype inventory, feature-derived** (never filenames — and filenames disagree with PE
  metadata on **19,680 rows, 1.02%**; 14,640 Win64-named files are .NET binaries, and every
  challenge filename carries the token `unknown`). `.NET` 226,441 distinct training samples and
  Win64 433,517 are **claimable**; Win32 (**4 samples, 0 benign**) and malformed/unknown
  (**38 samples, 55 benign corpus-wide**) are **not**, against a stated ≥1,000 policy.
* **The challenge set's composition is the finding.** win32 50.86% + unknown 22.91% =
  **73.77% of the rows being evaluated, backed by 42 distinct training samples**; the two subtypes
  with 660,000 training rows account for 26.2%.
* **Win64 degrades 21.72× from test to challenge despite 433,517 training samples.** More of the
  same distribution is what already failed — this is a distribution shift, not a coverage gap, and
  it is now separated from the Win32 coverage gap rather than lumped in with it.
* **M12.1's fitted matrix was reconstructed and verified** (`scripts/ml/reconstruct_prior_schema.py`).
  It declares schema 1.1.0, which no longer exists; scoring it would have meant feeding it features
  it was never fitted on, which yields numbers rather than an error. Four strategies were scored;
  the verified one reproduces M12.1's own recorded confusion matrix **exactly (tp 5,781 / fn 534)**
  and shows its 231 base columns came from the **v1.0.0 extractor except the five columns the 1.1.0
  repairs fixed**. Provenance drift that previously would have been guessed at is now recorded.
* **Threshold analysis, validation-only.** Ten operating points from five objectives, each frozen
  before test or challenge was read. The "M12.1 achieves 0.08456" phenomenon is reproducible by
  lowering a threshold: at `cost_ratio:10` the candidate reaches **0.11528** at test FPR 0.06443,
  and at `cost_ratio:50` **0.02676** at 0.15695 — 3.2× better than M12.1 at 60% of its false-alarm
  rate. **No winner declared:** no cost ratio is recorded anywhere in the repository.

### Capability metadata and routing

`target_analyzer` is a **contract binding, not a capability claim** — `universal` names a feature
schema and says nothing about what was measured. The three shipped sidecars' own
`split_description` reads *"per-format reproduction covers pdf and apk only."* `malguard/ml/capability.py`
separates the two with a three-state evidence marker (`validated` / `unvalidated` / `unknown`, so
"checked and failed" and "never checked" cannot share a value), and records `evaluation_subtypes`
separately from what is claimed.

**All three shipped models resolve to `can_score(any subtype) == False`.** No
`supported_pe_subtypes` key was added to any sidecar: a helpful edit filling in the subtypes they
were *probably* trained on would produce a file indistinguishable from one built from measurement.
A test fails if a future edit gives one of these artifacts a claim it has not earned.

`malguard/ml/pe_routing.py` is an **experimental, non-production** pure function with four
outcomes — `predict`, `unsupported_subtype`, `inconclusive_subtype`, `no_pe_capability` — keeping
"we need Win32 data" distinct from "we could not read this file". **ML capability and static
capability stay separate**: `BaseAnalyzer.analyze` is static-only by construction, the router has
no path to it, and abstention's worst outcome is a missing ML score, never a missed detection and
never a clean bill of health.

### Outcome selected: B — strengthen abstention (A documented, C open)

Selected by the causal analysis, not by preference, and **no further training job was started**.

* **A (integrate Win32) is warranted but deferred — and evaluation turned out to be enough.**
  The corpus exists; the blocker is a ~61–63 GiB peak against 24.2 GiB free on `D:` (`E:` has
  203.5 GiB and would hold it, but splitting volumes is an owner decision). More importantly, the
  2.42 GiB test split yields a feature-derived slice of **346,553 distinct Win32 samples at a
  0.4950 benign share** — 108× the PE corpus's Win32 rows, which have zero benign. A future
  sprint can *measure* Win32 capability from data already on disk before anyone commits to the
  11.48 GiB train split.
* **B is what the evidence demands now.** 36.37% of misses are malformed PE, whose corpus-wide
  benign count is **55** — the constraint is the absence of benign examples, and those must be
  found before they can be collected, since `unknown` is by construction the set of files the
  current contract cannot classify. Separately, the incumbent's **0.88943 Win64 challenge FNR is
  an abstention failure, not an accuracy failure**: it answers confidently on a subtype with no
  evidence behind it.
* **C (Win64 shift) is real and recorded as open.**

### Honest limitations carried forward

1. **No universal PE support is claimed.** Two of four subtypes are unclaimable.
2. **M12.1's reconstruction is verified, not assumed** — but it reconstructs a *fitted matrix*, not
   M12.1's training corpus, which remains unnamed.
3. **The incumbent was not evaluated under comparable conditions**: unnamed training corpus, no
   seed, no `trained_at`, `worst_evidence_class: D`, 231 features vs 373. Its equal-FPR challenge
   advantage is arithmetically sound on identical rows but is **not** a deployment recommendation.
4. **The router abstains on all four subtypes today**, including `.NET` where the incumbent is
   right 73% of the time. A router that refuses everything is no more useful than one that claims
   everything; the way out is to *earn* capability records, not to loosen the gate.
5. **Challenge-set FPR is undefined** for every model and slice — the set has no benign rows.
6. **`Win32_test.zip` is not Win32-only.** Its own `file_type` field disagrees with the PE headers
   on 3.35% of rows — including **3,944 `.NET` assemblies** and 14,448 64-bit images. A Win32
   slice must be cut by extracted metadata, not by the publisher's label. This independently
   re-confirms the filename-is-not-a-label finding at the level of a whole corpus, from a
   different publisher, via a machine-readable field rather than a filename.
7. **Activation remains unauthorised.** No cost ratio is recorded, so no operating point can be
   selected; and no PE model with a real capability record exists, so the router stays a
   measurement tool.

**Gate G12.3:** met for the ML path. Production untouched. The `universal` exemption is now
re-audited against the 0.88943 figure (priority 5 of M12.2, **closed as a finding, not as a
fix**: the exemption stands, and the reason it must stand is recorded).

---

## M12.4 — PE Sprint 4: Win32 training corpus suitability

**Delivered 2026-10-04. Decision C — POSSIBLE, BUT REQUIRES CURATION.** Production untouched: no
model trained, no model artifact produced, no model activated, `models/` byte-identical. Full suite
**1,946 passed, 1 xfailed** (baseline 1,866 + 80 new). Full detail in
`docs/ml/PE_SPRINT_4_REPORT.md`; measurements in `WIN32_DATASET_VALIDATION.md`; the decision in
`WIN32_TRAINING_READINESS.md`.

### What was fetched, and the one provenance fact that made it verifiable

`Win32_train.zip` (12,321,281,336 B) from `joyce8/EMBER2024` at pinned revision `3d23efe…`,
Apache-2.0, onto **`E:`**. `scripts/datasets/fetch_win32_train.py` **refuses any destination on the
repository volume by default** and names both volumes in the refusal; the guard was verified before
any bytes moved. Free space was checked first: 218,513,965,056 B against a 65,428,473,424 B peak,
leaving **70% of the volume free** after the peak.

**The Hub publishes each file's LFS object id, and for an LFS object that id is the file's
SHA-256.** `fetch_win64.py` discards it; this path keeps it, so integrity is **verified against
upstream** (`6cf9dea8…`) rather than baselined locally. `main` was confirmed byte-identical to the
pin file by file. Extracted: **53,744,294,785 B in 52 members, 10.2 min**, streaming with per-member
CRC; archive then reclaimed.

### What was measured

* **1,560,000 distinct Win32 samples — 738,544 benign / 770,705 malicious.** Every one of the
  3,120,000 rows is present **exactly twice**, so a row-level loader would double-weight every
  sample and report a training set twice its size, without error.
* **Sprint 3's Win32 verdict is overturned.** It found **0 benign** Win32 training samples and
  4 train samples, and correctly called the subtype unclaimable on that data. There are now
  738,544. The change comes entirely from data acquisition, not modelling, and it is the largest
  capability movement in the recovery phase.
* **50,751 distinct samples are not Win32.** All rows declare `file_type: "Win32"`; **101,502 rows
  (3.2539%)** read as win64 (53,326), `.NET` (40,602), unknown (4,006) or unreadable (3,568).
  Importing on the publisher's label would feed more non-Win32 samples than Sprint 3 could find
  Win32 samples anywhere.
* **Zero leakage, and the detector was proven able to find non-zero.** All **11** pairwise
  intersections of the five identity sets are **0** — including the publisher's own train/test
  split and the challenge set. Because a clean leakage report and a broken leakage check look
  identical, real identities were planted into a copy of the real cache for all four comparison
  sources at sizes 1 and 1,000: **every one recovered exactly, in both argument orders.**
  Two genuine bugs were found doing this — the merge-join subscripted the right-hand array with
  left-hand indices (**an overrun, and a crash on exactly the inputs where overlap is real**), and
  the mask reduction indexed past a 720,000-row split.
* **Schema compatibility: COMPATIBLE.** 1,992 real rows flatten to the production 1.2.0 contract
  (373 features, float64) exactly, **0 padding** except 6 rows with truncated headers, **31,842
  fidelity checks with 0 failures**, deterministic. The corpus side is the only side testable:
  EMBER2024 ships *features*, so a row is already the extractor's output, and extractor behaviour
  was exercised on **120 host binaries from `C:\Windows\System32`**, explicitly not corpus samples.
* **Temporal structure is meaningful and must not be shuffled.** 52 contiguous weeks
  (`week_id` 0–51, 2023-09-24 … 2024-09-21), test 52–63, **zero week overlap** — which is *why*
  the split intersection is empty rather than small. **No validation split is published**, so any
  validation set must be carved chronologically from the tail of train; each week holds exactly
  30,000 distinct samples, so the carve is a count rather than an estimate.

### Three findings that correct the record

1. **`<unreadable>` is not `unknown`, and Sprint 3 conflated them.** A row is unreadable when the
   detector returns `UNKNOWN` *and a signal it needed was absent* — no evidence, no conclusion; it
   is unknown when every needed signal was present and still matched nothing. The first
   implementation required *both* signals absent and was too narrow. Correcting it moved 1,562 rows
   in the existing corpus from `unknown` to `<unreadable>`, which is why that corpus now reports
   **no `unknown` bucket at all**. Sprint 3's reported malformed-PE population was roughly doubled.
2. **22.91% of the challenge set is not PE.** The 1,447 unreadable challenge rows are **exactly**
   386 ELF, 805 PDF and 256 APK, every one with `general.is_pe = 0`. No PE model can classify them
   because they are not PE inputs, so **challenge coverage is capped at 77.09%** however good the
   model gets. Sprint 3 read this as a model coverage gap to close; it is a gap in the
   *evaluation set*. The same 1,447 files sit inside the existing PE corpus.
3. **The gap is routing before it is data.** Win32 is 50.86% of the challenge and the training data
   now exists. What does not exist is an active Win32 model to route to — a modelling change, out
   of scope here.

### Decision C, precisely

Not **A**: three things fail *silently* if the corpus is used as published — the 2× duplication,
the 50,751 non-Win32 distinct samples, and the absence of a validation split (a random carve puts
week 51 beside week 0). Not **B**: none of those is a defect needing judgement. Label conflicts
**0**, invalid digests **0**, unparseable lines **0**, leakage **0**, schema **COMPATIBLE**, and
**no human judgement is required** — each step is a deterministic filter whose effect is measured.
After deduplication to identities, subtype filtering on detected metadata, and a chronological
carve, the corpus is **A (READY)**: 1,509,249 distinct Win32, 738,544 benign / 770,705 malicious,
both classes far above the ≥1,000-sample policy.

### Honest limitations carried forward

1. **Near-duplicates are unmeasured.** Not inferable from SHA-256; MD5 == SHA-256 rules out cheap
   collisions and nothing else. Recorded as a gap, not a zero.
2. **The flattener silently defaults all 158 required keys** rather than raising — a missing
   required field is substituted in 158/158 cases. Enforcement is real but lives only in
   `check_feature_schema`, which does reject an incomplete vector. The policy is enforced at the
   gate and lax at the flattener.
3. **Six names are dead output** in the universal EMBER2024 flattener (`sec_2_entropy`,
   `sec_2_size`, `sec_3_entropy`, `sec_3_size`, `vc_2_size`, `vc_3_size`) — outside its own
   231-name contract. Harmless (never selected), recorded, not changed.
4. **A throughput figure measured nothing** and reported 1.99e12 rows/s from a timer started
   immediately before it was read. Fixed and re-measured at 787 rows/s, labelled as excluding
   JSON parsing.
5. **`fetch_win64.py` discards `lfs.oid`.** The `.NET` and Win64 corpora were accepted with a
   local baseline for want of it; they should be re-verified against upstream hashes at leisure.
6. **Activation remains unauthorised**, and no cost ratio is recorded anywhere in the repository,
   so no operating point can be selected.

### Next, in priority order

1. **Build the Win32 PE model.** Data exists and is validated; the routing gap does not close by
   itself.
2. **Decide the non-PE challenge question** — accept the 77.09% ceiling, or commission a non-PE
   classifier. Stop implying the shortfall is a model defect.
3. **Measure near-duplicates** if this corpus is ever combined with the existing PE sub-corpora.
4. **Route the 50,751 non-Win32 distinct samples** to the Win64/`.NET` models, where M12.2
   measured a need, instead of dropping them.

**Gate G12.4:** met for the ML path. Decision recorded, evidence committed, production untouched,
zero contamination of any existing corpus, test split or challenge file.

---

## M12.5 — PE Sprint 5: the Win32 model, trained and evaluated

Full record: [`../ml/WIN32_MODEL_REPORT.md`](../ml/WIN32_MODEL_REPORT.md).

### Capability status — what MalGuard can actually do now

| Capability | Status | Evidence |
| --- | --- | --- |
| Win32 PE classification | **Available, experimental** — routed, validated, not active | `win32_candidate` v0.1.0; test F1 0.97548, ROC AUC 0.99738, MCC 0.95105, FPR 0.01593, FNR 0.03300 over 346,553 rows |
| Win64 / .NET / unknown PE classification | **Refused, honestly** — no validated model | `PESubtypeNotValidated`; capability is `false` for every non-Win32 subtype |
| APK / ELF / PDF classification | **Universal models only**, unchanged | `target_analyzer: "universal"`, 231 features; no PE capability record |
| Byte-entropy features | **Corrected in the PE feature coverage audit** — `raw_record.py` reconstructs thrember's 16×16 windowed histogram from file bytes; the historical 68 `bent_*` zero-fill claim below was a raw-record omission, not an inherent limitation | Pre-correction shipped behavior zero-filled 68 `bent_*` optional keys; see [`../reports/WIN32_PE_FEATURE_COVERAGE_INVESTIGATION.md`](../reports/WIN32_PE_FEATURE_COVERAGE_INVESTIGATION.md) |
| Train/serve feature parity | **Unverified** | corpus stores vectors, not raw records; this is why the model stays experimental |
| Static analysis | **Available for every format**, including refused subtypes | risk score and findings unaffected by an ML refusal |
| Production active model | **`xgboost_v1.0`, untouched** | `models/` byte-identical; `win32_candidate` is `is_active: false` |

**M12.4's first recommendation is discharged.** The Win32 model exists, is trained, is
evaluated, and answers Win32 uploads. The routing gap did not close by itself and it did not
close on its own either — it needed a model behind it, because routing a subtype to a model with
no evidence is the defect M12.3 was written to prevent.

### What changed in the product

- **PE routing is opt-in** on `target_analyzer == "pe"`, so the historical universal path is
  byte-identical for every non-PE type. Four outcomes: `PREDICT`, `UNSUPPORTED_SUBTYPE`,
  `INCONCLUSIVE_SUBTYPE`, `NO_PE_CAPABILITY`. The last falls through to the active universal
  model unchanged, because nothing in the registry claims PE.
- **The two refusals are distinct on purpose.** A known subtype lacking coverage is fixable by
  acquiring data for that subtype. An undeterminable subtype is not. Filing them the same way
  sends an operator to acquire data that cannot help.
- **An inference-time extractor** (`malguard/analyzers/pe/raw_record.py`) reconstructs the
  thrember-shaped record and **abstains whenever a required section cannot be derived**. No file
  is scored on a fabricated vector.
- **One new persisted field**, `AnalysisResult.pe_subtype` (nullable, no default, no backfill,
  migration `b2d84c1af307`). Capability is read from the model's own sidecar at render time — a
  stored snapshot is a second source of truth that goes stale on retrain.
- **Two defects fixed**, both of which would have made the capability look present while being
  absent: `ModelRecord.get_feature_importance()` returned `{}` for every wrapped model (so the
  Win32 model would have had no key explanation), and every `*.json` in a model directory was
  read as a sidecar (so `metrics.json` became a phantom model named `None vNone`).

### Honest limitations carried forward

1. **The model is not better than what it would replace, and that was not established either
   way.** On identical samples the production model has a **5× lower FPR** (0.00301 vs 0.01593).
   The candidate trades false alarms for recall. That is a deployment decision, not a research
   finding, and it has not been made.
2. **A 0.333 FNR on the AV-evasive challenge subset it *does* claim.** The unfiltered figure is
   0.519; the detected-Win32-only figure is 0.333. A third of what ~70 antivirus vendors missed
   is missed here. **This model is not a signature or AV replacement.**
3. **Train/serve parity is unverifiable in this environment.** The corpus stores flattened
   vectors, not the raw records that produced them. `pefilewarnings` — the model's 3rd and 6th
   most important features — is the largest residual risk and **cannot be measured here**.
4. **Calibration is poor through the middle.** ECE 0.011 in aggregate only because 97% of rows
   sit in the two outer bins. Every band from 0.1 to 0.7 over-predicts by 7–17 points, and
   0.417 is inside that range.
5. **The win64 coverage slice cannot support a claim in either direction** — 11 malicious rows
   out of 7,224. Its 0.99792 accuracy is an artifact of a slice that is 99.85% benign.
6. **Activation remains unauthorised**, as it has since M12.3. No activation plan has been
   approved and this sprint did not seek one.
7. **The dev database needs two migrations applied by an operator** (`f1a7c93be204`, then
   `b2d84c1af307`). Alembic refuses `data/malguard.db` via `UnsafeDatabaseTargetError`; tests
   use per-test SQLite and picked the migration up automatically, so the suite is green while
   the dev DB lags.

### Next, in priority order

1. **Decide the Win32 activation question on the merits**, starting from the FPR trade in §4 of
   the report rather than from F1. A matched-FPR comparison is the missing measurement.
2. **Decide the non-PE challenge question** — accept the 77.09% ceiling, or commission a
   non-PE classifier. Stop implying the shortfall is a model defect.
3. **Obtain corpus bytes** for a sample, so `pefilewarnings` parity stops being an assumption.
4. **Route the 50,751 non-Win32 distinct samples** to the Win64/`.NET` models, where M12.2
   measured a need, instead of dropping them.

**Gate G12.5:** met. Trained, evaluated on a held-out test partition and on challenge data,
integrated behind subtype-aware routing, sidecar-stamped, reproducible run-to-run, and
**production untouched**.

---

## M12.6 — Capability contract and central routing

Full record: [`../ml/ML_CAPABILITY_AND_ROUTING.md`](../ml/ML_CAPABILITY_AND_ROUTING.md).

M12.5 left a routing rule that could still be wrong in one specific way: a PE request
for which nothing in the registry claimed coverage **fell through to the active
universal model**. That path is removed. This milestone makes the whole model set
describe itself explicitly and makes one function the only thing that decides.

### Capability status — what MalGuard can actually do now

| Capability | Status | Evidence |
| --- | --- | --- |
| APK / PDF classification | **Available** | `xgboost v1.0`, `evaluated_on.formats == (apk, pdf)`, derived from `apk_test_*` / `pdf_test_*` metric keys |
| Win32 PE classification | **Available, experimental** | `win32_candidate v0.1.0`, `supported_pe_subtypes == (win32,)` state `validated`, `is_active: false` |
| Win64 / .NET PE classification | **Refused, honestly** | `unsupported_subtype` — a recognised subtype with no validated model, not an inconclusive detection |
| Malformed / undetermined PE | **Inconclusive** | `inconclusive_subtype` — the subtype could not be determined, so nothing is claimed either way |
| Any other format (script, ELF, …) | **Refused** | `unsupported_format`; static analysis still runs and reports in full |
| Explanation for a supported model | **Three honest states** | `local`, `global` (labelled *not per-prediction*), `unavailable` — never fabricated |
| Universal coverage claim | **Not made anywhere** | The word is gone from UI and report; `contract_description()` resolves the label |

### What changed in the product

- **One capability contract, three independent axes.** `trained_on`, `evaluated_on` and
  `supported_for_inference` are not interchangeable, and each carries a list plus a
  state (`validated` / `unvalidated` / `unknown`). Absent evidence is `unknown`, never
  upgraded to a negative and never to a positive.
- **FORMAT and SUBTYPE are separate questions.** `can_score_format("pe")` returns
  `is_pe_scoped`, deliberately *not* `permitted_formats`. `MODEL_COMPATIBILITY` has no
  `"pe"` row, so a universal contract resolves its permitted formats from the policy
  record alone — and letting that answer stand is precisely the fall-through M12.5
  described as safe. **A `universal`-contract model now never answers a PE request.**
- **One router.** `malguard/ml/routing.py::route` returns one `RoutingDecision` with
  five outcomes and a reason list. `pe_routing.py` keeps its public API as a thin
  projection (300 → 230 lines), so no caller had to change and there is still one
  decision, not two.
- **One selection rule, stated as a rule.** `SELECTION_RULE` is an explicit comparator
  (`cmp_to_key`), not a sort key: capability gate → deployment (active before inactive)
  → evaluated evidence → production before experimental → highest semantic version →
  model name. Never by metric, filename or directory order.
- **Discovery is not a glob.** A sidecar must match
  `^[A-Za-z][A-Za-z0-9_]*_v[0-9][0-9A-Za-z.]*$` and pass six rejection codes. The three
  early-sprint PE stubs in `experiments/` are now refused with
  `invalid-capability-declaration` instead of joining the routing path.
- **One renderer, two surfaces.** `capability_view.py` builds the UI and the PDF from
  the same functions, so they cannot drift. Guards run over generated claims only,
  excluding verbatim `limitations` — two shipped models name `train_universal.py` in
  their own recorded limitations, which is provenance a reader can follow, not a
  coverage claim. No internal filesystem path reaches either surface.
- **The refusal sentence is one string**, and carries no probability, no risk score and
  no model name: there is no model and no number.

### Three defects fixed, each found while writing the thing that tests it

1. **Registry digest clobber.** `ModelRegistry.register` computed the artifact digest
   and then let a caller's `provenance.artifact_sha256` overwrite it.
   `register_win32_candidate.py` re-registers a *training bundle* as a servable
   wrapper, so it legitimately carries the **source** digest — and the live
   `win32_candidate` sidecar therefore failed `verify_binding`, the one check that
   makes a sidecar trustworthy. A conflicting digest is now a
   `ModelRegistrationError`; `source_artifact_sha256` is the supported spelling. The
   sidecar has been rebound and `verify_binding` returns `True`.
2. **Security-store template aliasing.** `SecureJsonStore` copied its default document
   with `dict(self._default)`, which shares the nested lists. A write that happened
   before the file first existed therefore mutated the *template*, and every later
   re-point — the mechanism the whole test suite uses to isolate credentials — restored
   the polluted template instead of starting empty. This was found by the §10 signup
   work, not by inspection: a test that re-points the store to a fresh file found the
   previous test's account still present. Fixed with a deep copy.
3. **A self-contradicting refusal sentence.** A universal model refused for PE read
   *"may not score 'pe': its feature contract permits apk, pdf, pe"* — the reason named
   the very permission the refusal denies. The PE branch now reports the subtype gap
   instead of the format policy.

### First-run signup, confirmed in a real browser

M12.6 §10 asked for the pending signup confirmation to be performed rather than
reasoned about. It was: a headless Chrome over the DevTools Protocol, driving the real
form against a disposable data directory — signup, automatic sign-in, redirect to
`/dashboard`, and the resulting session verified. **14/14 checks passed and no defect
was found.** Auth was not redesigned.

Because `TestClient` does not execute JavaScript and the automatic sign-in lives in the
page's script, that run cannot be reproduced in pytest and the suite does not pretend
otherwise. What is covered instead is what *can* regress there: the page still wires
`/api/v1/auth/setup` → `/api/v1/auth/login` (removing the call site would leave a user
with an account and no session, and no API test would notice), the two-request sequence
produces a session that survives a fresh request, the password never reaches a store
file, and the three closed states — *no account yet*, *an account exists*, *the
operator switched it off* — stay distinct. The closed-state assertions are made
**signed out**, because an authenticated principal is redirected away from `/signup`
and the test would otherwise be checking a redirect.

### Gate

**Gate G12.6:** met. Every shipped model carries explicit capability metadata on all
three axes; routing is centralised in one function with a stated deterministic
selection rule; every refusal names its own reason and shows no number; APK and PDF
routing is unchanged; the UI and the report render from one shared capability
renderer; explanations have an honest unavailable state; discovery ignores unrelated
JSON; signup auto-login is confirmed in a real browser; and the full regression suite
passes — **2,171 passed, 1 xfailed, 0 failed**.

### Next, in priority order

1. ~~**Train the Win64 and .NET models.**~~ **Closed by M12.7** — see below.
2. **Decide the Win32 activation question**, which has been unauthorised since M12.3.
   M12.6 does not change the answer — `is_active: false` stands, and routing to the
   candidate is selection, not activation.
3. **Train/serve parity.** `pefilewarnings` remains unmeasurable while the corpus stores
   vectors rather than raw records. It is the largest residual risk on the Win32
   candidate and no amount of routing work reduces it.

---

## M12.7 — PE Sprint 7: Win64 + .NET subtype models

Full record: [`../ml/PE_SUBTYPE_ROLLOUT.md`](../ml/PE_SUBTYPE_ROLLOUT.md), with per-subtype detail in
[`../ml/WIN64_MODEL_REPORT.md`](../ml/WIN64_MODEL_REPORT.md) and
[`../ml/DOTNET_MODEL_REPORT.md`](../ml/DOTNET_MODEL_REPORT.md).

M12.6 made the refused-subtype gap honest. It did not close it. This milestone closes it for the
two subtypes the local corpus already supported, and **stops there** — no activation, no
infrastructure work, no follow-on milestone.

### Capability status — what changed

| Capability | M12.6 | M12.7 |
|---|---|---|
| APK / PDF classification | available (`xgboost v1.0`) | **unchanged** |
| Win32 PE | available, experimental | **unchanged** |
| Win64 PE | **refused, honestly** | **available, experimental** (`win64_candidate` v0.1.0) |
| .NET PE | **refused, honestly** | **available, experimental** (`dotnet_candidate` v0.1.0) |
| PE subtype undeterminable | inconclusive | **unchanged** |
| Universal coverage claim | not made anywhere | **not made anywhere** |

Every PE subtype that can be **identified** and has ≥1,000 distinct training samples now has a
model that has seen that subtype in training. That is the whole claim. `unknown` is the fourth
member of the enum and is deliberately not in it — 1,526 such rows were excluded from both runs,
and an undeterminable subtype is still refused at inference.

### No download was needed

Both corpora were already on disk from M12.2: `Win64_train` 26.2 GiB / 52 weeks,
`Win64_test` 5.0 GiB / 12 weeks, `Dot_Net_train` 4.2 GiB / 52 weeks, `Dot_Net_test` 1.0 GiB /
12 weeks, plus a 0.2 GiB AV-evasive challenge set — **36.6 GiB total, zero bytes fetched**. Both
candidates trained from the **same** already-extracted cache (`e412ee4ac6809f43`, schema 1.2.0,
9.19 GiB, 1,926,315 × 373 `float64`), so the .NET run cost nothing to obtain and reused the M12.2
extraction rather than re-running it.

### The finding that decided which rows these models saw

**`EMBER2024`'s filename token is not the same thing as the PE metadata inside the file.** 19,680
of 1,926,315 rows (1.02 %) disagree with the token their file name gave them — including
**14,640 CLR-carrying .NET assemblies filed under `Win64_train`**. A trainer filtering on the
token would have trained `win64_candidate` on 1.1 % mislabelled rows and produced a capability
record that was true about the wrong population.

`scripts/ml/train_subtype_candidate.py` therefore replaces the filename column with subtypes
detected from the cached feature vectors by **the production `detect_pe_subtype`** — the same
function the inference gate calls, so there is no second subtype rule to drift. De-duplication ran
over the whole cache **before** the subtype filter, so the two runs' exclusion tables are
complements of the same 966,261 distinct samples and neither is a function of which subtype was
requested.

| Run | Retained | Excluded | Of the excluded |
|---|---:|---:|---|
| `win64_candidate` | 633,419 `win64` | 332,842 (**34.45 %**) | 328,097 `dotnet`, 3,219 `win32`, 1,526 `unknown` |
| `dotnet_candidate` | 328,097 `dotnet` | 638,164 (**66.04 %**) | 633,419 `win64`, 3,219 `win32`, 1,526 `unknown` |

### Results

| | `win64_candidate` | `dotnet_candidate` |
|---|---|---|
| Distinct training samples | 513,107 | 266,819 |
| Threshold (`youden_j`, validation only) | 0.4438249267177033 | 0.5638518014236128 |
| Validation ROC AUC / MCC | 0.99836 / +0.96445 | 0.99713 / +0.95211 |
| **Test** ROC AUC / MCC | **0.99827 / +0.96564** | **0.99722 / +0.95261** |
| Test FPR / FNR | 0.01629 / 0.01807 | 0.02391 / 0.02348 |
| Validation→test AUC gap | **−0.00009** | **+0.00009** |
| Challenge n / FNR | 814 / **0.43243** | 842 / **0.14014** |
| Cross-subtype AUC (evaluation only) | 0.93450 on .NET | 0.97028 on Win64 |

The near-zero validation→test gaps are the measurement that the selection ledger held: a
contaminated run closes that gap to approximately zero by selecting on the rows it reports.

**The two models read genuinely different parts of the contract**, which is why there is no
universal PE model and why one model for both would have been measurably worse at both. For
Win64 the importance spreads across data directories, inherited scalars, byte histogram and
section geometry. For .NET, **45 % sits in `byte_histogram` (0.302) and `string_keywords` (0.149)**,
four keyword features are individually in the top ten, and `import_api_categories` — worth
0.0377 to the Win64 model — is worth 0.0002 here, a **187×** difference.

### No winner declared

Both candidates were compared against the active `xgboost v1.0` **on identical rows**, with
alignment proven by a `row_identity_digest` rather than asserted from a split fingerprint. Two
caveats are stated before every number: the incumbent's sidecar **records no threshold**, so 0.5
is tagged `ASSUMED`; and it declares `target_analyzer: "universal"` with per-format reproduction
recorded for `pdf` and `apk` only, so **every PE figure here is a new measurement outside its
validated scope.**

| Subtype | Candidate FPR | Incumbent FPR | Candidate FNR | Incumbent FNR |
|---|---:|---:|---:|---:|
| Win64 | 0.01629 | **0.00132** | **0.01807** | 0.13578 |
| .NET | 0.02391 | **0.00507** | **0.02348** | 0.32511 |
| Win32 *(M12.5)* | 0.01593 | **0.00301** | **0.032997** | 0.15678 |

Every candidate trades false positives for false negatives against the incumbent. **The AUC
deltas are 0.001–0.006, which is not a result; MCC, FPR, FNR and challenge robustness are what
separate these models**, and which side of the trade a deployment should want is a decision about
the operator. **No winner is declared for any subtype.** A matched-FPR comparison has not been
run.

### Activation withheld

Both records carry `is_active: false`, `auto_activate: false`, `eligible: false`, plus an
`activation` block copied into the **registry** record — not only into the stamped sidecar — so
the reader of the registry sees the decision and its reason together. No key in either record can
be read as consent to promote. `models/` is unchanged; `xgboost_v1.0` remains the only active
model. Routing *to* a candidate is selection, not activation.

### No product code changed

Verified end-to-end through `InferenceService.route`: Win64 → `win64_candidate`, .NET →
`dotnet_candidate`, Win32 → `win32_candidate`, unknown machine or missing CLR key →
`inconclusive_subtype` with the sentence *"returning an ML score here would present an
unmeasured extrapolation as a validated prediction"*. Deterministic under reversed candidate
order. Discovery accepts 6 models and rejects 3 pre-existing PE stubs.

The UI needed no change either — there is no per-subtype template or endpoint. All three
candidates render from the same `capability_view`, showing model, version, deployment status,
trained / evaluated / supported axes and limitations, with `assert_no_paths` and
`assert_no_universal_claims` passing for each.

### Tests

`tests/unit/test_ml/test_subtype_candidates.py` — 42 focused tests: Win64 dataset adapter, .NET
corpus reuse, subtype detection agreeing with the production gate, the filename-token
regression, schema refusal, sidecar metadata read-back through `ModelCapability`, Win64 / .NET /
unsupported / inconclusive routing, model loading, explanation generation, and activation state.
Layer A builds fixtures in `tmp_path` and holds on a clean checkout; Layer B exercises the real
trained artifacts and skips when they are absent. `ruff` clean.

### Gate

**Gate G12.7:** met. Both subtypes have data, validated labels, a reproducible temporal split, a
trained model, a single-read final test evaluation, a challenge evaluation never used for
selection, a complete sidecar that verifies through the production reader, normal-inference
loading, correct routing, correct UI, an unchanged production model, and explicit inactive
state. The full regression suite passes — **2,213 passed, 1 xfailed, 0 failed** (939.82 s),
42 of them the new focused tests. **No download, no product-code change, no UI change, no
activation, and no follow-on infrastructure milestone.**

### This milestone stops here

Explicitly, and per the brief that scoped it:

- **Nothing was activated.** All three PE candidates remain `is_active: false`, and activation
  keeps its own authority, threshold policy and rollback plan — none of which this milestone has.
- **No infrastructure milestone was started.** G11 (CI), Docker, Linux, deployment and repo-wide
  lint cleanup are untouched and remain exactly where M11 left them.
- **No new milestone is proposed.** The next decisions are not engineering tasks:
  1. **Activation.** Three validated, inactive PE candidates, three measured FPR/FNR trades
     against production, and **no winner declared**. This is a deployment decision about the
     operator's alert budget, and it needs that answer before it needs an engineer.
  2. **Train/serve parity.** Unchanged and still the largest residual on all three candidates —
     `pefilewarnings` is version-dependent and its cost cannot be measured from a corpus that
     stores vectors rather than bytes. The substitute extractor abstains rather than guessing, so
     nothing is scored on a fabricated vector, but parity is unverified.
  3. **Challenge-set size.** The AV-evasive set holds 3,212 Win32, 1,447 `unknown`, 842 .NET and
     814 Win64 rows. Every challenge figure in this milestone rests on a few hundred rows, and
     the 1,447 `unknown` rows are a coverage gap no model can currently answer.

---

## Risk Register for the Recovery Phase

| Risk | Likelihood | Mitigation |
| --- | --- | --- |
| M3 (schema alignment) proves too large for the available time | **High** | Ship the *guard* first (refuse rather than lie) — acceptable outcome; align PE as M3b |
| EMBER2024 PE data cannot be recovered | **Retired** — materialised in **M12.4** | **Realised and closed.** The fallback (BODMAS, or restricting the product to formats with data) was never needed. `.NET` and Win64 were recovered in M12.2, `Win32_test.zip` in M12.3, and the full **`Win32_train.zip` (11.48 GiB, 1,560,000 distinct samples)** in M12.4, integrity-verified against the upstream SHA-256 and shown to have **zero** overlap with every existing split and the challenge set. What remains open is not recovery but **usability**: the corpus needs three deterministic curation steps (deduplicate to identities, subtype-filter on detected metadata, carve validation chronologically) before a model can be trained on it. **All three steps are now implemented and used** — M12.5 for Win32, **M12.7 for Win64 and `.NET`**, both from the same frozen cache. What is still open is the *second half* of that problem: the bytes remain duplicated on disk, and the corpus stores feature vectors rather than raw records, so train/serve parity is unmeasured. |
| Isolation refactor (M4) destabilises the working pipeline | Medium | Land behind a feature flag; keep the synchronous path until integration tests pass |
| Scope creep into P2/P3 features | High | Rule 4 — no features before M5; gate every milestone |
| Removing `db/` breaks an unnoticed dependency | **Retired** | M7 took option (a), not (b): the layer was wired up rather than deleted, so the risk did not materialise. The same uncertainty in reverse — removing JSON — was closed by a test that walks `analysis_store`'s AST and fails if a JSON import reappears. |
| A PE model is asked about a subtype it was never trained on | **High** — realised and **structurally prevented in M12.2** | Nothing recorded that the deployed PE model was `.NET`-only, so nothing stopped a Win64 upload being answered from a validation set that never contained one. **M12.2** adds `malguard/ml/pe_subtypes.py`: a PE model must declare `supported_pe_subtypes` at registration or it cannot be registered, an **empty declaration means "supports nothing"**, and every `MLEngine.predict` call gates on the input's detected subtype before the model runs. Detection is CLR-first, because an AnyCPU assembly and a native AMD64 binary share `IMAGE_FILE_MACHINE_AMD64` and a machine-first detector files the first as Win64. A missing CLR header returns UNKNOWN rather than falling through, because optional features are zero-filled before vectorisation. Unsupported input gets an explanatory `SubtypeRoutingError`, not a number. **Measured:** the active `xgboost_v1.0` misses **88.9%** of Win64 evasive samples (Win64 challenge FNR 0.88943). **Residual and open:** all three shipped models declare `target_analyzer: "universal"` and are exempt from the gate, so a Win64 upload is scored today with no per-subtype check. The exemption is deliberate (gating the universal contract would refuse every PE upload on the active model), and a test asserts the universal contract *does* carry `machine` and `dd_15_size` so the exemption can never be mistaken for "the signals are missing". Re-audit against the 0.88943 figure is priority 5 of M12.2. **M12.5 narrows this materially:** subtype-aware routing is now live and opt-in on PE, and with a PE-scoped model registered a Win64 upload is **refused** (`PESubtypeNotValidated`) instead of scored by the universal model. **M12.6 closes the exemption entirely.** `can_score_format("pe")` now returns `is_pe_scoped`, so a `universal`-contract model is never asked about a PE subtype in *any* deployment. The residual above described the case M12.5 left open - no PE-capable model in the registry - and that case is now refused rather than scored, on the grounds that an unmeasured population is not one a score may be attributed to. |
| Corpus rows are duplicated 2× (M9-LEAK-001), inflating every published sample count | **High** — realised; **remediated in M9.1** (reporting) and **M12.1** (split side) | `num_samples` now means distinct samples everywhere it is produced or published, with `num_rows`, `duplicate_multiplicity` and a prose note alongside, so the 2× inflation cannot recur. Effective `n` is 320,000, not 640,000; point estimates are unaffected and no M9 metric was retracted. The corpus bytes were deliberately not rewritten, since that would destroy the evidence for this finding and breach corpus custody. **M12.1 closed the consequence:** de-duplication now runs *before* splitting, so the two copies of a sample can no longer land on opposite sides of the train/validation boundary. Measured 646,315 rows → 326,268 distinct, 320,047 removed (49.5 %), cross-split duplicates **0**. **M12.2 corrected the reasoning, not the conclusion:** the overlap measures **0 on the raw sidecars, before de-duplication runs** — EMBER2024's own splits are sample-disjoint, so de-duplication was never masking a leak. M12.1's weaker claim ("zero only because de-dup ran first") is withdrawn. **New residual:** the `.NET`+Win64 corpus is **49.84% duplicated** (1,926,315 → 966,261), and the multiplicity-1 distinct samples number exactly 6,315 — the challenge count. Every train/test sample appears ≥2×, so row counts overstate evidence 2×. The bytes remain physically duplicated on disk; the fix is in the pipeline, not the bytes. |
| A test metric that silently consulted the split it reports on | **High** — realised, and **structurally prevented in M12.1** | `SplitBundle.rows("test")` raises; the only path to test rows is `test_rows(purpose=TestPurpose...)`, which writes to a `SelectionLedger`. `SELECTION_PURPOSES` lists the *illegal* purposes so a new one is refused by default. A selection decision raises **before** the entry is written. `assert_test_untouched` also rejects a selection decision filed under a lawful purpose, and `SelectionLedger.from_dict` restores a saved provenance file without sanitising it. Measured evidence that the protocol holds: the validation→test gap is **AUC −0.00142, FPR 1.71×** — a contaminated run reports a much smaller gap because it selected on the rows it reports. `test_access_count: 1`. |
| `train_universal.py` silently bypasses the hardened registry (P-3) | Medium — **reduced in M9.1**; **superseded in principle by M12.1** | No longer writes to the production directory: hardcoded paths removed, output isolated under `experiments/`, pre-existing output refused, activation gated behind `--allow-production-write`, `--dry-run` fits and writes nothing. Silent feature drift is fixed too — missing features are rejected rather than zero-filled. **Residual and open:** the script still selects its winning model on the test split (`train_universal.py:491` vs. the report at line 520), so its test metrics remain optimistically biased, and it still hand-builds sidecars instead of using `ModelRegistry`. **M12.1 now provides a replacement entrypoint** — `scripts/ml/train_pe_experiment` — that has no production-write flag, no activation flag, structural test isolation, and full provenance. It targets PE/EMBER2024 rather than the universal corpus, and it has not been used to retrain the production model. **Do not run the old script for real training.** |
| `thrember` (EMBER2024 feature extractor) cannot be reinstalled | **High** — realised; **exercised again in M12.1** | Not on PyPI; the audit copy was installed from a temp directory that has since been deleted, so it survives only inside the existing `.venv`. A clean venv reproduces the other 178 pinned packages exactly but fails 13 PE/EMBER extraction tests without it. **Consequence:** the environment is not fully reproducible, and the existing `.venv` is the only environment able to regenerate EMBER2024 features or models. Restoring it means re-cloning the EMBER2024 repository into durable storage, and must happen before any retrain is trusted. **M12.1 status: unchanged and now load-bearing.** The whole v1.1.0 contract declares `thrember.PEFeatureExtractor` as its extractor, and `thrember.PEFeatureExtractor.dim = 2568` is *not* the 231-name contract, so training must read raw JSONL rather than the `.dat` path. Any environment that loses `thrember` loses PE feature extraction entirely, not partially. **M12.5 status: a substitute extractor now exists, and its limits are named.** `malguard/analyzers/pe/raw_record.py` reconstructs the thrember-shaped EMBER2024 record from raw bytes without `thrember`, and **abstains whenever a required section cannot be derived**, so no file is scored on a fabricated vector. What it cannot reproduce is stated per section in `PARITY_NOTES`: historically `byteentropy` was listed as not reproducible at all (68 optional columns zero-filled, 1.99% of importance, cost measured), but the Win32 PE feature coverage audit **corrected that claim**: the algorithm is reproducible from raw bytes and now implemented; `strings.string_counts` and `richheader` remain partial, and **`pefilewarnings` — the model's 3rd and 6th most important features — is version-dependent and its cost cannot be measured here**, because the training corpus stores vectors rather than the bytes that produced them. **Train/serve parity is therefore verified for byteentropy and still unverified for the version-dependent remainder, which is why the model is experimental rather than production-active.** See [`../reports/WIN32_PE_FEATURE_COVERAGE_INVESTIGATION.md`](../reports/WIN32_PE_FEATURE_COVERAGE_INVESTIGATION.md). |
| Statistics and provenance helpers that report a value they did not measure | **High** — realised, and **three instances found in M12.1** | `delong_auc` returned `p=None` for every input (covariance was a rank-1 outer product; `_placement_values` returned a scalar instead of per-sample values), and the first full run recorded `p: null` as if it were a finding. `wrote_production_model_dir` was a hardcoded `False`. `MCC` returned `0.0` when undefined. **Mitigation:** each now derives its answer — the path, `nan`, a real covariance — and reports a `comparability_reason` explaining *why* a value is absent rather than a bare `null`. A refusal now carries an explanation, because a `None` read as a result is the failure mode, not the `None`. Regression-tested against brute-force pairwise counts to 6.9e-18, since a mean-only check cannot detect the tie-handling bug (its mean stays exactly correct while its per-sample values are wrong). |
| Model artifact not bit-reproducible at a fixed seed | ~~Medium — discovered in M12.1, accepted~~ **Closed in M12.2 — premise was half wrong** | M12.1 attributed three differing `.joblib` digests to multi-threaded histogram accumulation. **Wrong.** Cause: the payload embeds `trained_at: datetime.now(...).isoformat()`, so the *file* hash cannot be stable by design. The *model* was always reproducible. Verified across three conditions (same process twice; fresh process per `PYTHONHASHSEED ∈ {0,1}`; fresh process single-threaded) for XGBoost 3.3.0, LightGBM 4.7.0 and logistic regression, comparing pickle, parameter **and vendor tree digests** — all bit-reproducible, `cause: null`. A negative control (perturb one row) confirms the probe can fail. **Mitigation:** two digests are now recorded — `artifact.sha256` (file, non-reproducible by design) and `artifact.model_sha256` (payload with `trained_at` removed, reproducible). `trained_at` is **kept**; the fix is to hash around it, not erase it. `run_name` is deliberately retained, so a re-run must hold it fixed and vary only `output_root`. **Residual:** cross-**machine** and cross-**version** identity are not claimed, and `NONDETERMINISTIC_PAYLOAD_KEYS` is a hand-maintained allow-list. See `PE_REPRODUCIBILITY.md`. |
| The Win32 model is read as stronger than it is | **High** — introduced in **M12.5**, mitigated but **not closed** | Its test F1 of 0.97548 against production's 0.91348 invites the reading that it is simply better. It is not established either way: on **identical samples** the production model's FPR is **5× lower** (0.00301 vs 0.01593, i.e. 516 false positives against 2,733), and the two use different thresholds chosen for different objectives. Mitigations: the comparison table is published with the FPR difference beside the F1 gain and **declares no winner**; the sidecar and the capability record scope it to `["win32"]` and the UI names the subtype; unvalidated subtypes are refused rather than scored. **Residual:** the trade is a deployment decision that has not been made, a matched-FPR comparison has not been run, and the challenge FNR of **0.333** on the Win32 subset is not visible next to the test metrics. Activation is unauthorised. |
| The Win32 model's reported weakness is dismissed as "the test set says otherwise" | **High** — introduced in **M12.5**, open by design | Two figures are deliberately reported beside the headline metrics and must not be dropped from any summary: a **0.333 FNR** on the AV-evasive challenge subset it *does* claim (0.519 unfiltered), and calibration that over-predicts by **7–17 points in every band from 0.1 to 0.7** — the range the 0.417 threshold operates in. The aggregate ECE of 0.011 looks clean only because 97% of rows sit in the two outer bins. A third of what ~70 antivirus vendors missed is missed here; **this model is not a signature or AV replacement.** |
| A subtype candidate is read as stronger than it is, or the three are read as equally strong | **High** — introduced in **M12.7**, open by design | Three PE candidates now exist and **none of them is better than production on every axis.** Each trades false positives for false negatives against `xgboost v1.0` on identical, digest-proven rows: Win64 FPR +0.01497 / FNR −0.11771; .NET FPR +0.01883 / FNR −0.30163; Win32 FPR +0.01292 / FNR −0.12378. The **AUC** deltas are 0.001–0.006 and would be meaningless on their own; **MCC, FPR, FNR and challenge robustness** are what separate these models, and a test asserts the activation records contain no promotion-intent key. **The three are not equally good either** — challenge FNR on their own subtypes is **0.43243 (Win64), 0.33344 (Win32) and 0.14014 (.NET)**, and those three figures must travel together; a reader who saw only the test tables would think the miss rate is ~2 %. Two further traps are closed in the artifacts rather than the prose: the incumbent's **threshold is assumed at 0.5** because its sidecar records none, and its PE figures are a **new measurement outside its validated scope** (`universal` contract, per-format reproduction for `pdf`/`apk` only). **Residual:** no matched-FPR comparison has been run, and activation remains unauthorised for all three. |
| The M12.7 candidates are treated as evidence that PE is covered | **High** — introduced in **M12.7**, mitigated by construction | Three subtype models is not PE coverage. Each sidecar declares one `supported_pe_subtypes` entry, `can_score()` returns `false` for the other two, cross-subtype scores are published as **boundary evidence with an explicit "EVALUATION ONLY" note**, and an undeterminable subtype still returns `inconclusive_subtype` rather than a number. The cross-subtype AUCs (0.93450 Win64→.NET, 0.97028 .NET→Win64) are high precisely because the populations share a corpus and an architecture family — the accompanying **cross-subtype FPRs of 0.09227 and 0.11610** are the informative numbers, and they are why off-subtype scoring is refused rather than ranked. |
| A model's `Win64` claim is believed because EMBER2024's files are named `Win64` | **Realised in M12.7** — the corpus disagrees with its own names | **19,680 of 1,926,315 rows (1.02 %) carry a different subtype than their file name implies**, including **14,640 CLR-carrying .NET assemblies under `Win64_train`**. `train_subtype_candidate.py` replaces the filename column with subtypes from the **production `detect_pe_subtype`**, so there is no second subtype rule to drift, and a test asserts the trainer's detector and the inference gate agree on CLR-over-machine precedence and on an unrecognised machine code. De-duplication runs **before** the subtype filter, so the surviving representative does not depend on which subtype is requested and the two runs' exclusion tables are exact complements (633,419 + 328,097 + 3,219 + 1,526 = 966,261). **Residual:** the corpus bytes still carry the misleading names; the correction lives in the pipeline, and the raw files were deliberately not rewritten because that would destroy the evidence for this finding. |

---

## What "Done" Means

A defensible graduation deliverable is **not** a system that detects everything. It is a system that:

1. Reports only what it can actually support, and says `inconclusive` otherwise.
2. Does not freeze, crash, or expose itself when fed hostile input.
3. Shows only claims it can reproduce from artifacts in the repository.
4. Has tests that fail when any of the above regress.
5. Documents precisely what was found and what remains.

M1–M12 is scoped to produce exactly that.
