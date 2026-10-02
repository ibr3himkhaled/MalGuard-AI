# M4 Completion Report — Execution Isolation, Resource Limits, API Responsiveness

Milestone: **M4** · Roadmap gate: **G4** · Date: **2026-09-26**
Roadmap: `docs/audit/RECOVERY_ROADMAP.md` · Report format per decision D1.

---

## 1. Summary

M4 removes audit defect **C6** (analysis executed on the FastAPI event loop)
and mitigates **C7** (no isolation) by moving every byte of untrusted parsing
into a supervised OS process with bounded concurrency, enforced timeouts,
polled memory ceilings and truncating archive budgets.

The headline measurement: **the event loop was frozen for 4.88 s before M4
and never stalls after M4** — worst observed health latency across 251 samples
during a 16 s analysis is **42.8 ms**, and 0 of 337 samples exceed the 200 ms
target during a 12 × 37 MB upload burst.

**Gate G4: PASS (10/10).** Two additional defects were found and fixed during
M4 verification (§4).

---

## 2. What was implemented

### 2.1 New package `malguard/execution/`

| File | Purpose |
| --- | --- |
| `__init__.py` | Empty by design — importing the package must not pull FastAPI, the store or the ML stack into a worker |
| `contracts.py` | `PROTOCOL_VERSION`, `MAX_FRAME_BYTES` (32 MB), `AnalysisJob`, `WorkerOutcome`, `limits_from_settings`/`apply_limits`, 4-byte-BE length-prefixed frame codec (`read_exact`/`read_frame`/`write_frame`) |
| `worker.py` | Child process entry (`python -m malguard.execution.worker`). `_detach_stdout()` moves the parent's stdout pipe to a private fd and repoints fd 1 at stderr so stray prints cannot corrupt the protocol. Ops `run`/`ping`/`shutdown`; emits `ready`, `stage`, `result`. Calls **only** `analyzer_router.get_analyzer(...).extract_features(...)`. |
| `pool.py` | `WorkerPool`: spawn, supervise (deadline / memory / exit), **process-tree** termination, idle reaper, statistics. `command` kwarg lets tests inject hanging, crashing, hog or broken workers. |
| `executor.py` | `AnalysisExecutor`: admission control (`reserve`/`release`), async task lifecycle, stage relay, status transitions, centralised `InferenceService` scoring, persistence, `cleanup_upload`. |

### 2.2 Event-loop removal (C6)

`malguard/api/routes/analyze.py` was rewritten:

* `_read_upload_capped()` streams the body in 1 MB chunks and raises
  `FileTooLarge` past `max_upload_bytes` → **413** before hashing or writing;
* `_persist()` (sha256 + write + `detect_from_bytes`) runs in
  `asyncio.to_thread`;
* `reserve()` → `QueueAtCapacity` → **429** + cleanup when at capacity;
* `launch()` hands the job to the executor and returns `status="queued"`;
* the inline `_run_analysis` / `_cleanup_file` coroutine is gone;
* `inference_service` remains a module attribute for compatibility.

`malguard/api/server.py` lifespan arms `analysis_pool` before yield and shuts
it down in `finally`.

### 2.3 Bounded concurrency and queue

`max_concurrent_analyses = 2`, `max_queued_analyses = 8` → capacity 10.
Capacity is released in a `finally` so it survives event-loop failure.

### 2.4 Timeouts and forced termination

`analysis_timeout_seconds` (300 s, previously decorative) is now enforced by
the supervisor while the worker is silent. On expiry the worker **process
tree** is terminated (`terminate` → 3 s grace → `kill`), pipes are closed, the
worker is removed from the pool and the job returns `error_kind="timeout"`.
Async cancellation alone is explicitly not relied upon.

### 2.5 Memory supervision (Windows limitation documented)

`max_worker_memory_mb = 2048` is a soft ceiling sampled every 250 ms over the
worker's **process tree**. Windows has no `RLIMIT_AS`; this is sampling, not
kernel enforcement — stated in `docs/security/EXECUTION_ISOLATION.md` §3.3.

### 2.6 Safe archive inspection

`malguard/security/limits.py` gained `is_safe_archive_member_name()` and the
truncating `ArchiveBudget` (entry count, total uncompressed bytes, wall-clock).
`malguard/analyzers/archive/features.py` enforces it in all four formats, adds
an explicit depth guard, counts unsafe paths without trusting them, never
expands nested archives, and reports `limits_truncated` / `truncated_reason`.
Nothing is extrapolated.

### 2.7 Health endpoint off the loop (found during M4 benchmarking)

`malguard/api/routes/health.py` ran `ModelRegistry()`, a 285 KB JSON parse and
a write+unlink probe **synchronously on the event loop**. Moved to
`await asyncio.to_thread(_build_checks)`.

---

## 3. Modified and added files

### Added (production)

```
malguard/execution/__init__.py
malguard/execution/contracts.py
malguard/execution/worker.py
malguard/execution/pool.py
malguard/execution/executor.py
```

### Modified (production)

```
config/settings.py                     +7 limits, +3 properties, M4 comment block
malguard/core/exceptions.py            +QueueAtCapacity, +WorkerUnavailable
malguard/security/limits.py            +ArchiveBudget, +is_safe_archive_member_name,
                                       +budget constants (removed unused import)
malguard/analyzers/archive/features.py truncating budgets, depth guard,
                                       +limits_truncated/truncated_reason/
                                       unsafe_path_count (removed unused imports)
malguard/api/routes/analyze.py         rewritten: streaming cap, threaded persist,
                                       reserve/launch, 413/429 handling
malguard/api/routes/health.py          +asyncio.to_thread(_build_checks)
malguard/api/server.py                 lifespan arms/disarms analysis_pool
```

### Tests

```
tests/conftest.py                                      +wait_for_analysis,
                                                       +worker_pool_session,
                                                       +TERMINAL_STATUSES
tests/integration/test_m4_isolation.py                 NEW, 24 tests
tests/unit/test_analyzers/test_archive_limits.py       NEW, 19 tests
tests/fixtures/workers/hanging_worker.py               NEW
tests/fixtures/workers/crashing_worker.py              NEW
tests/fixtures/workers/memory_hog_worker.py            NEW
tests/fixtures/workers/broken_worker.py                NEW
tests/fixtures/workers/noisy_worker.py                 NEW
tests/integration/test_analysis_status.py              polls instead of assuming sync
tests/integration/test_pe_inference.py                 polls instead of assuming sync
tests/integration/test_honest_verdicts.py              polls; waits for `done` event
```

Assertions in the three adapted tests are unchanged — only the *waiting*
mechanism changed, because analysis is now asynchronous.

### Deliverables

```
docs/architecture/WORKER_ARCHITECTURE.md     NEW
docs/security/EXECUTION_ISOLATION.md         NEW
docs/performance/M4_BENCHMARKS.md            NEW
docs/audit/M4_COMPLETION_REPORT.md           NEW (this file)
```

---

## 4. Defects found and fixed during M4 verification

| # | Defect | How it surfaced | Fix |
| --- | --- | --- | --- |
| 1 | **Memory supervision was ineffective on Windows.** `venv\Scripts\python.exe` is a launcher that re-execs the base interpreter as a *child*; the supervisor measured the launcher (~3.4 MB constant) instead of the worker (547 MB), so the ceiling never tripped. `terminate()` also targeted only the launcher. | `test_memory_ceiling_is_enforced_by_supervision` failed with `timeout != memory` | `pool._tree` / `_signal_tree` / `_rss_bytes` now walk the whole process tree; tests `test_supervision_accounts_for_the_whole_process_tree` and `test_terminating_a_worker_leaves_no_orphan_process_behind` lock it down |
| 2 | **`/api/v1/health` blocked the event loop** (sync filesystem + JSON work) — a second, distinct C6-class stall, invisible until a 444 MB burst hit the disk | Live benchmark: health max **895.5 ms**, 3 samples > 200 ms | `await asyncio.to_thread(_build_checks)`; re-run gave max **176.6 ms**, 0 samples > 200 ms |

---

## 5. Tests executed and actual results

### 5.1 Full suite

```
python -m pytest -q --cov=malguard --cov-report=term
→ 278 passed, 2 warnings in 54.55s      (M3: 235 → +43)
→ TOTAL 4395 statements, 1663 covered, 62 %   (M3: 59 %)
```

### 5.2 New M4 tests — 43

`tests/integration/test_m4_isolation.py` (24)

| Class | Tests |
| --- | --- |
| `TestEventLoopResponsiveness` | `post_returns_before_the_analysis_finishes`, `unrelated_endpoints_respond_while_workers_are_busy` |
| `TestBoundedConcurrency` | `running_workers_never_exceed_the_configured_limit`, `a_full_queue_is_refused_with_429_and_leaves_no_file`, `capacity_is_released_after_a_successful_analysis`, `capacity_is_released_when_the_worker_fails` |
| `TestTimeoutsAndForcedTermination` | `timeout_terminates_the_worker_and_fails_the_analysis`, `timeout_budget_is_read_from_settings`, `terminating_one_worker_leaves_the_api_and_other_jobs_running` |
| `TestWorkerFailures` | `crashed_worker_is_replaced_and_service_recovers`, `worker_that_never_reports_ready_fails_fast`, `a_missing_upload_is_reported_as_a_failed_job` |
| `TestLifecycleAndHistory` | `status_moves_queued_completed_with_ordered_events`, `upload_is_removed_after_a_successful_analysis`, `malformed_binary_does_not_crash_the_api` |
| `TestUploadLimits` | `oversized_upload_is_refused_before_persisting`, `original_filename_is_never_used_as_a_path` |
| `TestSafetySafeguardsSurviveIsolation` | `script_is_still_inconclusive_across_the_process_boundary`, `feature_schema_contract_is_untouched_by_isolation` |
| `TestWorkerProcessStartup` | `workers_are_spawned_as_subprocesses_not_forked`, `stray_stdout_from_a_worker_cannot_corrupt_the_protocol`, `memory_ceiling_is_enforced_by_supervision`, `supervision_accounts_for_the_whole_process_tree`, `terminating_a_worker_leaves_no_orphan_process_behind` |

`tests/unit/test_analyzers/test_archive_limits.py` (19) — config defaults,
entry budget, total-extracted budget, decompression ratio, time budget, depth
budget, nested archives never expanded, 8 parametrised member-name screenings,
unsafe-member accounting.

All fixtures are **harmless synthetic byte strings** — no live malware
anywhere, production history untouched.

### 5.3 Live benchmark (full detail in `docs/performance/M4_BENCHMARKS.md`)

| | before (C6) | after (M4) |
| --- | ---: | ---: |
| Health samples during analysis | **3** | **251** |
| Health max | **4 876.4 ms** | **42.8 ms** |
| Health p95 | 4 876.4 ms | 4.7 ms |
| Samples > 200 ms | 1 of 3 | **0 of 251** |
| Analysis duration | 5 137 ms | 15 979 ms |

12 × 37 MB burst: **10 × HTTP 200, 2 × HTTP 429**, health max **176.6 ms**,
0/337 samples over 200 ms, peak tree RSS 843 MB.

### 5.4 Lint

```
ruff check <all M4-modified files>   → All checks passed!
ruff check .                         → 127 errors (unchanged tracked debt)
```

### 5.5 Production store integrity

```
data/analyses.json sha256 = 74DBD433EB08F341F8E1D951D978715F400143FCFCF633DED1DB34D38D4401EA
size = 285 782 bytes — identical to the M3 state
uploads/ = 0 files; no orphan worker processes
```

(The benchmark runs were performed against a backed-up store which was
restored byte-for-byte afterwards; `docs/performance/M4_BENCHMARKS.md` §1.)

---

## 6. Gate G4 — evidence per criterion

| # | Criterion | Evidence | Verdict |
| --- | --- | --- | --- |
| 1 | CPU work runs outside the event loop | `executor._execute` on a `ThreadPoolExecutor`; parsing in `malguard.execution.worker`; live: 251 health samples during a 16 s analysis | **PASS** |
| 2 | Bounded concurrency **and** bounded queue | `max_concurrent_analyses=2`, `max_queued_analyses=8`; burst test → 10 accepted / 2 refused 429; `test_running_workers_never_exceed_the_configured_limit` | **PASS** |
| 3 | Timeouts enforced | Supervisor deadline from `analysis_timeout_seconds`; `test_timeout_budget_is_read_from_settings` | **PASS** |
| 4 | Timed-out workers terminated **and cleaned** | Process-tree `terminate`→`kill`, worker removed from pool, pipes closed; `test_timeout_terminates_the_worker_and_fails_the_analysis`, `test_terminating_a_worker_leaves_no_orphan_process_behind` | **PASS** |
| 5 | Worker failures never crash the API | `test_crashed_worker_is_replaced_and_service_recovers`, `test_worker_that_never_reports_ready_fails_fast`, `test_a_missing_upload_is_reported_as_a_failed_job`, `test_malformed_binary_does_not_crash_the_api` | **PASS** |
| 6 | Status always accurate | `test_status_moves_queued_completed_with_ordered_events`; terminal `completed`/`failed` on every path; no fabricated percentages (`test_stage_events_do_not_report_percentages`) | **PASS** |
| 7 | Unrelated endpoints responsive | Health p95 4.7 ms / max 42.8 ms during analysis; p95 6.4 ms / max 176.6 ms during 12 × 37 MB burst; `test_unrelated_endpoints_respond_while_workers_are_busy` | **PASS** |
| 8 | ML safeguards intact | Model not retrained or replaced; `test_feature_schema_contract_is_untouched_by_isolation`, `test_script_is_still_inconclusive_across_the_process_boundary`; inference still only via `InferenceService` | **PASS** |
| 9 | All existing tests pass | **278 passed** (235 pre-existing + 43 new), 0 failed, 0 skipped-by-M4 | **PASS** |
| 10 | New C6 regression tests **and** modified code passes lint | 24 responsiveness/isolation tests + 19 budget tests; `ruff check` clean on every modified file; repo-wide debt unchanged at 127 | **PASS** |

**Supporting requirements**

* Windows memory-limit limitation **documented**: `EXECUTION_ISOLATION.md` §3.3.
* Security isolation **not overstated**: `EXECUTION_ISOLATION.md` §7 states
  explicitly that process isolation ≠ OS malware sandbox and that the service
  must not accept unrestricted public malware uploads.

**Gate G4 = PASS (10/10 + 2/2 supporting).**

---

## 7. Remaining issues after M4

| ID | Severity | Status / next step |
| --- | --- | --- |
| **C5** — no authentication; CORS `allow_origins=["*"]` with credentials | CRITICAL | **Open → M5** |
| **C7** — no OS-level sandbox | CRITICAL | **Mitigated only.** Worker shares the service account, FS, registry and network namespace. Full containment is out of M4 scope and explicitly not claimed (`EXECUTION_ISOLATION.md` §7) |
| Worker privilege — same OS user as the API | HIGH | **Open**, M5+ (sandbox / Job Object / dedicated account) |
| Windows memory ceiling is sampled, not kernel-enforced | MEDIUM | **Accepted and documented** |
| `/health` still does sync work *inside* the worker thread (fine for a thread, but it re-scans `models/` on every call) | LOW | **Open** — candidate for caching |
| PE `machine`/`subsystem` feature-hash deviation (24 values, 2.41 % of XGBoost gain) | HIGH | **Open → M3b**, needs labelled data |
| PE predictive performance unmeasured (`E:\EMBER2024` absent) | HIGH | **Open → M3b** |
| Repo-wide lint debt | MEDIUM | **127**, unchanged; not introduced by M4 |
| Repo coverage | MEDIUM | 62 % (was 59 %) |
| `malguard/execution/worker.py` shows 0 % coverage | INFO | Runs in a child process, outside coverage's reach; exercised by 24 integration tests driving real processes |

**Explicitly still true and not to be softened:** MalGuard is **not**
production-ready. It has no authentication, no OS sandbox, and the PE model's
predictive quality on unseen data is unmeasured.

---

## 8. Recovery checkpoint

```
%TEMP%\opencode\mgaudit\m4_completion_checkpoint_20260926_081647.zip
  234 files · 2 653 254 bytes
  sha256 D9B22E63C21DEE0AEF5F7057950CCA98DB242ADC31D4ACDCCC3A03723114A2F2
```

Contains code, tests, docs, `data/analyses.json` and the active XGBoost /
LightGBM model artifacts. Excludes `.venv/`, `datasets/`, `logs/` and the
1.38 GB `models/random_forest_v1.0.joblib` research artifact.

---

## 9. Next milestone

**M5 — Authentication, CORS hardening, rate limiting.** Closes CRITICAL defect
C5. See `docs/audit/RECOVERY_ROADMAP.md`.
