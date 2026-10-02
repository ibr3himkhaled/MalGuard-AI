# M4 Benchmarks — Event-Loop Responsiveness (C6)

Status: measured 2026-09-26 · Gate G4 · Author: recovery roadmap M4

## 1. Method

One harness (`m4_benchmark.py`) is run against two roots so the numbers are
directly comparable:

| Label | Root | What it is |
| --- | --- | --- |
| `before-m1-c6` | `%TEMP%\opencode\mgaudit\before` | Frozen pre-M1 snapshot — audit defect **C6** present (analysis on the event loop) |
| `after-m4-final` | `D:\MalGuard` | Current tree (M1–M4) |

Procedure, identical for both:

1. Spawn a real `uvicorn malguard.api.server:app` on `127.0.0.1:<port>`.
2. Start a background thread polling `GET /api/v1/health` every **50 ms**,
   recording wall-clock latency per sample.
3. Start a second thread sampling resident memory of the server process tree
   every 100 ms.
4. `POST /api/v1/analyze/upload` with `C:\Windows\System32\mshtml.dll`
   (23 146 496 bytes, real PE) — the same sample the M1 audit used.
5. Poll `GET /api/v1/analyze/{id}` every 300 ms until `completed`/`failed`.
6. Stop samplers, kill the whole server process tree, emit JSON.

Environment: Windows 11, Python 3.12 venv, no other load. Raw JSON: 
`%TEMP%\opencode\mgaudit\m4_single_before.json`, `m4_single_after2.json`,
`m4_burst_after2.json`.

## 2. Single 23 MB PE analysis — the C6 reproduction

| Metric | **before (C6)** | **after (M4)** |
| --- | ---: | ---: |
| Health samples collected | **3** | **251** |
| Health p50 | 2.3 ms | 2.5 ms |
| Health p95 | **4 876.4 ms** | **4.7 ms** |
| Health p99 | 4 876.4 ms | 18.7 ms |
| Health **max** | **4 876.4 ms** | **42.8 ms** |
| Samples > 200 ms | 1 (of 3 = 33 %) | **0 (of 251)** |
| Time to first `POST` response | 5 136 ms | 296 ms |
| Analysis duration | 5 137 ms | 15 979 ms |
| Peak tree RSS | 248.5 MB | 832.1 MB |
| Processes in server tree | 2 | 4 |

**This reproduces the M1 finding.** Before M4 the event loop was frozen for
**4.88 seconds** — the health poller managed exactly **three** requests in the
whole run, one of which took 4.88 s. After M4 the same poller issued **251**
requests with a worst case of **42.8 ms**, none exceeding the 200 ms gate
target, while the analysis (15.98 s, *longer* than before) ran entirely in a
worker process.

Note the analysis itself got **slower** (5.1 s → 16.0 s): the before-case
measured a warm in-process parse, the after-case pays process start-up
(~0.18 s) plus a cold first-Python import (~1.9 s for `thrember`) inside the
worker. That is the intended trade — throughput of the API matters more than
the latency of one analysis — and 16 s is still 19× inside the 300 s timeout.

## 3. Burst — 12 concurrent 37 MB uploads

Capacity is `max_concurrent_analyses(2) + max_queued_analyses(8) = 10`, so 12
concurrent uploads must produce exactly 10 accepted and 2 refused.

| Metric | Result |
| --- | --- |
| Uploads | 12 × 37 MB = 444 MB over loopback |
| HTTP status distribution | **200 × 10, 429 × 2** |
| Refusal reason | `queue_at_capacity` — designed backpressure |
| Wall time for all 12 requests | 18.0 s |
| Health samples | 337 |
| Health p50 | 2.5 ms |
| Health p95 | 6.4 ms |
| Health p99 | 122.6 ms |
| Health **max** | **176.6 ms** |
| Samples > 200 ms | **0** |
| Peak server-tree RSS | 843.0 MB |
| Peak processes in server tree | 6 (server pair + 2 workers and their launcher pair) |

### 3.1 The first burst found a real defect

The first run of this burst measured health **max = 895.5 ms** with 3 samples
over 200 ms. Investigation showed `GET /api/v1/health` was itself doing all of
its work **synchronously on the event loop**:

* `ModelRegistry()` — filesystem scan of `models/`;
* `analysis_store.count()` — parse of the 285 KB `analyses.json`;
* `_check_storage()` — write **and unlink** of `uploads/.healthcheck` on every
  call;
* `_check_reports()` — directory stat.

Under a 444 MB write burst those operations contended with the uploads for
disk and GIL, and the loop stalled.

Fix: `_build_checks()` now runs via `await asyncio.to_thread(...)` in
`malguard/api/routes/health.py`.

Re-run, same harness, same load:

| | before fix | after fix |
| --- | ---: | ---: |
| Health max | 895.5 ms | **176.6 ms** |
| Samples > 200 ms | 3 / 295 | **0 / 337** |
| Health p95 | 5.3 ms | 6.4 ms |
| Accepted / refused | 10 / 2 | 10 / 2 |

Acceptance behaviour was unchanged, confirming the fix only moved I/O off the
loop.

## 4. Process and memory behaviour

| Observation | Value |
| --- | --- |
| Worker spawn cost | ~0.18 s (`WorkerPool._spawn`) |
| First PE analysis in a fresh worker | ~1.9 s (heavy analyzer import) |
| Warm PE analysis | ~0.047 s |
| Peak server-tree RSS, single 23 MB PE | 832 MB |
| Peak server-tree RSS, 12 × 37 MB burst | 843 MB |
| Memory ceiling | 2048 MB/worker (soft, sampled every 250 ms) |
| Idle worker reclaim | 300 s |

## 5. Timeout, termination and recovery

Measured by `tests/integration/test_m4_isolation.py`, not by this harness:

* Timeout budget read from `analysis_timeout_seconds`, worker **process tree**
  terminated, job recorded `failed` with `error_kind = "timeout"`.
* Memory ceiling enforced by supervision (`error_kind = "memory"`).
* Crashing / never-ready / silent workers all reach a terminal `failed` state;
  the API survives every one of them.
* After a forced termination the pool respawns on the next job; no orphan
  processes remain.

## 6. Test and lint results (final)

| Gate input | Result |
| --- | --- |
| Full suite | **278 passed** in 49.3 s (M3: 235 → **+43** new tests) |
| New M4 tests | 43 (24 isolation/responsiveness + 19 archive budgets) |
| Coverage `--cov=malguard` | **62 %** (4 395 statements, 1 663 covered; M3: 59 %) |
| `ruff check` on all M4-modified files | **All checks passed!** |
| `ruff check .` (repo-wide debt) | **127** — unchanged from before M4 |
| `data/analyses.json` sha256 | `74DBD433EB08F341F8E1D951D978715F400143FCFCF633DED1DB34D38D4401EA`, 285 782 bytes — **unchanged** |

`malguard/execution/worker.py` reports 0 % coverage because it executes in a
child process, outside coverage's reach; its behaviour is covered indirectly
through the 24 integration tests that drive real worker processes.

## 7. Verdict against the G4 responsiveness criteria

| Criterion | Result |
| --- | --- |
| Health latency < 200 ms during analysis | **PASS** — max 42.8 ms, 0/251 over |
| Health latency < 200 ms during 12 × 37 MB burst | **PASS** — max 176.6 ms, 0/337 over |
| 12 concurrent 37 MB uploads handled | **PASS** — 10 accepted, 2 refused with 429 by design |
| API stays responsive while analysis runs | **PASS** — 251 health samples vs 3 before |
| Event loop free of CPU work | **PASS** — analysis runs in `malguard.execution.worker` |
