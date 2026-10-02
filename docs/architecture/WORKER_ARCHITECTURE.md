# Worker Architecture (Milestone M4)

Status: implemented and verified · Gate G4 · Author: recovery roadmap M4

## 1. Why the architecture changed

Before M4, `POST /api/v1/analyze/upload` handed the whole analysis to a
`BackgroundTasks` callback that ran **on the FastAPI event loop**. PEP parsing,
archive expansion and the XGBoost/PDF/APK inference all executed inside the
same coroutine that serves `/health` and `/dashboard/*`. The audit recorded
this as defect **C6**, and a live measurement confirmed a **4.8 s stall**: the
API could not answer any other request while an analysis ran.

M4 moves every byte of untrusted parsing into a supervised OS process and
leaves the event loop free to serve traffic.

## 2. Component map

```
HTTP request
  └── api/routes/analyze.py          (async, no CPU work)
        ├── _read_upload_capped()    streams body, enforces max_upload_bytes
        ├── _persist()               asyncio.to_thread: sha256 + write + detect
        ├── analysis_executor.reserve()      bounded admission (429 when full)
        ├── analysis_store.create()  status = "queued"
        └── analysis_executor.launch()
              │
              ├── asyncio task (event loop)  ─ status pump, stage relay, publish
              └── ThreadPoolExecutor relay   ─ blocks on the worker, never the loop
                    │
                    └── WorkerPool.run_job()  ─ pick or spawn a worker process
                          │
                          └── subprocess: python -m malguard.execution.worker
                                └── analyzer_router.get_analyzer(...).extract_features()
```

| Module | Responsibility |
| --- | --- |
| `malguard/execution/contracts.py` | Wire protocol, `AnalysisJob`, `WorkerOutcome`, limit payload, frame codec |
| `malguard/execution/worker.py` | The child process: reads `run`/`ping`/`shutdown`, calls the analyzer router, writes `stage`/`result` frames |
| `malguard/execution/pool.py` | Process lifecycle: spawn, supervise (deadline, memory, exit), terminate the process tree, reap idle workers, collect statistics |
| `malguard/execution/executor.py` | Admission control, async task lifecycle, status transitions, ML inference, persistence, upload cleanup |
| `malguard/execution/__init__.py` | Deliberately empty: importing the package must not drag FastAPI, the store or the ML stack into the worker |

### Inference stays centralised

`malguard/ml/inference.py` is still the single inference path. The worker
returns **raw feature values only**; `InferenceService`, the risk engine and
`AnalysisResult` scoring all run in the API process. M4 neither retrains nor
replaces the model, and it does not touch the feature schema contract
(`SCHEMA_VERSION`, `schema_id`, `names_id`).

## 3. Process model

Workers are spawned with `subprocess.Popen` — never `os.fork`, never
`multiprocessing` — because:

* Windows has no `fork(2)`;
* `multiprocessing` re-imports `__main__`, which would relaunch the uvicorn
  server inside every worker;
* an explicit argv keeps the child's import surface small and auditable.

Default argv:

```
<venv python> -u -m malguard.execution.worker
```

with `cwd = <repo root>` and `PYTHONPATH` seeded so the child resolves the
same packages as the parent. `malguard.execution.worker` imports the analyzer
router, the limits and the frame codec — nothing else. It never imports
FastAPI, the analysis store or `InferenceService`.

### The Windows launcher wrinkle

`<venv>\Scripts\python.exe` is a *launcher*: it re-execs the base interpreter
as a **child** process and waits on it. The handle `Popen` returns is therefore
not the process doing the work.

M4 handles this explicitly (`pool._tree`, `pool._signal_tree`,
`pool._rss_bytes`):

* memory accounting sums the **whole process tree** (otherwise the supervisor
  would see a constant ~3 MB and never trip the ceiling);
* termination signals the **whole process tree** (otherwise `terminate()` only
  kills the launcher and can orphan a worker).

This was found by a failing test, not by review, and is covered by
`test_supervision_accounts_for_the_whole_process_tree` and
`test_terminating_a_worker_leaves_no_orphan_process_behind`.

## 4. Frame protocol

Transport is the child's `stdin` (commands) and `stdout` (events), each frame
being a 4-byte big-endian length followed by UTF-8 JSON
(`malguard/execution/contracts.py`).

| Direction | Frame | Meaning |
| --- | --- | --- |
| child → parent | `{"type":"ready","pid":…,"protocol":1}` | handshake, emitted before any other frame |
| parent → child | `{"op":"run","job":{…}}` | dispatch one analysis |
| child → parent | `{"type":"stage","stage":"feature_extraction"}` | progress signal, **never a percentage** |
| child → parent | `{"type":"result","ok":…,"features":{…},"error":…,"error_kind":…}` | terminal frame |
| parent → child | `{"op":"ping"}` / `{"op":"shutdown"}` | liveness / graceful stop |

### stdout hygiene

Libraries print. A stray `print()` on the child's stdout would be
misinterpreted as a frame and desynchronise the reader. `worker._detach_stdout()`
therefore dups the parent's stdout pipe onto a private file descriptor and
repoints fd 1 at fd 2, so every accidental print goes to **stderr** and the
protocol stream stays clean. `tests/fixtures/workers/noisy_worker.py` proves
this with a worker that deliberately writes junk to stdout between frames.

Frame size is capped at `MAX_FRAME_BYTES = 32 MB`. Feature payloads are far
smaller; the cap stops a hostile or corrupt worker from exhausting parent
memory.

## 5. Admission and concurrency

Two independent bounds, both from settings:

* `max_concurrent_analyses` (2) — worker processes running at once;
* `max_queued_analyses` (8) — jobs allowed to wait for a free worker.

Capacity is `2 + 8 = 10`. `AnalysisExecutor.reserve()` raises
`QueueAtCapacity` before the 11th job is admitted and the route answers
**429**; the just-persisted upload is removed. Capacity is released in a
`finally`, so it survives an event-loop failure.

## 6. Lifecycle and status

```
queued ──launch()──▶ processing ──_execute()──▶ completed
   │                      │                        ▲
   │                      └── any failure ─────────┘ (status "failed",
   └── QueueAtCapacity → 429, never recorded        ml_error carries the reason)
```

`_execute` runs on a dedicated `ThreadPoolExecutor`, **not** on
`asyncio.to_thread`, so the number of blocked threads is bounded by the
executor rather than by the loop's default pool. It never raises: every exit
path goes through `finally`, which releases capacity and calls
`cleanup_upload()`.

The stage stream is drained by the async task with
`asyncio.wait({payload_future}, timeout=0.02)`; the relay future is never
cancelled, so a slow consumer cannot kill an in-flight analysis.

## 7. Configuration

| Setting | Default | Rationale |
| --- | --- | --- |
| `max_concurrent_analyses` | `2` | Two workers × 2 GB soft cap = 4 GB, leaving >11 GB of a 16 GB box for the API, the OS and page cache. |
| `max_queued_analyses` | `8` | Bounds the wait list at 4× the worker count. Deeper queues only increase latency; anything beyond is refused with 429. |
| `analysis_timeout_seconds` | `300` | Existing contract; M4 is the first release that actually enforces it. PE analysis of a 23 MB binary measured 16 s, so 300 s is ~19× headroom. |
| `max_worker_memory_mb` | `2048` | Soft RSS ceiling polled by the supervisor. Matches the largest model + a 200 MB upload plus parsing headroom. |
| `worker_idle_timeout_seconds` | `300` | Reclaims resident workers after 5 idle minutes so a burst does not leave processes behind forever. |
| `max_upload_size_mb` | `200` | Unchanged; now enforced while *streaming*, before the body is buffered or hashed. |
| `max_archive_entries` | `10_000` | Caps per-entry metadata work. |
| `max_total_extracted_mb` | `512` | Caps decompression-bomb output to 512 MB regardless of declared sizes. |
| `archive_time_budget_seconds` | `15.0` | Wall-clock ceiling per archive, independent of entry count. |
| `max_archive_depth` | `5` | Existing setting; now checked by an explicit guard. |
| `max_decompression_ratio` | `100` | Existing setting; now charged against the truncating budget. |

## 8. What is *not* changed

* The feature-schema contract (M3).
* `data/analyses.json` shape, status vocabulary, or the dashboard's 300 ms
  polling contract.
* The model, the training pipeline, or any reported metric.
* Authentication and CORS (still M5, defects C5).
* Archive analyzers still report what they *observed*; budgets only stop them
  early and record `limits_truncated` / `truncated_reason`.

## 9. Test coverage

`tests/integration/test_m4_isolation.py` (24 tests) and
`tests/unit/test_analyzers/test_archive_limits.py` (19 tests) — 43 new tests
in total, all using harmless synthetic fixtures. See
`docs/audit/M4_COMPLETION_REPORT.md` for the full results.
