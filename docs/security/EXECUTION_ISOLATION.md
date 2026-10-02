# Execution Isolation and Resource Limits (Milestone M4)

Status: implemented and verified · Gate G4 · Author: recovery roadmap M4

## 1. Scope of this document

M4 adds process isolation, resource limits and safe archive handling. It
answers audit defects **C6** (event-loop blocking) and **C7** (no isolation)
and closes several HIGH findings around unbounded queues and archive
decompression.

Read section **7** before drawing any security conclusion: what M4 provides is
*containment of crashes, hangs and resource exhaustion*, not a malware sandbox.

## 2. Isolation boundary

| Boundary | Mechanism |
| --- | --- |
| API process ↔ parsing process | Separate OS process (`subprocess.Popen`), no shared memory, no shared threads, no shared Python state |
| Analysis A ↔ analysis B | Separate processes; only one job per worker at a time |
| Event loop ↔ CPU work | `ThreadPoolExecutor` relay; the loop only awaits futures |
| Worker ↔ host FS | Runs as the same OS user (see §7); reads only the single persisted upload path supplied in the job |
| Worker ↔ network | None opened by the worker; nothing in `malguard/execution/worker.py` makes a connection |

Killing a worker can only ever affect that worker. Verified by
`test_terminating_a_worker_leaves_the_api_and_other_jobs_running`.

## 3. Resource limits

### 3.1 Concurrency and queue depth

* `max_concurrent_analyses = 2` — worker processes.
* `max_queued_analyses = 8` — waiting jobs.
* Beyond capacity the API answers **429** with `error: "queue_at_capacity"` and
  deletes the upload it had just staged. Capacity is released in a `finally`
  block, so it cannot leak even if the event loop dies.

Measured: 12 concurrent 37 MB uploads → **10 × HTTP 200, 2 × HTTP 429**,
health p95 6.4 ms (`docs/performance/M4_BENCHMARKS.md`).

### 3.2 Timeouts

`analysis_timeout_seconds = 300` is enforced by the supervisor while the
worker is silent. On expiry the worker **process tree** is terminated
(`terminate` → 3 s grace → `kill`), the job returns
`error_kind = "timeout"`, and the analysis is recorded as `failed` with an
informative `ml_error`. Cancelling an asyncio future is explicitly *not*
considered sufficient: the analysis runs in another process.

Terminating one worker never touches the API or the other workers —
`test_terminating_one_worker_leaves_the_api_and_other_jobs_running`.

### 3.3 Memory

`max_worker_memory_mb = 2048` is a **soft** ceiling. The supervisor samples
resident memory of the worker's *process tree* every 250 ms while the worker
is silent; exceeding the ceiling terminates the tree with
`error_kind = "memory"`.

**Windows limitation — stated plainly:** Windows has no `RLIMIT_AS`
equivalent available to this codebase, so the limit is *observed and acted
upon after the fact* rather than *enforced by the kernel at allocation time*.
A worker can transiently exceed 2048 MB before the next sample. The 250 ms
sampling interval bounds that window; it does not eliminate it. On Linux the
same code could additionally use `resource.setrlimit` + cgroups — **that is
not implemented here and is not claimed.**

Verified by `test_memory_ceiling_is_enforced_by_supervision` (64 MB ceiling,
synthetic allocator worker, terminated as `memory`).

### 3.4 Idle reclamation

A worker idle for `worker_idle_timeout_seconds = 300` is reclaimed by the
background reaper so a burst does not leave resident processes indefinitely.

### 3.5 Upload size

`max_upload_bytes` is now enforced while **streaming** the body in 1 MB
chunks. Over-sized bodies are rejected with 413 before they are hashed,
written or queued.

## 4. Safe file handling

* The original filename is **metadata only**. Paths come from the
  server-controlled storage directory.
* `_read_upload_capped` stops reading at the limit instead of buffering the
  whole body first.
* Hashing, writing and type detection run in `asyncio.to_thread`, off the
  event loop.
* The stored file is removed in a `finally` on every terminal path
  (success, failure, refused-at-capacity).
* Uploads are never executed. `os.system`, `subprocess` and `eval` are not
  reachable from any analyzer.

## 5. Archive inspection budgets

Archives were the largest unbounded-work vector. `ArchiveBudget`
(`malguard/security/limits.py`) makes every axis truncating and *visible*:

| Budget | Setting | Default |
| --- | --- | --- |
| Entry count | `max_archive_entries` | 10 000 |
| Total uncompressed bytes | `max_total_extracted_mb` | 512 MB |
| Wall-clock | `archive_time_budget_seconds` | 15 s |
| Inspection depth | `max_archive_depth` | 5 (explicitly checked) |
| Compression ratio | `max_decompression_ratio` | 100:1 |

When any budget is spent the scan stops, sets `limits_truncated = true` and
records `truncated_reason`. Reported counts describe only what was actually
inspected — **nothing is extrapolated or fabricated.**

Additional hardening:

* `is_safe_archive_member_name()` rejects `../`, `..\`, absolute paths and
  drive-letter paths. Unsafe members are counted (`unsafe_path_count`) but
  contribute **no** size and are never trusted.
* Nested archives are counted (`nested_archive_depth`) and **never expanded**
  by the deep scan — depth 1 only.
* Tar archives are read as a stream; entries are not materialised to disk.

Covered by 19 tests in `tests/unit/test_analyzers/test_archive_limits.py`.

## 6. Honest status vocabulary

Failures are classified, never hidden:

| `error_kind` | Meaning |
| --- | --- |
| `timeout` | Deadline exceeded; process tree terminated |
| `memory` | RSS ceiling exceeded; process tree terminated |
| `crash` | Worker exited or closed its pipe before reporting |
| `unavailable` | Pool not running, spawn failed, no worker became free |
| `analysis` | The analyzer itself raised (e.g. malformed file) |

The API always reaches a terminal `completed`/`failed` status; no request is
left in `processing` forever. Progress is reported as **stage names only** —
there are no fabricated percentages anywhere in the pipeline.

## 7. What this is NOT — read this before trusting it

1. **This is not a malware sandbox.** Process isolation is *not* OS-level
   malware isolation. The worker runs as the **same user** as the API, with
   the same filesystem and registry access, inside the same job object.
   A sample that escapes a parser vulnerability has the privileges of the
   MalGuard service account.
2. **No seccomp/AppContainer/Job-object restrictions are applied.** We did not
   implement them, so we do not claim them.
3. **Memory limits are sampled, not enforced** on Windows (see §3.3).
4. **No network egress control.** The worker does not open sockets, but
   nothing prevents compromised parser code from doing so.
5. **No CPU or disk I/O quota.** A worker can burn one core and write to disk
   until the time or size budget stops it.
6. **Not hardened against kernel exploits, DLL search-order hijacking or
   other ambient authority issues.**
7. **Never submit unrestricted public malware uploads to this service.** The
   safe operating model is an *internal* service behind authentication (M5,
   defect C5) where every submitted sample is already trusted to some degree.

**Bottom line:** M4 makes MalGuard *robust* against malicious files — it
cannot be hung, memory-bombed, queue-bombed or disk-bombed into unavailability,
and a parser crash cannot take the API down. It does **not** make MalGuard
*safe* to point at arbitrary hostile code with real privileges. Use a real
sandbox (VM, gVisor, Windows Job Object with restrictions, or an analysis
service such as Cuckoo) if you need that guarantee.

## 8. Residual issues

| ID | Severity | Status |
| --- | --- | --- |
| C5 — no authentication, `allow_origins=["*"]` with credentials | CRITICAL | **Open**, M5 |
| C7 — no isolation | CRITICAL | **Mitigated** by process isolation; full sandboxing remains open, see §7 |
| Worker runs with service-account privileges | HIGH | **Open**, out of M4 scope |
| Windows memory ceiling is sampled, not enforced | MEDIUM | **Accepted**, documented §3.3 |
| PE `machine`/`subsystem` feature-hash deviation | HIGH | **Open**, M3b (needs labelled data) |
| PE predictive performance unmeasured | HIGH | **Open**, M3b |
