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
| Worker ↔ filesystem | Linux production Landlock allow-list: read-only source/runtime/upload/model/dataset roots; one private per-worker temp directory and /dev/null are writable |
| Worker ↔ network | Linux production seccomp filter denies socket creation/use; Windows and non-production retain process supervision only |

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

max_worker_memory_mb = 2048 has two enforcement layers on Linux: the
supervisor samples RSS for the worker process tree every 250 ms, and the
worker applies RLIMIT_AS before importing parser modules. RLIMIT_AS limits
virtual address space, not RSS, so native memory mappings and large models
may fail allocations before the supervisor reaches its RSS ceiling.
Exceeding the supervisor's RSS ceiling terminates the worker process tree.

Windows has no RLIMIT_AS or seccomp equivalent in this codebase. Windows
uses process-tree RSS and wall-clock supervision, so a worker can transiently
exceed the configured RSS ceiling between samples. Production Docker on Linux
requires libseccomp; a missing library makes the worker fail closed rather
than run without its network-deny policy.

Verified by test_memory_ceiling_is_enforced_by_supervision (64 MB ceiling,
synthetic allocator worker, terminated as memory).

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
| Entry count | `max_archive_entries` | 1 000 |
| APK entry count | `max_apk_archive_entries` | 5 000 |
| Total uncompressed bytes | `max_total_extracted_mb` | 512 MB |
| Wall-clock | `archive_time_budget_seconds` | 15 s |
| Inspection depth | `max_archive_depth` | 5 (explicitly checked) |
| Compression ratio | `max_decompression_ratio` | 20:1 |

When any budget is spent the scan stops, sets `limits_truncated = true` and
records `truncated_reason`. Reported counts describe only what was actually
inspected — **nothing is extrapolated or fabricated.**

Additional hardening:

* `is_safe_archive_member_name()` rejects `../`, `..\`, absolute paths and
  drive-letter paths. Unsafe members are counted (`unsafe_path_count`) but
  contribute **no** size and are never trusted. Escaping TAR symlink/hardlink
  targets are also counted as unsafe paths and make the container invalid;
  no link is ever followed.
* Nested archives are counted (`nested_archive_depth`) and **never expanded**
  by the deep scan — depth 1 only.
* Tar archives are read as a stream; entries are not materialised to disk.
* Archive inspection is a **bounded metadata walk**, not content inspection:
  member payloads are not recursively unpacked or scanned as members, and
  structural `validated` says nothing about payload contents or safety.
* Truncated or malformed archive streams record a `*_read_error` truncation
  reason and are never reported as structurally validated. YARA scans only the
  uploaded outer file; an upload over the 50 MiB YARA limit is reported as
  `skipped_size_limit` (incomplete coverage), never as `completed_no_findings`
  and never as a generic execution failure.

Covered by the archive budget, analyzer, validator and TAR-integrity tests in
`tests/unit/test_analyzers/` and `tests/unit/test_validation/`; see
[`docs/ml/ARCHIVE_ANALYSIS_COVERAGE_AND_PROVENANCE.md`](../ml/ARCHIVE_ANALYSIS_COVERAGE_AND_PROVENANCE.md).

### 5.1 ZIP and 7z metadata preflight

ZIP central-directory declarations are checked before zipfile.ZipFile is
constructed. 7z files receive a 32-byte start-header check: the signature
and start-header CRC are validated, and the declared next-header length is
capped by max_zip_central_directory_bytes (16 MiB by default) before
py7zr.SevenZipFile is called. The 7z next header may itself be compressed,
so worker address-space and container memory limits remain necessary; this
preflight is not a complete parser sandbox.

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

1. This is not a complete malware sandbox. The worker receives a minimal
   environment and a worker-only signing key; the worker bootstrap does not load
   the repository .env file. Linux production applies Landlock: source/runtime,
   staged uploads and configured analysis assets are read-only, while each
   worker has one private writable temp directory and /dev/null as a discard
   sink. Before confinement is applied, startup fails closed if configured
   data/upload/report/quarantine/retention/log paths or live credential files
   (.env variants, user/session/token stores, or a secrets directory) are found
   beneath the readable source tree. Production container builds exclude local
   credentials and state.
2. Landlock is a filesystem boundary, not a separate UID or VM. The worker
   still runs under the API's UID and can read other staged uploads in the shared
   upload root plus configured models/datasets. Same-UID kernel and process
   attack surfaces are not removed.
3. Linux production applies RLIMIT_AS, RLIMIT_FSIZE, RLIMIT_CORE and RLIMIT_NOFILE
   before parser imports, and requires a libseccomp filter that blocks worker
   network socket operations. If Landlock or seccomp is unavailable, worker
   startup fails closed under the production configuration.
4. The production container drops capabilities, sets no-new-privileges,
   makes its root filesystem read-only, bounds its temporary filesystem and
   applies a PID limit. Persistent data/report volumes remain writable to the
   API; Landlock denies worker access outside its explicit allow-list.
5. Windows development does not receive Linux Landlock, RLIMIT or seccomp
   controls. It relies on process-tree RSS and wall-clock supervision. The
   separate Windows Job Object helper now fails closed if its Job Object
   limits cannot be applied or the suspended process cannot be assigned, but
   that helper is not the active analysis-pool isolation boundary.
6. These controls do not replace a VM, micro-VM, gVisor or a dedicated analysis
   sandbox. Never expose unrestricted malware uploads to the internet.

Bottom line: Linux production now combines process supervision, resource caps,
filesystem confinement and network denial, but the worker still shares the API
UID and can read the staged upload root and configured analysis assets. This
is not a complete malware sandbox. For internet-facing use, prefer a separate
worker host or VM-class boundary.

## 8. Residual issues

| ID | Severity | Status |
| --- | --- | --- |
| C5 — unauthenticated protected API and wildcard credentialed CORS | CRITICAL | **Closed in M5**: protected routes use the centralized deny-by-default authentication policy; CORS uses an explicit origin allow-list and rejects wildcard origins when credentials are enabled; cookie-authenticated state changes require CSRF. Regression coverage: `tests/integration/security/test_authorization.py` and `tests/integration/security/test_cors_and_csrf.py`. |
| C7 — no isolation | CRITICAL | **Mitigated** by process isolation; full sandboxing remains open, see §7 |
| Worker runs with service-account privileges | HIGH | **Open**, out of M4 scope |
| Windows memory ceiling is sampled, not enforced | MEDIUM | **Accepted**, documented §3.3 |
| PE `machine`/`subsystem` feature-hash deviation | HIGH | **Open**, M3b (needs labelled data) |
| PE predictive performance unmeasured | HIGH | **Open**, M3b |
