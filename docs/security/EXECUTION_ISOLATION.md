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
| Worker ↔ host FS | Runs as the same OS user (see §7); receives a minimal environment without API credentials; reads the persisted upload and configured analysis assets |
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
  contribute **no** size and are never trusted.
* Nested archives are counted (`nested_archive_depth`) and **never expanded**
  by the deep scan — depth 1 only.
* Tar archives are read as a stream; entries are not materialised to disk.

Covered by 19 tests in `tests/unit/test_analyzers/test_archive_limits.py`.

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

## 7. Linux worker namespace boundary — read this before trusting it

Linux production now has a Bubblewrap execution path, enabled by
`MALGUARD_WORKER_OS_SANDBOX_ENABLED=true`. The worker pool runs a preflight
before becoming available and fails closed if the host cannot create the
required namespaces. When the preflight succeeds, each parser worker is
launched with separate user, network, IPC and PID namespaces. Its filesystem
view is read-only except for a private `/tmp`; the API data directory is
overlaid with a private tmpfs, and only the active upload plus optional
retention sample directories are exposed read-only. Dataset, model and
experimental-model paths are also explicitly read-only. The worker receives
a fresh worker-only signing key and no API/database credentials.

The outer Docker service additionally drops capabilities, sets
`no-new-privileges`, uses the custom AppArmor profile and seccomp policy,
keeps a read-only root filesystem, bounds temporary storage and limits PIDs.
The AppArmor profile is installed on the Linux host by
`docker/install-sandbox-profiles.sh`; it requires AppArmor ABI 4.0.
The outer custom seccomp profile permits the namespace/mount syscalls
Bubblewrap needs during setup while retaining a deny-by-default policy. After
Bubblewrap has created the namespaces and execs the parser worker, the worker
stacks a stricter filter: it denies network sockets, mount and namespace
changes (including namespace flags passed to `clone`), process inspection,
kernel instrumentation and host-administration syscalls. This second filter
is necessary because the worker inherits the outer container filter.

**Verification status: not yet integration-verified on a supported production
host.** The current GitHub-hosted Docker runner refused the Bubblewrap
preflight with `No permissions to create new namespace`. Unit tests can
validate command construction and fail-closed behaviour, but they cannot prove
that a particular host kernel, Docker policy and AppArmor profile permit the
nested namespace. Do not mark the deployment sandbox operational until the
manual host verification in `docs/deployment/WORKER_SANDBOX.md` passes.

This is still not a VM or micro-VM boundary and it shares the host kernel.
Windows development retains process supervision without Bubblewrap namespaces,
Linux RLIMIT controls or seccomp. Do not expose unrestricted malware uploads
to an internet-facing service; keep authentication enabled and use a separate
worker host or stronger isolation boundary for high-risk deployments.

Residual constraints:
1. The worker process remains managed by the same container service identity.
   The namespace and read-only mounts reduce the files it can affect, but they
   do not protect against a kernel escape or a flaw in the host container runtime.
2. If the host disables unprivileged user namespaces, production startup fails
   closed. Do not work around this by using `--privileged`, host
   `CAP_SYS_ADMIN`, `seccomp=unconfined`, or `apparmor=unconfined`.
3. Windows development does not receive Linux resource limits or namespace
   isolation; its memory limit remains supervisor-observed, not kernel-enforced.
4. YARA now runs inside the supervised worker. The API exports a bounded
   snapshot of the active, validated ruleset; the worker verifies every
   source digest and the ruleset manifest before compiling and scanning. The
   API validates each returned Evidence record against the dispatched analysis
   id and sample SHA-256. There is no API-side YARA fallback when the snapshot
   or worker result is missing: the engine reports an explicit error.
5. `RescanStore._rescan_one()` now uses the shared `analysis_executor` and
   `execute_preserving_sample()`. Rescan jobs reserve the same global
   in-flight capacity, still dispatch parsers through the shared WorkerPool,
   and release the capacity through the normal executor wrapper. The retained
   source is not cleaned up, re-retained, or copied into quarantine by the
   rescan path. Shutdown stops the scheduler and drains active rescan jobs
   before stopping the worker pool and database.

Bottom line: Bubblewrap is a bounded parser-worker control, not a complete
sandbox for every sample-processing stage. YARA and the rescan lifecycle remain
explicit follow-up work; do not describe the entire MalGuard analysis pipeline
as isolated.

## 8. Residual issues

| ID | Severity | Status |
| --- | --- | --- |
| C5 — unauthenticated protected API and wildcard credentialed CORS | CRITICAL | **Closed in M5**: protected routes use the centralized deny-by-default authentication policy; CORS uses an explicit origin allow-list and rejects wildcard origins when credentials are enabled; cookie-authenticated state changes require CSRF. Regression coverage: `tests/integration/security/test_authorization.py` and `tests/integration/security/test_cors_and_csrf.py`. |
| C7 — no isolation | CRITICAL | **Mitigated** by process isolation; full sandboxing remains open, see §7 |
| Worker runs with service-account privileges | HIGH | **Open**, out of M4 scope |
| Windows memory ceiling is sampled, not enforced | MEDIUM | **Accepted**, documented §3.3 |
| PE `machine`/`subsystem` feature-hash deviation | HIGH | **Open**, M3b (needs labelled data) |
| PE predictive performance unmeasured | HIGH | **Open**, M3b |
