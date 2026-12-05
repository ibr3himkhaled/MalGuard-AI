# Execution Isolation and Resource Limits

Status: Linux production OS namespace containment implemented; native Windows
development retains a supervised worker-process boundary only.

## 1. Scope

The API never parses an uploaded sample in the request-handling process. A
bounded WorkerPool starts a dedicated Python worker process, supervises the
process tree, and persists the outcome in the API process. On Linux production
deployments, Bubblewrap adds mount, user, PID, IPC and network namespaces.
This is meaningful OS-level containment, but it is not a VM or a claim that
arbitrary untrusted samples are safe to expose publicly.

## 2. Isolation boundary

| Boundary | Linux production Compose | Native Windows development |
| --- | --- | --- |
| API ↔ parser | Separate worker process | Separate worker process |
| Worker filesystem | Root view read-only; /srv/data hidden; upload and retention samples mounted read-only; private /tmp | Same service-user filesystem permissions |
| Worker network | Network namespace with no external network | No OS-level egress restriction |
| Worker process visibility | Separate PID namespace | Host process namespace |
| Worker privileges | User namespace, all capabilities dropped, no-new-privileges in container | Service-user privileges |
| Worker writable paths | Private /tmp only | Any path allowed to the service account |

The Linux worker does not inherit the API's signing or secrets-encryption keys.
The .env file is hidden from the worker namespace. The database, users,
sessions, API tokens and reports under /srv/data are hidden. The original
sample is exposed read-only at a dedicated mount path.

Production Linux startup fails closed if
MALGUARD_WORKER_OS_SANDBOX_ENABLED is false, Bubblewrap is missing, or the
namespace preflight fails. The Docker Compose profile enables the setting.

## 3. Resource limits

### 3.1 Concurrency and queue depth

- max_concurrent_analyses = 2 worker processes by default.
- max_queued_analyses = 8 waiting jobs by default.
- Beyond capacity the API answers 429 and deletes the staged upload.

### 3.2 Timeouts

analysis_timeout_seconds = 300 is enforced by the supervisor. On expiry the
worker process tree is terminated (terminate, grace period, then kill).

### 3.3 Memory

max_worker_memory_mb = 2048 is monitored by the supervisor against RSS of the
worker process tree every 250 ms. On Linux, the worker also sets RLIMIT_AS
before parsing to its startup virtual-memory baseline plus the configured
allowance. This is a kernel-enforced address-space ceiling, not a strict 2 GB
total RSS/VM cap. The container memory cgroup is an additional outer limit.

### 3.4 CPU time and core dumps

On Linux, workers also receive an RLIMIT_CPU ceiling equal to the configured
analysis timeout in cumulative CPU seconds, with a one-second hard-limit grace.
The existing supervisor wall-clock deadline is still enforced independently.
RLIMIT_CORE is set to zero so a parser crash cannot leave a core dump containing
sample fragments or process memory. These are per-process resource ceilings,
not per-worker CPU scheduling shares.

Windows does not provide the POSIX RLIMIT_AS control used here. On native
Windows the pool retains the RSS sampling and process-tree termination only;
a worker can transiently exceed the configured RSS ceiling between samples.

### 3.5 Container limits

The production Compose profile is read-only, drops Linux capabilities, enables
no-new-privileges, caps PIDs, and provides a bounded noexec/nosuid /tmp. It uses
a custom AppArmor profile in enforce mode and a Moby-derived seccomp allowlist
with only the additional namespace/mount syscalls Bubblewrap requires.
Docker's system-path masks are relaxed only so Bubblewrap can mount a private
procfs; AppArmor continues to deny writes to /proc/sys, /sys, and kernel
security interfaces. Install the host profile with
`bash docker/install-sandbox-profiles.sh` before starting Compose. The container
itself has CPU and memory limits. These are aggregate limits, not independent
cgroups per analysis.

## 4. Safe file handling

- The original filename is metadata only; paths come from server-controlled
  storage directories.
- Upload size is enforced while streaming the request body.
- Upload files are removed on terminal paths unless an explicit retention or
  quarantine policy keeps a copy.
- Uploads are never executed by the analyzer pipeline.

## 5. Archive inspection budgets

| Budget | Setting | Default |
| --- | --- | --- |
| Entry count | max_archive_entries | 1,000 |
| Total uncompressed bytes | max_total_extracted_mb | 512 MB |
| Wall-clock | archive_time_budget_seconds | 15 s |
| Inspection depth | max_archive_depth | 5 |
| Compression ratio | max_decompression_ratio | 20:1 |

When a budget is spent, the scan stops, marks limits_truncated, and records a
reason. Counts describe inspected members, not extrapolated totals. Archive
member paths are checked before being trusted; nested archives are counted
but not recursively extracted by the deep scan.

7z parser construction can materialize archive header metadata before the
application-level entry budget is evaluated. Linux production limits the
worker address space and the whole container memory, then kills the worker if
it crosses supervision limits. This bounds the impact but is not equivalent to
a parser that incrementally validates the 7z header before materialization.
Native Windows development has only the softer RSS monitoring control.

## 6. Residual limitations

1. Bubblewrap is not a virtual machine and does not protect against kernel
   vulnerabilities. The custom seccomp profile permits namespace/mount
   syscalls needed for the nested user namespace; kernel capability checks still
   prevent those calls from gaining host-namespace privileges.
2. The Linux worker can read application code, installed libraries, datasets
   and model artifacts from the read-only root filesystem; only the mutable
   application data volume and secrets file are hidden.
3. There is no per-worker CPU or disk-I/O cgroup. Container-wide limits and
   per-analysis deadlines are the outer bounds.
4. Native Windows and non-Linux development runs do not have the Bubblewrap
   network/filesystem/PID namespaces. They must not be used as publicly exposed
   services for unrestricted hostile samples.
5. 7z header parsing remains parser-dependent; an incremental preflight and
   parser-specific fuzzing remain desirable additional controls.

Do not interpret process separation or a successful static-analysis verdict as
a guarantee that an arbitrary sample is safe. MalGuard is a static triage
service, not a dynamic malware sandbox or a production-validated detector.