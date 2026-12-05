# Security Limitations

What MalGuard does **not** protect against, stated plainly so that nobody has to
infer it from the absence of a feature.

This document is deliberately specific. A limitations page that says "we do our
best on security" is worse than no page, because it reads as assurance. Each
entry below names the actual mechanism, the actual consequence, and — where one
exists — the workaround.

Nothing here is a roadmap item in disguise. Items marked **Unresolved** have no
mitigation in the code today.

---

## 1. Untrusted parsing and OS containment

**Status: OS-level containment enabled for the Linux production Compose profile; not a VM boundary.**

MalGuard parses untrusted PE, APK, PDF, archive and script samples in dedicated
worker processes. Linux production workers are additionally launched through
Bubblewrap (bwrap) with user, mount, PID, IPC and network namespaces. The worker
receives a read-only view of the application filesystem, a private temporary
directory, and read-only mounts for upload and retained-sample directories. The
broader /srv/data volume (database, users, sessions, API tokens and reports) is
hidden. Linux workers drop capabilities, inherit no production secret keys, and
cannot make network connections.

The production Docker profile enables this mode and refuses to start the
analysis pool if the sandbox binary or namespace preflight is unavailable.
The container also runs read-only, with all capabilities dropped,
no-new-privileges, a PID ceiling, and container-wide CPU/memory limits.

The existing worker supervisor remains active:

- a dedicated OS process per analysis;
- a wall-clock deadline (MALGUARD_ANALYSIS_TIMEOUT_SECONDS, 300s by default);
- RSS monitoring across the process tree (MALGUARD_MAX_WORKER_MEMORY_MB,
  2048 MB by default), sampled every 250 ms;
- process-tree termination through psutil;
- bounded concurrency (2) and queue depth (8) by default.

### Resource and format-specific limits

On Linux, workers also set RLIMIT_AS to their startup virtual-memory baseline
plus the configured worker memory allowance. This is a kernel-enforced
address-space ceiling in addition to supervisor RSS checks and the container
cgroup limit. It is not a hard 2 GB total-process cap: the allowance is added
to memory already reserved by Python and imported native libraries.

7z parsers may materialize archive header metadata before the application's
entry-count and decompression budgets can inspect it. The OS address-space
limit, worker timeout, container memory limit and process kill bound the impact
in the production Linux profile; this does not replace a future incremental 7z
header parser or parser-specific fuzzing.

### Residual boundaries

Bubblewrap is a namespace/container control, not a virtual machine. It does not
protect against kernel vulnerabilities. Production uses a Moby-derived seccomp
allowlist for the small set of namespace/mount syscalls Bubblewrap requires and
a host-loaded AppArmor profile in enforce mode. The container has no host
capabilities and no-new-privileges remains enabled. The application filesystem is visible read-only except for paths hidden
or replaced inside the namespace. There is no separate per-worker CPU scheduling quota or disk I/O cgroup.
Workers do have a Linux RLIMIT_CPU cumulative processor-time ceiling and no
core dumps; container-wide CPU/memory/PID limits and per-job wall-clock deadlines
remain the outer bounds.

Native Windows and non-Linux development runs retain the supervised subprocess
boundary and RSS/deadline controls but do not receive the Bubblewrap
filesystem/network namespace. Do not expose those native development builds to
unrestricted hostile uploads. Linux production startup fails closed if
MALGUARD_WORKER_OS_SANDBOX_ENABLED is not true. Each Docker host must load the
AppArmor profile with docker/install-sandbox-profiles.sh before Compose starts;
the service also fails at container creation if that host policy is absent.

## 2. Quarantine is opt-in and copy-only (SEC-20)

**Status: wired, disabled by default by an explicit retention policy.**

`malguard/security/quarantine.py` defines a `QuarantineManager` that copies a
file into `MALGUARD_QUARANTINE_DIR` under its SHA-256 and returns the stored
path. It does **not** delete the original. The analysis pipeline calls it only
when the verdict is `malicious` and `MALGUARD_QUARANTINE_MALICIOUS=true`, and
the `file_samples.quarantined` flag is set only after the copy succeeds.

The default is off because retaining malware is a storage and retention
decision, not a detection behaviour. It needs disk sizing, access control,
backup exclusion and a deletion policy. What happens either way:

- **Flag off (default):** every upload, benign or malicious, is deleted by
  `cleanup_upload()` when the analysis finishes. The verdict is recorded; the
  sample is not retained.
- **Flag on:** the same cleanup still removes the upload area copy, and one
  copy of a malicious upload remains in the quarantine directory. Benign
  uploads are unaffected.

`get_quarantine_path()`, `is_quarantined()` and `remove_from_quarantine()` reject
any name that is not a bare filename inside the quarantine directory, so none of
them is a path-traversal primitive.

**Not implemented:** automatic expiry of quarantined copies, and an external
sink (MISP/webhook). Both depend on the retention policy above; until one
exists, an operator who enables the flag owns cleanup.

---

## 3. The shipped image does not match the lockfile byte for byte

**Status: deliberate, documented, regression-tested.**

`patches/oscrypto_openssl3_version.py` rewrites the OpenSSL version regex in two
files inside the installed `oscrypto` 1.3.0 package after installation.

Why it exists: `oscrypto` 1.3.0 (January 2021, unmaintained) parses the library
version with a pattern that requires a **single-digit** patch component. Debian
bookworm ships OpenSSL `3.0.22`. The match returns `None` and the library raises
`LibraryNotFoundError`. There is no backend flag, environment variable or
config that avoids it on Linux — `oscrypto/util.py` selects the OpenSSL backend
unconditionally on non-macOS, non-Windows platforms.

**The failure mode is silent and that is the real danger.** `thrember` catches
the loader exception; `extract_raw_features` catches what `thrember` raises and
returns `{}`. Every PE analysis therefore yields an **empty feature vector**
instead of failing. The service stays healthy, models keep returning verdicts,
and the feature extractor is doing nothing.

What the patch does and does not change:

- It widens `\\d\\.\\d\\.\\d` to `\\d+\\.\\d+\\.\\d+`. Only the version-string
  *syntax* accepted is widened.
- It does not change which library is opened, how it is dlopened, or anything
  about certificate validation, signature checking or key handling.
- Only the Linux path is touched. `_mac` and `_win` are unmodified, and the
  Windows development environment takes `_win`, so development and image agree
  on every path the test suite exercises.

Controls: the patch is self-verifying (`--check`, used by the Docker build and
by CI), fails closed if the upstream source shape is not what it expects, and is
idempotent. Feature extraction is separately asserted in CI against a real PE,
because a shape check alone would pass on a reverted patch that nothing
exercised.

**This is a supply-chain deviation and should be reported as one.** A scanner
comparing the image against `requirements.lock.txt` will report a mismatch for
two files.

---

## 4. Dependency integrity and automated security scanning

**Status: dependency/version pinning and automated vulnerability scanning are enabled; PyPI artifact hash-locking remains a residual gap.**

requirements.lock.txt pins exact versions but contains no --hash options, so
native installation from that file does not use pip --require-hashes mode.
The security workflow audits installed Python packages and npm production
dependencies, runs CodeQL, scans the repository/container with Trivy, and
produces a CycloneDX SBOM. GitHub Actions references are pinned to full commit
SHAs.

These scanners detect known advisories and common code/configuration issues;
they do not prove a dependency or artifact is benign. Until a platform-aware,
committed hash lock is produced, artifact identity for PyPI downloads is not
cryptographically pinned by requirements.lock.txt.

---

## 5. Reverse proxy trust

The entrypoint enables Uvicorn proxy-header handling only when
MALGUARD_TRUSTED_PROXIES contains an explicit comma-separated list of proxy IP
addresses. Those exact addresses are passed to Uvicorn forwarded_allow_ips; a
wildcard is rejected by Settings validation. With no proxy configured,
forwarded headers are ignored and the direct peer address is used. The Docker
default binds to loopback.

A reverse proxy must overwrite client-supplied forwarding headers and its
actual source IP must be present in MALGUARD_TRUSTED_PROXIES. Login throttling
also has a second, username-digest bucket, so changing source IP does not reset
the per-account attempt budget.

---

## 6. Application-level upload limits are not a defence against parser bugs

Enforced by the application, not by the kernel:

| Limit | Default | Setting |
| --- | --- | --- |
| Upload size | 200 MB | `MALGUARD_MAX_UPLOAD_SIZE_MB` |
| Archive nesting depth | 5 | `MALGUARD_MAX_ARCHIVE_DEPTH` |
| Archive entry count | 1,000 | `MALGUARD_MAX_ARCHIVE_ENTRIES` |
| Total extracted size | 512 MB | `MALGUARD_MAX_TOTAL_EXTRACTED_MB` |
| Decompression ratio | 20× | `MALGUARD_MAX_DECOMPRESSION_RATIO` |
| Archive time budget | 15 s | `MALGUARD_ARCHIVE_TIME_BUDGET_SECONDS` |

These bound the inputs the parsers see. They do not bound what a parser does with
an input it accepts. A file well inside every limit can still exploit a parser
bug — see §1.

---

## 7. The health endpoint discloses schema and model metadata (to authenticated users only)

`GET /api/v1/health` requires a session and returns the schema revision, table
count, active model name and history counts. It deliberately returns **no**
filesystem path and no database DSN; that was a fix in M11, because a health
response is the kind of thing that ends up on a public status page.

`GET /api/v1/health/live` is unauthenticated and returns only
`{"status":"alive"}`. It is the endpoint the Compose healthcheck uses, and it
confirms the process is serving, not that the service is correct.

---

## 8. Accessibility is not verified to WCAG

**Status: audit only. No conformance claim.**

See `docs/quality/ACCESSIBILITY_AUDIT.md`. The dashboard was reviewed for
keyboard navigation, form labelling, focus behaviour, error messaging, basic
ARIA semantics and contrast, and the automated checks that were run are recorded
there alongside what could not be checked without a real assistive technology
and human judgement.

**MalGuard does not claim WCAG conformance at any level.** Automated tooling
detects roughly a third of WCAG issues; the majority are not machine-detectable.
Any statement of conformance without a manual audit by someone using a screen
reader and a keyboard would be unfounded.

---

## 9. Model binaries are not integrity-checked at load time

Model artefacts are governed by SHA-256 digests recorded in
`datasets/MANIFEST.json` and asserted by
`tests/integration/test_database_isolation.py::PROTECTED_BASELINE`. Those checks
run in the test suite and in the M11 source checkpoint.

At runtime the service loads model files from the models directory **without**
re-verifying a digest against a trusted manifest. An attacker with write access
to that mount can substitute a model. The Compose file mounts it read-only, which
prevents the service rewriting its own scoring artefact, but it does not prevent
substitution before the container starts.

---

## 10. Scope of the isolation flags

`MALGUARD_REQUIRE_DISPOSABLE_DB` and `MALGUARD_REQUIRE_DISPOSABLE_STORES`
(`docs/deployment/DATABASE_OPERATIONS.md` §2) are **in-process assertions about
one resolved path**.

- They do not confine anything.
- A process that does not consult them is unaffected.
- They protect against accidents and against code paths that opt in. They are
  not a security boundary and should not be described as one.

---

## 11. Rate limits are per process

**Status: architectural, unresolved for multi-worker deployments.**

The sliding-window limiter in `malguard/security/middleware.py` lives in the
process that handles the request. With one worker, limits behave as documented.
With multiple workers or replicas, each process keeps its own counters, so the
effective allowance is the per-process limit multiplied by the worker count.
Deployments that need a hard global abuse limit must add a shared limiter (for
example, Redis-backed) or pin the service to a single worker.

---

## 12. Historical case links and custody ledgers are not fully backfilled

**Status: known data-integrity limitation.**

`case_analyses.analysis_id` is not backed by a foreign key, and older rows can
refer to analyses that were deleted before the relationship was introduced.
Adding the constraint requires a destructive batch table rebuild on SQLite, so
this remediation leaves the schema unchanged and reports the gap instead of
silently dropping historical cases.

Custody events are reconstructed from durable analysis rows. Very old cases
with incomplete provenance can therefore produce a short ledger whose chain
check is trivially valid. Treat the ledger as a replay of available evidence,
not as proof of an unbroken physical chain of custody.

---

## Related documents

- `docs/deployment/DATABASE_OPERATIONS.md`
- `docs/deployment/DOCKER_DEPLOYMENT.md`
- `docs/deployment/ENVIRONMENT_CONFIGURATION.md`
- `docs/quality/ACCESSIBILITY_AUDIT.md`
- `docs/audit/RECOVERY_ROADMAP.md`
