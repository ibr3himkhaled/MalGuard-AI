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

## 1. Analysis runs in worker processes, but there is no per-worker OS sandbox

**Status: partially isolated; per-worker sandbox remains unresolved.**

MalGuard parses untrusted files — PE, APK, PDF, archives, scripts — using
third-party parsers. Those parsers are the attack surface: a malformed file that
crashes or subverts a parser executes code with the privileges of the process
that opened it.

The worker pool (`malguard/execution/pool.py`) isolates *analysis* from the API
process in a dedicated subprocess. It provides:

- a dedicated OS process per analysis, so a parser crash kills one worker and not
  the service;
- a wall-clock deadline per analysis (`MALGUARD_ANALYSIS_TIMEOUT_SECONDS`, 300s
  by default);
- an RSS-based memory ceiling (`MALGUARD_MAX_WORKER_MEMORY_MB`, 2048 MB) checked
  by a supervisor thread;
- process-tree termination via `psutil`, so a worker that has spawned children
  takes them with it;
- a bounded pool (`MALGUARD_MAX_CONCURRENT_ANALYSES`, default 2) with a queue
  limit (`MALGUARD_MAX_QUEUED_ANALYSES`, default 8).

**What it does not provide:** the worker does not have a separate UID,
seccomp profile, chroot, mount/network namespace, or per-job filesystem view.
It inherits the service container's identity and network. The Compose service
now drops all Linux capabilities, enables `no-new-privileges`, uses a read-only
container root with an explicit temporary filesystem, and applies a process
count limit. Those controls reduce container-wide privilege but do **not** make
a compromised worker unable to access the writable data volumes or network.

An exploit in a parser can therefore compromise the MalGuard container and
the data/network resources available to its service identity. For untrusted
multi-tenant deployments, put the service in a dedicated host/VM or move parser
execution to a separately authenticated worker service with a read-only sample
handoff, no network route, per-job scratch storage and kernel-enforced CPU,
memory, PID and filesystem limits. That per-worker isolation is not yet
implemented by this project.

### Secrets at rest and key rotation

SMTP credentials in `notification_config_secrets` are encrypted with
authenticated Fernet encryption before persistence. Existing plaintext rows
are migrated in place during application startup before notification delivery
is started. Set `MALGUARD_NOTIFICATION_ENCRYPTION_KEY` to a separate random
value of at least 32 characters in production and back it up independently
from the database. When this dedicated key is configured, rotating
`MALGUARD_SECRET_KEY` does not affect stored notification credentials. If the
dedicated key is omitted, the session key is used as a compatibility fallback;
rotating that fallback key requires re-entering the SMTP credential. Rotating
the dedicated encryption key also requires re-entering credentials. A database
backup without its matching encryption key cannot recover these credentials.

### Resource limits are application-enforced, not kernel-enforced

The memory ceiling above is polled by a supervisor thread using `psutil`. A worker
that allocates faster than the poll interval can exceed it transiently. The
Compose `deploy.resources.limits` (`cpus`, `memory`) are kernel-enforced at
container scope, not per analysis; `pids_limit` also applies to the whole
container. The supervisor's per-worker RSS ceiling remains an application
control, not a hard per-process memory limit.

---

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

## 4. Dependency integrity is version-pinned, not hash-verified

**Status: known supply-chain gap affecting the shared requirements lock.**

`requirements.lock.txt` pins exact versions but contains **no `--hash` options**,
so pip's `--require-hashes` mode is unavailable and artefact integrity is not
verified. Version reproducibility is guaranteed; artefact identity is not.

This is why `thrember`'s digest is recorded as a comment and checked by
`scripts/ml/audit_lockfile.py` rather than as a pip `--hash`: a single `--hash`
anywhere in a file switches pip into `--require-hashes` mode for the whole file,
which then rejects every unhashed pin beside it.

M11 also found that this lock originated as a `pip list` dump of a Windows x64
working environment, so it recorded dependencies the code imports but
`pyproject.toml` never declared (`pandas`, `psutil`, `numpy`, `joblib`).
Those are now declared. **The Dockerfile and CI do consume this same lock**;
there is not currently a separately resolved Linux lockfile. The shared pins
are installable in the supported Linux image today, but this history is a reason
to generate and review platform-aware locks rather than assume a Windows
environment snapshot is a complete multi-platform lock.

Reproducibility claims are therefore limited to:

- **Claimed:** the container base image is pinned by digest and the Docker build
  uses the repository's exact dependency version pins.
- **Not claimed:** hash-verified artifact identity, or equivalent platform
  resolution for arbitrary native Windows/Linux installations.

---

## 5. Reverse proxy trust is explicit and allow-listed

Uvicorn still supports `X-Forwarded-For` and `X-Forwarded-Proto`, but it now
trusts them only when the TCP peer matches `MALGUARD_TRUSTED_PROXIES`.
The setting accepts comma-separated IP addresses or CIDR networks; hostnames
and `*` are rejected. When it is empty, only loopback proxies are trusted.
Docker Compose passes this variable through without a permissive default.

A reverse proxy must overwrite forwarded headers rather than append untrusted
client-supplied values, and operators must configure the proxy's exact source
IP/CIDR. Do not publish the container port directly to untrusted networks.

---

## 6. Dependency and source-code scanning

The CI pipeline audits the pinned Python requirements with `pip-audit` and
the frontend lockfile with `npm audit` (high-severity findings fail the job).
It also scans the built container with Trivy and retains both its JSON
vulnerability report and a CycloneDX SBOM as workflow artifacts. The initial
Trivy scan is report-only (`exit-code: 0`) until the first findings are reviewed
and an explicit image-vulnerability gate is established. CodeQL runs the
`security-extended` query suite for Python and JavaScript/TypeScript, and
Dependabot proposes weekly updates for Python, npm, and GitHub Actions
dependencies.

**Remaining limitation:** `requirements.lock.txt` pins package versions but
does not yet carry hashes for every artifact and platform. Vulnerability
scanning detects known advisories; it does not prove that a downloaded package
is authentic or prevent a compromised package index from serving altered bytes.
Do not describe the current requirements file as a fully hash-verified lock.

---

## 7. Application-level upload limits are not a defence against parser bugs

Enforced by the application, not by the kernel:

| Limit | Default | Setting |
| --- | --- | --- |
| Upload size | 200 MB | `MALGUARD_MAX_UPLOAD_SIZE_MB` |
| Archive nesting depth | 5 | `MALGUARD_MAX_ARCHIVE_DEPTH` |
| Archive entry count | 1,000 | `MALGUARD_MAX_ARCHIVE_ENTRIES` |
| Total extracted size | 512 MB | `MALGUARD_MAX_TOTAL_EXTRACTED_MB` |
| Decompression ratio | 20× | `MALGUARD_MAX_DECOMPRESSION_RATIO` |
| Archive time budget | 15 s | `MALGUARD_ARCHIVE_TIME_BUDGET_SECONDS` |

The 7z parser is pinned to `py7zr>=1.1.4` (lockfile: `1.1.4`). This
release includes fixes for crafted-header memory exhaustion, path traversal and
crafted COPY-stream hangs. Keep this minimum in sync with the lockfile and
dependency audit.

These application limits bound the inputs the parsers see. They do not bound
what every parser does with an input it accepts. A file well inside every limit
can still exploit a parser bug — see §1.

---

## 8. The health endpoint discloses schema and model metadata (to authenticated users only)

`GET /api/v1/health` requires a session and returns the schema revision, table
count, active model name and history counts. It deliberately returns **no**
filesystem path and no database DSN; that was a fix in M11, because a health
response is the kind of thing that ends up on a public status page.

`GET /api/v1/health/live` is unauthenticated and returns only
`{"status":"alive"}`. It is the endpoint the Compose healthcheck uses, and it
confirms the process is serving, not that the service is correct.

---

## 9. Accessibility is not verified to WCAG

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

## 10. Model binaries are not integrity-checked at load time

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

## 11. Scope of the isolation flags

`MALGUARD_REQUIRE_DISPOSABLE_DB` and `MALGUARD_REQUIRE_DISPOSABLE_STORES`
(`docs/deployment/DATABASE_OPERATIONS.md` §2) are **in-process assertions about
one resolved path**.

- They do not confine anything.
- A process that does not consult them is unaffected.
- They protect against accidents and against code paths that opt in. They are
  not a security boundary and should not be described as one.

---

## 12. Rate limits are per process

**Status: architectural, unresolved for multi-worker deployments.**

The sliding-window limiter in `malguard/security/middleware.py` lives in the
process that handles the request. With one worker, limits behave as documented.
With multiple workers or replicas, each process keeps its own counters, so the
effective allowance is the per-process limit multiplied by the worker count.
Deployments that need a hard global abuse limit must add a shared limiter (for
example, Redis-backed) or pin the service to a single worker.

---

## 13. YARA ruleset rollback is unavailable until snapshots exist

The rollback endpoint previously returned the current ruleset while recording a
`yara.ruleset_rolled_back` audit event. It now fails closed with HTTP 501 rather
than claiming that a rollback happened. The database currently stores only one
current `yara_rule_sets` row; per-rule source versions are not sufficient to
reconstruct a complete historical active set. A future implementation needs
immutable, digest-verified ruleset manifests, a migration/backfill policy, and
tests proving that rollback restores both rule contents and activation state.

---

## 14. Historical case links and custody ledgers are not fully backfilled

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
