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

## 1. Analysis runs in-process. There is no OS-level sandbox

**Status: architectural, unresolved.**

MalGuard parses untrusted files — PE, APK, PDF, archives, scripts — using
third-party parsers. Those parsers are the attack surface: a malformed file that
crashes or subverts a parser executes code with the privileges of the process
that opened it.

The worker pool (`malguard/execution/pool.py`) isolates *analysis* from the API
process. It provides:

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

**What it does not provide:** no seccomp filter, no chroot, no namespace
isolation, no capability dropping, no read-only filesystem, no network
namespace. The worker process runs as the same UID (`10001` in the image) with
the same filesystem access as the rest of the application, and it can reach the
network.

An exploit in a parser is therefore a compromise of the MalGuard container. The
correct containment for that is to run the container with limits appropriate to
the risk — the Compose file caps CPU and memory — and, if the threat model calls
for it, a separate host or VM. That containment is the operator's responsibility,
not something this project implements.

### Resource limits are application-enforced, not kernel-enforced

The memory ceiling above is polled by a supervisor thread using `psutil`. A worker
that allocates faster than the poll interval can exceed it transiently. The
Compose `deploy.resources.limits` (`cpus`, `memory`) are the only real limits,
and they apply to the whole container, not per analysis.

---

## 2. Quarantine is not enforced (SEC-20)

**Status: unresolved policy gap. No trigger policy is implemented.**

`malguard/security/quarantine.py` defines a `QuarantineManager` that can hash a
file, copy it into the quarantine directory, and delete the original. **Nothing
imports or calls it.** Verified by search: `quarantine_manager` and
`quarantine_file` have no references outside their own module.

The consequence, stated plainly: **a file classified as malicious is not
quarantined, and is not removed from the upload area.** Verdicts are recorded;
containment of the sample itself does not happen.

Two further problems in the module, recorded because the module will be wired up
at some point and these should not be carried forward unexamined:

- `quarantine_file()` **deletes the original** after copying. Without an
  explicit retention policy that is destructive: the uploaded evidence
  disappears, and analysis history references a file that no longer exists.
- `get_quarantine_path()` and `is_quarantined()` take a bare filename and join it
  to the quarantine directory with no containment check. That is a path
  traversal primitive if either is ever reachable from a request. They are not
  currently exposed by any route, which is the only reason this is a note rather
  than a vulnerability.
- `quarantine_manager = QuarantineManager()` at module scope creates the
  directory as an import side effect.

**Decision required, not taken here.** A trigger policy is a product decision
with real consequences in both directions:

| Option | Consequence |
| --- | --- |
| Quarantine every `malicious` verdict | Samples that are false positives are moved away and their originals deleted, destroying evidence an analyst needed. |
| Quarantine nothing (today) | Uploaded samples persist in the upload area for their retention period, including known-bad files. |
| Quarantine a copy, retain the original | No evidence loss; the upload area still accumulates known-bad files. |
| Quarantine on verdict **and** notify an external sink | Solves retention, but adds an integration and a new outbound-connection surface. |
| Time-box quarantine with automatic release | Needs a reaper job and a retention policy to be meaningful. |

No option was selected in M11. Choosing one without the retention and false-
positive requirements is the kind of decision that produces a worse system than
the current explicit gap.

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

## 4. Dependency integrity is version-pinned, not hash-verified (Windows lock)

**Status: known gap in the Windows development environment.**

`requirements.lock.txt` pins exact versions but contains **no `--hash` options**,
so pip's `--require-hashes` mode is unavailable and artefact integrity is not
verified. Version reproducibility is guaranteed; artefact identity is not.

This is why `thrember`'s digest is recorded as a comment and checked by
`scripts/ml/audit_lockfile.py` rather than as a pip `--hash`: a single `--hash`
anywhere in a file switches pip into `--require-hashes` mode for the whole file,
which then rejects every unhashed pin beside it.

M11 also found that this lock was a `pip list` dump of a working environment, so
it recorded dependencies the code imports but `pyproject.toml` never declared
(`pandas`, `psutil`, `numpy`, `joblib`). Those are now declared. The lock is
Windows x64 specific and is **not** used by the container.

Reproducibility claims are therefore limited to:

- **Claimed:** the container is reproducible — pinned base image by digest, and
  a deterministic dependency set built by the Dockerfile.
- **Not claimed:** native Linux dependency resolution outside the container, and
  hash-verified artefact integrity for the Windows development environment.

---

## 5. Reverse proxy trust is permissive by configuration

The entrypoint starts Uvicorn with `proxy_headers=True` and
`forwarded_allow_ips="*"`, so client IP and scheme are taken from
`X-Forwarded-For` / `X-Forwarded-Proto`.

This is correct when the service genuinely sits behind a proxy that overwrites
those headers. If it is exposed directly, **any client can set its own apparent
IP address**, which defeats per-IP rate limiting and makes audit logs record an
address the caller chose. Terminate TLS at a proxy that overwrites the forwarded
headers, and do not publish the container port directly.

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

These are the current `config/settings.py` defaults; deployments can override
them through environment variables. Verify effective runtime settings rather
than assuming these defaults are the deployed values.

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

## Related documents

- `docs/deployment/DATABASE_OPERATIONS.md`
- `docs/deployment/DOCKER_DEPLOYMENT.md`
- `docs/deployment/ENVIRONMENT_CONFIGURATION.md`
- `docs/quality/ACCESSIBILITY_AUDIT.md`
- `docs/audit/RECOVERY_ROADMAP.md`
