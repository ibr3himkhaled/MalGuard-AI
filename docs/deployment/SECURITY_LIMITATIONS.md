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

## 1. Analysis workers use process and Linux namespace isolation, with a host gate

**Status: namespace implementation added; production host integration remains
unverified and must be checked before deployment.**

MalGuard parses untrusted PE, APK, PDF, archive and script files in supervised
worker processes. Linux production additionally requires Bubblewrap and
launches each worker in separate user, network, IPC and PID namespaces. The
worker sees a read-only filesystem view, a private `/tmp`, and a private
tmpfs over the API data directory. Exactly one SHA-256-verified copy of the
current sample is bind-mounted read-only; the shared uploads and retention
trees are never mounted. Dataset, model and experimental model paths are
mounted read-only. The worker receives no API/database credentials. Each
sandboxed worker process handles one analysis only, is terminated after the
result, and has its private staging directory removed.

All file-touching sample analysis runs in the isolated worker: primary analyzer
parsing, secondary format features, fingerprints, YARA using a bounded
API-exported ruleset snapshot, IOC/capa extraction, deobfuscation, and APK/script
inference. The API consumes serialized worker outputs and returns explicit
unavailable/error states rather than reparsing the original sample when an
output is missing.

The outer Docker service drops all capabilities, sets
`no-new-privileges`, retains a read-only root filesystem and PID/tmpfs limits,
and uses a dedicated AppArmor profile plus a deny-by-default seccomp policy.
The outer seccomp policy permits Bubblewrap's setup syscalls; after namespace
creation, the worker stacks a stricter filter that blocks network sockets,
mount/namespace changes, namespace-creating `clone` flags, process inspection,
kernel instrumentation and host-administration syscalls.
The AppArmor profile must be installed on the host with
`docker/install-sandbox-profiles.sh` (AppArmor ABI 4.0 required). The worker
pool performs a Bubblewrap preflight before accepting analysis jobs and fails
closed when namespaces cannot be created.

**Important verification limitation:** GitHub-hosted Docker CI currently
rejects the nested unprivileged user namespace with
`bwrap: No permissions to create new namespace`. Therefore the integration
boundary has not been proven on that runner or on a customer's host merely by
passing unit tests. Follow `docs/deployment/WORKER_SANDBOX.md` on the actual
Linux Docker host and do not call the sandbox operational until every host
preflight and sample-analysis check passes.

This is not a VM or micro-VM. The worker still shares the host kernel and
container runtime; a kernel or runtime escape is outside this boundary.
Windows development keeps process-tree RSS and wall-clock supervision but does
not receive the Linux namespaces, Linux RLIMIT controls or seccomp policy.

**YARA execution boundary:** YARA now runs inside the supervised worker.
The API exports a bounded snapshot of active validated rule sources, metadata
and the ruleset manifest digest. The worker verifies source digests and the
manifest before scanning; returned evidence is checked against the analysis id
and sample SHA-256 before it enters the API evidence store. A missing or
malformed snapshot is an explicit YARA error, never a clean result. The worker
does not receive database credentials and does not open the database.

**Rescan lifecycle:** `RescanStore._rescan_one()` now uses the shared
`analysis_executor.execute_preserving_sample()` entry point. Rescans reserve
the same in-flight capacity as normal analyses and retain the original
retained-sample file: the wrapper skips upload cleanup, managed-retention copy,
and quarantine-copy side effects for a rescan. Shutdown stops the scheduler
and waits for active rescan jobs before the shared WorkerPool and database are
closed.

Never weaken the deployment with `--privileged`, host `CAP_SYS_ADMIN`,
`seccomp=unconfined` or `apparmor=unconfined` to make Bubblewrap start. If
the host cannot provide the required namespace support, keep the service
offline or move analysis to a supported isolated Linux host.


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

The pinned `thrember==0.1.0` wheel also uses the pre-0.9 Signify
Authenticode names. The lockfile currently pins `signify==0.9.3`, whose API
uses `AuthenticodeFile.from_stream()` and `iter_embedded_signatures()`.
The Docker build applies `patches/patch_thrember_signify_api.py` to the
installed package, checks that the expected source shape is present, and
verifies the versioned patch marker. It changes only the import, constructor
and iterator names; it does not alter certificate trust configuration or
verification policy. The corresponding unit test exercises the transformation.

**This is a supply-chain deviation and should be reported as one.** A scanner
comparing the image against `requirements.lock.txt` will report a mismatch for
the locally patched files.

---

## 4. Dependency integrity is version-pinned, not hash-verified

requirements.lock.txt pins exact versions but does not contain per-distribution
hashes. Pip --require-hashes therefore cannot be used with the current lock.
Version reproducibility is not artifact integrity verification.

The thrember wheel has a separately recorded SHA-256 digest that is checked
by the Docker build. The runtime Python lock and the separate pinned build toolchain are checked
by pip-audit in the CI quality gate (the local thrember wheel is excluded from
PyPI advisory lookup). Production npm dependencies are checked with
npm audit at the high-severity threshold. A finding makes the quality gate
fail and must be fixed or explicitly assessed before merge. Dependabot also
opens weekly update PRs for pip, npm and GitHub Actions.

The built container image is scanned with Trivy for HIGH and CRITICAL
vulnerabilities (unfixed findings are ignored). A fixable finding fails the
image job. The JSON report and a CycloneDX SBOM are uploaded as a 30-day CI
artifact. Python and npm dependency advisories at HIGH/CRITICAL remain blocking.

Hash-complete lock generation remains outstanding. The current lock therefore
does not provide pip's artifact-hash verification for all distributions.
Container build reproducibility is separately controlled by the pinned base
image digest and Docker dependency installation; that does not substitute
for package hashes.


---

## 5. Reverse proxy trust is restricted to configured addresses

The Uvicorn entrypoint enables proxy headers but no longer trusts every
sender. Its forwarded_allow_ips value is MALGUARD_TRUSTED_PROXIES when
configured, or loopback only by default. Settings reject hostnames, wildcards, and unbounded `/0` networks in all
environments; only numeric IP addresses and CIDR networks are accepted. Docker Compose passes the explicit setting through.

Operators must list only the IP addresses of the reverse proxies that
terminate TLS and overwrite forwarding headers. Do not publish the app port
directly while allowing an untrusted source to reach a trusted-proxy address.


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

These are the values in the current `config/settings.py` defaults. Deployments
may override them through environment variables; review the effective runtime
configuration rather than assuming these defaults are the deployed values.

The 7z parser is pinned to `py7zr>=1.1.4`, with the current lockfile
selecting `py7zr==1.1.4` to include upstream malformed-header resource-exhaustion
fixes.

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

## 9. Model artifact digests are checked against co-located sidecars

Before deserialization, `ModelRegistry.load()` reads the exact model bytes and
verifies their SHA-256 digest against `provenance.artifact_sha256` in the model
sidecar. Missing, malformed or mismatched digests fail closed; an artifact changed
without a matching sidecar update is not passed to `joblib.load()`.

The sidecar is stored beside the model, however, and is not independently signed
or anchored to a separate trusted manifest. An attacker who can replace both the
artifact and its sidecar can write a matching digest and substitute a model. The
Compose file mounts the model directory read-only to the container, which stops
the service from rewriting its scoring artifacts, but does not prevent a host-side
replacement before startup. An independently signed or image-pinned model
manifest remains an outstanding supply-chain control.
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

## 13. Notification secrets and outbound webhook boundaries

SMTP passwords are stored as authenticated Fernet ciphertext with an enc:v1
prefix. The Fernet key is derived with HKDF-SHA256 from MALGUARD_SECRET_KEY.
Secrets are decrypted only for delivery and are never returned by the
configuration API. Older unprefixed plaintext rows are migrated to ciphertext during startup
when a stable key is available. If the key is ephemeral, migration is deferred
and email delivery fails closed until an operator configures a stable key and
re-saves or migrates the credential. Operators should rotate any SMTP password
that may have been exposed in old backups.

Keep MALGUARD_SECRET_KEY stable while encrypted notification values exist.
Before rotating it, decrypt and re-encrypt those values under a controlled
migration using the old and new keys. Changing it without migration makes
stored values unreadable.

Webhook delivery resolves a host once, rejects non-global addresses, connects
to the validated numeric IP directly, and retains the original hostname for
TLS certificate validation, SNI and the HTTP Host header. Redirects are not
followed, response headers are capped, response bodies are limited to 64 KiB,
and signatures use HMAC-SHA256.

CSV feedback exports prefix formula-like text cells so spreadsheet software
does not interpret analyst-controlled strings as formulas. JSONL exports are
not altered.

## 14. YARA ruleset rollback

The rollback endpoint currently responds with HTTP 501 and performs no state
change. The previous implementation returned the current ruleset and recorded
a false rollback audit event; that misleading success path has been removed.
True historical rollback remains unimplemented until immutable, restorable
ruleset manifests are persisted.

## Related documents

- `docs/deployment/DATABASE_OPERATIONS.md`
- `docs/deployment/DOCKER_DEPLOYMENT.md`
- `docs/deployment/ENVIRONMENT_CONFIGURATION.md`
- `docs/quality/ACCESSIBILITY_AUDIT.md`
- `docs/audit/RECOVERY_ROADMAP.md`
