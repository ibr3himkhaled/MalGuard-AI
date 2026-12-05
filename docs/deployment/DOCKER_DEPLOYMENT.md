# Docker Deployment

This is the production deployment shape, documented against the actual
implementation. What is claimed is what was verified during M11. What is not
claimed is left unstated.

---

## 1. Base image

- Multi-stage: `python:3.12-slim-bookworm` pinned **by digest** in both stages
  (see `Dockerfile`, ARG `PYTHON_BASE`). The tag moves with time; the digest
  does not.
- Build stage installs compiler toolchain (`build-essential`, `git`, `libmagic1`)
  so `lief`, `androguard`, `xgboost`, `lightgbm` can build from source if needed.
- Runtime stage installs only the required native libraries:
  `libmagic1`, `libssl3`, `libgomp1`, `bubblewrap`, `libstdc++6`, `libgcc-s1`, `curl`.

### Thrember wheel integrity

- Vendored at `artifacts/m9_2/thrember_dist/thrember-0.1.0-py3-none-any.whl`
- Verified SHA-256: `412109e22110a1a5dbf8aeee5f667dc2a2cb3b1326307f3709321609dcaf3265`
- Source revision: `0ef753e81d98bf209f71b03cd331dfc190b5b54d`
- License: Apache-2.0 (LICENSE in the wheel; `artifacts/m9_2/thrember_dist/LICENSE.thrember` preserved)

The digest is checked by `scripts/ml/audit_lockfile.py` and asserted during image
verification. The `oscrypto` OpenSSL 3 compatibility patch is applied after
installation (`patches/oscrypto_openssl3_version.py`) and is self-verifying
(`--check`).

---

## 2. Image contents and build hygiene

- Application source lives under `/srv/app`: `malguard/`, `config/`, `alembic.ini`,
  `pyproject.toml`.
- `PYTHONPATH=/srv/app`, `WORKDIR /srv/app`.
- Virtualenv at `/opt/venv` with path enabled; the entrypoint runs `python -m malguard.api.server_entry`.
- No `tests/`, no `.env`, no production database (`*.db`), no models/datasets
  baked in. `/root` is empty and locked. Verified via container inspection and
  in CI.
- Writable state paths: `/srv/data`, `/srv/models`, `/srv/datasets`, created with
  correct ownership for UID `10001`.
- User: `malguard:malguard`, UID/GID `10001` (non-root). This is enforced in
  runtime and asserted in CI.

No data is copied into the image. Volumes are mounted at runtime.

---

## 3. ENTRYPOINT

`ENTRYPOINT ["python", "-m", "malguard.api.server_entry"]`

Behaviour:

- Forces `MALGUARD_MIGRATE_ON_STARTUP = False` regardless of environment, and
  logs `(forced off)`. This override is asserted by tests.
- Prints resolved database target and full `resolve_database()` description
  before importing the app, so a wrong target is visible in the first log
  lines.
- If `MALGUARD_SECRET_KEY` is missing or a placeholder in production, the
  settings validator raises; in development it generates a random per-process
  key and logs the trade-off. The production Compose service also requires the
  independent MALGUARD_SECRETS_ENCRYPTION_KEY for stored SMTP/webhook secrets.
- First-run HTTP signup is explicitly disabled in production; Settings refuses
  production startup if MALGUARD_ENABLE_FIRST_RUN_SETUP=true.
- `--check-only` resolves and prints the target without starting Uvicorn (useful
  in CI and diagnostics).
- Starts Uvicorn with:

  - Proxy headers are trusted only from IPs explicitly listed in
    MALGUARD_TRUSTED_PROXIES; with an empty list Uvicorn ignores forwarded headers.
  - `timeout_graceful_shutdown=60` (exceeds application's 30 s drain)
  - `workers=1` (SQLite + bounded thread pool; extra workers would contend)
  - `access_log=True`

---

## 4. Compose

File: `docker-compose.yml`

### malguard service
- Uses named volumes: `malguard-data`, `malguard-reports`, `malguard-datasets`
- Models mounted read-only: `${MALGUARD_MODEL_HOST_DIR:-./models}:/srv/models:ro`
- `stop_grace_period: 60s`, `init: true` (Python receives SIGTERM directly)
- Healthcheck: `curl -fsS http://127.0.0.1:8000/api/v1/health/live` (unauthenticated liveness)
- Binds only to loopback by default (`127.0.0.1`), configurable via
  `MALGUARD_BIND` / `MALGUARD_PORT`
- Environment: MALGUARD_SECRET_KEY and MALGUARD_SECRETS_ENCRYPTION_KEY are
  required. First-run HTTP setup is disabled and the OS sandbox is mandatory on
  Linux production. No admin credentials are stored in the service environment.

Required secret:

```env
MALGUARD_SECRET_KEY=<at least 32 random characters>
MALGUARD_SECRETS_ENCRYPTION_KEY=<Fernet key, generated separately>
```

Generate the session key with `python -c "import secrets; print(secrets.token_urlsafe(48))"` and the encryption key with `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`. Back up the encryption key separately from the database.

The service never runs migrations at startup. Schema changes use the `migrate`
tools service (below).

### admin service (profile `tools`)
`docker compose run --rm admin --username you --role admin`

- One-shot, `restart: "no"`, never automatic.
- Creates the first user non-interactively via stdin.
- Refuses to create a second admin without `--force` (by design).
- Reads/writes `malguard-data` volume (same store as the service).
- Requires both MALGUARD_SECRET_KEY and MALGUARD_SECRETS_ENCRYPTION_KEY.

### migrate service (profile `tools`)
`docker compose run --rm migrate --show`
`docker compose run --rm migrate --upgrade --expect-path /srv/data/malguard.db`

- Default command `--show` (read-only). Never automatic.
- To upgrade against a volume, both `MALGUARD_REQUIRE_DISPOSABLE_DB=true` and
  `MALGUARD_REQUIRE_DISPOSABLE_STORES=true` are set in the service definition as
  a second signal. Production still needs `MALGUARD_ALLOW_PRODUCTION_DB=1` and
  `--allow-production` if you are pointing at the protected path.
- No dependency on `malguard` service.

Volumes: `malguard-data`, `malguard-reports`, `malguard-datasets`.

---

## 5. Build

Local:

```bash
docker build -t malguard:0.11.0 -f Dockerfile .
```

CI mirrors this and verifies:
- oscrypto patch (`--check`)
- no data/secrets/tests baked in, `/root` empty
- runs unprivileged (UID != 0)
- feature extraction produces a full vector for a real PE

---

## 6. Startup, health, and shutdown

### Startup
- On first start against an empty data volume, the schema is **created** and
  **stamped at head** `f1a7c93be204`. No migration is applied to existing data.
- On start against an existing populated database at an older revision (with
  `migrate_on_startup=false`) the container logs that it is serving a stale schema
  intentionally and does **not** upgrade it.

### Health
- Public liveness: `GET /api/v1/health/live` → `{"status":"alive"}`, HTTP 200
- Detailed health: `GET /api/v1/health` → requires an authenticated session
  (HTTP 401 without one). Authenticated response includes `database.schema_revision`,
  `database.schema_current`, storage, history and model checks. **No** filesystem
  paths and **no** database DSNs are disclosed.

### Shutdown
- `stop_grace_period: 60s` > application drain 30 s.
- Uvicorn receives SIGTERM; application lifespan runs `shutdown` handler.
- Verified logs: `Shutting down` → worker pool stopped → `database connections released`
  → `Application shutdown complete`. Exit code 143 alone is not treated as
  "clean" by itself.

---

## 7. Network and exposure

- Default bind is `127.0.0.1:8000` (loopback only).
- Before first startup on a Linux Docker host, install the nested Bubblewrap policies:
  `sudo apt-get install -y apparmor apparmor-utils`, then
  `bash docker/install-sandbox-profiles.sh`. Compose requires the named
  AppArmor profile and the repository's custom seccomp profile; it does not
  fall back to an unconfined container.
- Forwarded headers are ignored unless the actual proxy IP is explicitly listed
  in MALGUARD_TRUSTED_PROXIES. The proxy must overwrite incoming forwarding headers.
- CORS defaults to empty set (same-origin only). Configure deliberately via
  `MALGUARD_CORS_ALLOWED_ORIGINS`.

---

## 8. Resource limits

Container-level limits (Compose `deploy.resources.limits`):

| Setting | Default | Env var |
| --- | --- | --- |
| CPU | 4.0 | `MALGUARD_CPUS` |
| Memory | 4g | `MALGUARD_MEMORY` |

Application-level (enforced by pool):

| Limit | Default | Env var |
| --- | --- | --- |
| Max concurrent analyses | 2 | `MALGUARD_MAX_CONCURRENT_ANALYSES` |
| Max queued | 8 | `MALGUARD_MAX_QUEUED_ANALYSES` |
| Worker timeout | 300 s | `MALGUARD_ANALYSIS_TIMEOUT_SECONDS` |
| Worker memory | 2048 MB | `MALGUARD_MAX_WORKER_MEMORY_MB` |

Linux production uses Bubblewrap namespace isolation and an address-space limit
for each worker in addition to RSS polling and container cgroups. Windows native
development remains process-supervised but does not have Bubblewrap. See
SECURITY_LIMITATIONS.md for the exact boundary and residual risks.

---

## 9. Reproducibility claims

**Claimed (Docker/container):**

- Base image pinned by digest
- Dependencies installed from the pinned Windows-annotated lock (`requirements.lock.txt`)
  with the pinned toolchain
- Thrember wheel integrity verified
- Image build is deterministic enough for the assertions above; the oscrypto
  patch is explicit and regression-tested

**Not claimed (native Linux outside container):** a separate hashed Linux lockfile
exists or is required for M11. The deployment target for runtime is the
container.

---

## 10. Related documents

- `docs/deployment/DATABASE_OPERATIONS.md`
- `docs/deployment/SECURITY_LIMITATIONS.md`
- `docs/deployment/ENVIRONMENT_CONFIGURATION.md`
- `docs/quality/CI_AND_TESTING.md`
