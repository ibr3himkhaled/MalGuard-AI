# Environment Configuration

Every environment variable the application reads, and what happens when it is
wrong.

The `MALGUARD_` prefix comes from `env_prefix="MALGUARD_"` on the `Settings`
class in `config/settings.py`. A variable whose name does not match a field is
**silently ignored** — that was the M10.1 failure mode and is the single most
important thing on this page.

---

## Required

| Variable | Default | Notes |
| --- | --- | --- |
| `MALGUARD_SECRET_KEY` | — | **Required in production.** Signs session cookies and CSRF tokens. Must be ≥ 32 characters and not a known placeholder. In production, missing/weak/placeholder → **startup fails** with an actionable error. In development, a random per-process key is generated (sessions die on restart); it is ephemeral and cannot encrypt persistent SMTP credentials. |

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

---

## Notification secrets and bootstrap

SMTP passwords are encrypted at rest using a key derived from
`MALGUARD_SECRET_KEY`. A generated development key is ephemeral and is
refused for persistent SMTP credentials. Configure a stable random key before
saving email notification settings. Legacy plaintext notification secrets are
migrated during startup when a stable key is available; otherwise delivery is
refused until the operator supplies the key and re-saves or migrates the secret.

The HTTP first-run administrator endpoint is disabled by default. Create the
initial administrator with the one-shot CLI bootstrap command.

---

## Database

| Variable | Default | Notes |
| --- | --- | --- |
| `MALGUARD_DATABASE_URL` | *(unset)* | SQLite file URL for the supported deployment path. SQLAlchemy may accept other DSNs, but non-SQLite deployment/migration/restore has not been certified; do not infer support from URL parsing alone. Takes precedence over `MALGUARD_DATA_DIR`. |
| `MALGUARD_DATA_DIR` | *(platform default)* | Directory holding `malguard.db` when `DATABASE_URL` is unset. Defaults to `%LOCALAPPDATA%\MalGuard\database` on Windows and `<repo>/data` elsewhere. Relative values resolve against the repo. |
| `MALGUARD_DATABASE_BUSY_TIMEOUT_MS` | `5000` | SQLite busy timeout. |
| `MALGUARD_DATABASE_SQLITE_WAL` | `true` | Enable WAL. |
| `MALGUARD_MIGRATE_ON_STARTUP` | `true` (forced to `false` by the container entrypoint) | Whether startup migrates a populated database. The entrypoint overrides it. |
| `MALGUARD_ALEMBIC_CONFIG_PATH` | `alembic.ini` | Alembic config used by migrations and drift checks. |

### Isolation (read directly from `os.environ`, **not** Settings fields)

| Variable | Effect |
| --- | --- |
| `MALGUARD_REQUIRE_DISPOSABLE_DB` | Refuse database writes unless provably not production. |
| `MALGUARD_TEST_ALLOW_NON_SQLITE_DB` | Test-process engine guard only: explicitly allow a non-SQLite DSN when it points to a dedicated disposable test database. The guard cannot verify remote database identity; default is refusal. |
| `MALGUARD_REQUIRE_DISPOSABLE_STORES` | Same, for credential/store writes. |
| `MALGUARD_ALLOW_PRODUCTION_DB` | The one signal that re-permits production. Required *in addition to* `--allow-production`. |

See `DATABASE_OPERATIONS.md` §2.

---

## Storage paths

| Variable | Default | Notes |
| --- | --- | --- |
| `MALGUARD_UPLOAD_DIR` | `./uploads` | Upload staging area. |
| `MALGUARD_QUARANTINE_DIR` | `./quarantine` | Quarantine area. |
| `MALGUARD_QUARANTINE_MALICIOUS` | `false` | Copy a `malicious` upload into the quarantine directory before `cleanup_upload` removes the upload-area copy. Opt-in retention policy; see `SECURITY_LIMITATIONS.md` §2. |
| `MALGUARD_MODEL_DIR` | `./models` | Model binaries (mounted read-only in Compose). |
| `MALGUARD_DATASET_DIR` | `./datasets` | Dataset root. |
| `MALGUARD_REPORT_DIR` | `./reports` | Generated reports. |
| `MALGUARD_LOG_FILE` | `./logs/malguard.log` | Application log. |

---

## Upload and analysis limits

| Variable | Default |
| --- | --- |
| `MALGUARD_MAX_UPLOAD_SIZE_MB` | `200` |
| `MALGUARD_MAX_ARCHIVE_DEPTH` | `5` |
| `MALGUARD_MAX_ARCHIVE_ENTRIES` | `1000` |
| `MALGUARD_MAX_APK_ARCHIVE_ENTRIES` | `5000` |
| `MALGUARD_MAX_TOTAL_EXTRACTED_MB` | `512` |
| `MALGUARD_MAX_DECOMPRESSION_RATIO` | `20` |
| `MALGUARD_ARCHIVE_TIME_BUDGET_SECONDS` | `15.0` |

---

## Optional threat engines

YARA, CAPA and MISP are optional evidence sources. Core analysis (file
identification, static analyzers, feature extraction, structural validation,
ML routing, authoritative risk scoring, persistence, API, frontend and reports)
works when they are disabled or unavailable. Coverage is reported in two
separate structures: `core_analysis` (required built-in work) and
`optional_enrichment` (YARA, CAPA, MISP and dependent ATT&CK mapping) with its
own denominator. Disabled, unconfigured, unsupported and not-applicable
engines are excluded from the optional denominator and listed separately;
unavailable engines, missing CAPA rules, timeouts, errors, size/resource-limit
skips and dependency skips stay visible and are never reported as successful
no-findings scans or as core failures.

| Variable | Default | Notes |
| --- | --- | --- |
| `MALGUARD_YARA_ENABLED` | `true` | Set `false` to skip signature scanning without affecting core analysis. The 50 MiB scan limit is a fixed policy control. |
| `MALGUARD_YARA_TIMEOUT_SECONDS` | `30` | Per-file YARA scan timeout; timeouts are reported as `timeout`, never as clean scans. |
| `MALGUARD_YARA_TRUSTED_RULES_PATH` | *(empty)* | Optional server-controlled YARA trust registry. |
| `MALGUARD_YARA_FIXTURE_DIR` | *(empty)* | Optional inert fixture root for the YARA rule-test endpoint. |
| `MALGUARD_CAPA_ENABLED` | `true` | Set `false` to disable CAPA. CAPA only applies to PE/ELF and is bounded by timeout/output limits. |
| `MALGUARD_CAPA_PATH` | *(empty)* | Explicit `capa` executable. Empty uses bundled/PATH discovery; missing binary reports `external_service_unavailable` on supported inputs. |
| `MALGUARD_CAPA_RULES_DIR` | *(empty)* | Optional explicit CAPA rules directory passed as `-r`. A configured missing or empty rules directory reports `not_configured`; unset leaves CAPA's built-in default discovery. |
| `MALGUARD_CAPA_TIMEOUT_SECONDS` | `60` | CAPA execution timeout; on expiry the process tree is killed and status is `timeout`. |
| `MALGUARD_MISP_ENABLED` | `false` | MISP lookups stay off unless explicitly set to `true` **and** URL/API key are set. |
| `MALGUARD_MISP_URL` | *(empty)* | Read-only MISP instance URL. |
| `MALGUARD_MISP_API_KEY` | *(empty)* | MISP API key; never logged or returned in errors. |
| `MALGUARD_MISP_VERIFY_TLS` | `true` | Verify MISP TLS certificates. |
| `MALGUARD_MISP_TIMEOUT` | `10` | Per-query timeout in seconds. Malformed values fall back to the default instead of blocking startup. |

Malformed optional-engine numeric/boolean values fall back to the safe
defaults above. YARA and MISP Python packages are available through the
optional extra: `pip install -e ".[threat-engines]"` (the pinned
`requirements.lock.txt` and desktop build already include them). CAPA is an
external executable, not a Python dependency. Nothing is downloaded at
runtime; missing optional packages never prevent the standard installation from
starting or completing core analysis.

### Deprecated unprefixed MISP aliases

`MISP_ENABLED`, `MISP_URL`, `MISP_API_KEY`, `MISP_VERIFY_TLS` and
`MISP_TIMEOUT` are still read as a compatibility fallback **only** when the
corresponding canonical `MALGUARD_MISP_*` value was not supplied through the
environment or loaded Settings (including `.env`). Canonical values always
take precedence. When an alias is used, startup logs a warning naming only the
deprecated variable names — never URLs or API keys. Legacy URL/API key values
alone never enable MISP; `MALGUARD_MISP_ENABLED=true` (or `MISP_ENABLED=true`)
is still required, and MISP remains disabled by default with no network calls.

---

## Worker pool

| Variable | Default |
| --- | --- |
| `MALGUARD_MAX_CONCURRENT_ANALYSES` | `2` |
| `MALGUARD_MAX_QUEUED_ANALYSES` | `8` |
| `MALGUARD_ANALYSIS_TIMEOUT_SECONDS` | `300` |
| `MALGUARD_MAX_WORKER_MEMORY_MB` | `2048` |
| `MALGUARD_WORKER_IDLE_TIMEOUT_SECONDS` | `300` |
| `MALGUARD_REQUIRE_WORKER_SECCOMP` | `false` | Forced to `true` in production. Linux production workers fail closed if libseccomp is missing; non-Linux production worker startup is refused. |

---

## Sessions, cookies, and CORS

| Variable | Default | Notes |
| --- | --- | --- |
| `MALGUARD_SESSION_TTL_SECONDS` | `43200` (12 h) | Idle timeout. |
| `MALGUARD_SESSION_ABSOLUTE_TTL_SECONDS` | `604800` (7 d) | Hard lifetime. |
| `MALGUARD_SESSION_COOKIE_NAME` | `malguard_session` | |
| `MALGUARD_CSRF_COOKIE_NAME` | `malguard_csrf` | |
| `MALGUARD_COOKIE_SAME_SITE` | `lax` | `none` requires `MALGUARD_COOKIE_SECURE=true`. |
| `MALGUARD_COOKIE_SECURE` | `true` | Set false only for local HTTP development. **`env=production` + false → startup fails;** terminate TLS in front of the application and leave this true. |
| `MALGUARD_CORS_ALLOWED_ORIGINS` | `http://127.0.0.1:8000,http://localhost:8000` | Comma-separated. Empty string = same-origin only. |
| `MALGUARD_CORS_ALLOW_CREDENTIALS` | `true` | `*` origin with credentials → **startup fails**. |
| `MALGUARD_TRUSTED_PROXIES` | *(empty)* | Comma-separated literal IP addresses/CIDRs only. Hostnames, wildcards, and `/0` networks are rejected in all environments. Uvicorn trusts loopback only when empty. Only list proxies that overwrite forwarded headers. |

The CORS default is **not** empty: it permits the two local development origins.
Set it deliberately in production.

---

## Rate limits (per minute)

| Variable | Default |
| --- | --- |
| `MALGUARD_RATE_LIMIT_PER_MINUTE` | `600` |
| `MALGUARD_LOGIN_RATE_LIMIT_PER_MINUTE` | `5` |
| `MALGUARD_UPLOAD_RATE_LIMIT_PER_MINUTE` | `10` |
| `MALGUARD_ANALYSIS_RATE_LIMIT_PER_MINUTE` | `10` |
| `MALGUARD_REPORT_RATE_LIMIT_PER_MINUTE` | `30` |
| `MALGUARD_ADMIN_RATE_LIMIT_PER_MINUTE` | `10` |
| `MALGUARD_RATE_LIMIT_WINDOW_SECONDS` | `60` |

---

## Service and misc

| Variable | Default | Notes |
| --- | --- | --- |
| `MALGUARD_ENV` | `development` | One of `development`, `staging`, `production`. |
| `MALGUARD_DEBUG` | `true` | |
| `MALGUARD_HOST` | `0.0.0.0` | |
| `MALGUARD_PORT` | `8000` | |
| `MALGUARD_ENABLE_OPENAPI` | `true` | |
| `MALGUARD_ENABLE_FIRST_RUN_SETUP` | `false` | HTTP first-run administrator creation is disabled by default. Enable only for a trusted local development bootstrap; production forces it off. Create the first administrator with `python -m malguard.security.create_admin`. |
| `MALGUARD_LOG_LEVEL` | `INFO` | |
| `MALGUARD_DEFAULT_MODEL_VERSION` | `latest` | |
| `MALGUARD_ML_CONFIDENCE_THRESHOLD` | `0.5` | |

Feature storage (optional):

| Variable | Default |
| --- | --- |
| `MALGUARD_FEATURE_STORAGE_ENABLED` | `false` |
| `MALGUARD_FEATURE_STORAGE_MAX_VECTORS` | `10000` |
| `MALGUARD_FEATURE_RETENTION_DAYS` | `90` |
| `MALGUARD_FEATURE_STORAGE_REQUIRE_SCHEMA_MATCH` | `true` |

---

## Names that do **not** exist

These look like they should work and are silently ignored:

- `MALGUARD_ADMIN_USERNAME` — **does not exist.** Use the `admin` Compose service
  or `python -m malguard.security.create_admin`.
- `MALGUARD_ADMIN_PASSWORD` — **does not exist.**
- `MALGUARD_ADMIN_EMAIL` — **does not exist.**
- `MALGUARD_DATASETS_DIR` — wrong name; the field is `dataset_dir` →
  `MALGUARD_DATASET_DIR`.
- The unprefixed `MISP_*` names (`MISP_ENABLED`, `MISP_URL`, `MISP_API_KEY`,
  `MISP_VERIFY_TLS`, `MISP_TIMEOUT`) are **deprecated compatibility aliases
  only** and are used solely when the canonical `MALGUARD_MISP_*` value is
  absent; they log a warning and are not a second configuration surface.

---

## Related documents

- `docs/deployment/DOCKER_DEPLOYMENT.md`
- `docs/deployment/DATABASE_OPERATIONS.md`
- `docs/deployment/SECURITY_LIMITATIONS.md`
