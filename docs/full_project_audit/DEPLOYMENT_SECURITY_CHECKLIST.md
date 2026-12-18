# MalGuard Deployment / Security Configuration Checklist

This checklist describes **actual behavior visible in code/config** as of this pass. It is not a certification or guarantee. Items are marked **Required** (must be correct for secure deployment) or **Optional/Conditional** (depends on deployment features).

## 1. Runtime mode and secrets
- **Required - Set strong `MALGUARD_SECRET_KEY`.** `config/settings.py` generates a dev key when unset in development; in `production/staging/ci` startup validation requires it, minimum length 32, and rejects default/weak values. `validate_for_startup()` also rejects wildcard CORS in production/staging.
- **Required - Set `MALGUARD_ENV=production` for production.** Production mode drives startup validation, HTTPS/CSP expectations, DB safety checks, and cookie security defaults.
- **Required - Keep secrets out of repo/images.** Do not bake `.env`, data, DB, datasets, or tests into images; CI image job checks this.
- **Required - Rotate secrets on compromise.** `MALGUARD_SECRET_KEY` rotation invalidates sessions/tokens depending on implementation; plan controlled rotation.

## 2. HTTPS, proxy, and cookies
- **Required - Terminate TLS externally and run behind trusted proxy correctly.** `Settings` has `behind_trusted_proxy` (default true) and `trusted_proxy_hops`; security middleware uses proxy-aware scheme/host handling only when configured.
- **Required - Enforce HTTPS in production.** `require_https_in_production` default true. Deployment should redirect/forward HTTPS at edge and ensure app sees correct scheme.
- **Required - Secure cookies.** `session_cookie_secure`/`csrf_cookie_secure` default to production. Session cookies are HTTP-only; CSRF cookie is readable by JS by design for double-submit pattern. Confirm `SameSite` and domain/path settings match deployment.
- **Required - CORS allowlist.** Configure `MALGUARD_CORS_ALLOWED_ORIGINS` explicitly; wildcard is rejected in production/staging by settings validation. Keep credentials behavior aligned with allowed origins.

## 3. Security headers / CSP / OpenAPI
- **Required - Security headers enabled.** `security_headers_enabled` default true. Validate CSP/HSTS/X-Content-Type-Options/frame protections in deployed responses.
- **Required - CSP in production.** `csp_enabled_in_production` default true; report-only default false. Test frontend asset/loading behavior before tightening.
- **Required - OpenAPI exposure.** `expose_openapi_in_production` default false. Only enable deliberately in controlled environments.

## 4. Authentication, authorization, sessions, rate limits
- **Required - Admin/user credentials.** Change default/admin bootstrap credentials before exposure; use strong passwords. Auth endpoints return generic invalid-credentials errors.
- **Required - AuthZ boundaries.** Keep route authorization checks intact; do not bypass admin-only endpoints. API contract tests cover basic auth/session/401 behavior.
- **Required - Session/rate-limit constraints.** Session idle/absolute timeouts, login/signup rate limits, and token/session storage are configured in settings/security modules. Review defaults for deployment load and threat model.
- **Required - CSRF protection.** State-changing endpoints require CSRF token/header as implemented; frontend API client attaches CSRF for unsafe methods.

## 5. Database, uploads, backups, retention
- **Required - Durable DB path and permissions.** Configure `MALGUARD_DATABASE_URL` / data dir appropriately; production requires durable DB and blocks disposable/test DB patterns (`require_durable_database_in_production`).
- **Required - Backups.** Back up the verified SQLite database and any required persistent stores on schedule; test restore. PostgreSQL backups must not be treated as supported by MalGuard's deployment tooling until PostgreSQL migration, backup and restore are covered by a dedicated end-to-end verification matrix. Include Alembic migration-state compatibility.
- **Required - Upload/quarantine limits.** `MALGUARD_MAX_UPLOAD_SIZE_MB` (default 200) is the current setting name; the upload-admission layer enforces the configured limit while streaming, including the multipart request body. The earlier `MALGUARD_MAX_UPLOAD_MB` / 100 MB / 500 MB wording is obsolete. Keep quarantine/storage on a controlled volume with least-privilege permissions.
- **Required - Retention/cleanup.** Configure analysis/artifact/quarantine/log retention and cleanup jobs per policy. Verify disk growth and secure deletion expectations.
- **Optional/Conditional - External object storage.** If used later, ensure encryption, access controls, and lifecycle policies; current defaults are local paths.

## 6. Optional Security Intelligence integrations
- **Optional - MISP.** Requires `MALGUARD_MISP_ENABLED=true`,
  `MALGUARD_MISP_URL` and `MALGUARD_MISP_API_KEY`. When disabled, unconfigured or
  unavailable, endpoints should report `disabled`/`not_configured`, never a false clean.
- **Optional - YARA/capa/ATT&CK/STIX.** Capabilities depend on installed tools/datasets/rules. ATT&CK dataset is loaded from known paths; unavailable dataset returns explicit unavailable response.
- **Required when enabled - Network egress control.** Restrict outbound access for TI lookups to approved endpoints; monitor for failures/timeouts.
- **Required - Error handling.** SI endpoints now include correlation IDs and internal error codes; logs must be protected because they may contain operational diagnostics. Do not expose raw exception details to clients.

## 7. Workers, resource limits, single-node assumptions
- **Required - Worker/process limits.** Tune Uvicorn/gunicorn workers, request timeouts, and analysis executor concurrency for host resources. Large uploads/analysis are CPU/memory/disk intensive.
- **Required - Temp/storage isolation.** Ensure temp directories and quarantine paths have sufficient space and least-privilege permissions.
- **Conditional - Single-node assumptions.** Default SQLite/local filesystem/quarantine/in-process or local-worker assumptions are single-node friendly but not horizontally scalable without shared storage/DB/queue redesign. Do not scale replicas without addressing shared state, locks, and session/store consistency.
- **Required - Monitoring.** Monitor 4xx/5xx rates, SI unavailable/timeout errors, queue depth, disk usage, DB growth, and auth failures.

## 8. Deployment verification checklist
- [ ] `MALGUARD_ENV=production`, strong secret key, explicit CORS origins.
- [ ] HTTPS enforced end-to-end; secure cookies set; trusted proxy hops correct.
- [ ] Security headers/CSP validated; OpenAPI disabled unless intentionally exposed.
- [ ] Admin credentials rotated; RBAC tested for analyst/admin boundaries.
- [ ] DB backup/restore tested; migration applied; durable DB path writable.
- [ ] Upload size cap, quarantine, retention/cleanup configured.
- [ ] Optional SI dependencies configured or explicitly disabled; unavailable states acceptable.
- [ ] Worker/resource limits set; disk/memory monitored; single-node constraints documented.
- [ ] CI quality gates pass; targeted smoke tests for login/upload/analysis/history/models pass.