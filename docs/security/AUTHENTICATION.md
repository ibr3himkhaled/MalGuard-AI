# Authentication

Status: implemented in M5. Verified by `tests/integration/security/test_authentication.py`
and the live run in `docs/audit/M5_COMPLETION_REPORT.md`.

## Getting a usable installation

There are two supported first-run paths. Both are one-time; the HTTP path closes
itself as soon as an account exists.

### CLI (recommended)

```
python -m malguard.security.generate_secret     # paste into .env
python -m malguard.security.create_admin        # prompted, hidden input
```

The CLI keeps working when `MALGUARD_ENABLE_FIRST_RUN_SETUP=false`, which is the
recommended setting for anything reachable from a network. It refuses to add a
second user without `--force`, never accepts a password on the command line, and
prints a SHA-256 fingerprint of the *stored* hash so an operator can confirm
which record landed on disk without ever seeing the hash or the password.

### HTTP setup

`POST /api/v1/auth/setup` with `{"username": ..., "password": ...}` works only
while the user store is empty, and returns `409` afterwards. It is public by
necessity, so it is still CSRF-protected (see `CORS_AND_CSRF.md`) and rate
limited under the `login` bucket.

## Browser sessions

| Property | Value |
| --- | --- |
| Cookie | `malguard_session`, `HttpOnly`, `SameSite=Lax`, `Path=/` |
| Format | `<session-id>.<HMAC-SHA256 signature>` |
| Idle expiry | `MALGUARD_SESSION_TTL_SECONDS` (default 12 h) |
| Absolute expiry | `MALGUARD_SESSION_ABSOLUTE_TTL_SECONDS` (default 7 d) |
| Storage | server-side, in `data/sessions.json` |

The cookie holds no claims. It is an opaque identifier plus a signature over it,
so a tampered or forged cookie cannot select a session. Everything that matters
— user, role, CSRF token, expiry, source address — lives server-side and is
re-read on every request, which is what makes role changes, session revocation
and account disabling take effect immediately.

Session records are written through `SecureJsonStore` (atomic replace, owner-only
permissions where the platform allows it). The store path follows
`MALGUARD_DATA_DIR`, so a test run or a second instance never touches the
operator's real history.

### Why there is no `SessionMiddleware`

Starlette's `SessionMiddleware` would have been less code, but it gives no
control over idle vs. absolute expiry, throttled writes, or the CSRF binding the
dashboard needs. `SecurityMiddleware` implements the cookie format directly and
`SessionStore` owns the lifecycle. See `AUTHORIZATION.md` for the enforcement
point.

### CSRF token lifecycle

1. `GET /api/v1/auth/csrf` returns a server-signed token and sets the readable
   `malguard_csrf` cookie. This is the *pre-session* form.
2. On login the token is replaced with a value bound to the new session id and
   stored server-side. A token captured from one session is useless against
   another, and useless before login.
3. Every state-changing cookie-authenticated request must echo the current value
   in `X-CSRF-Token`. The cookie alone is never accepted — a cross-site form
   sends cookies automatically, so a cookie-only check would be no check at all.

## Programmatic access: API tokens

`mg_`-prefixed bearer tokens for CI and scripts. The raw value is returned
exactly once, at creation, and is never retrievable afterwards.

| Property | Value |
| --- | --- |
| Storage | SHA-256 digest only, in `data/api_tokens.json` |
| Default TTL | `MALGUARD_API_TOKEN_TTL_DAYS` (90 days) |
| Maximum TTL | 365 days |
| Minting | `POST /api/v1/auth/tokens` — **admin only** |
| Revocation | `DELETE /api/v1/auth/tokens/{id}` — **admin only** |
| Listing | `GET /api/v1/auth/tokens` — any authenticated user, own tokens only |

`last_used_at` is refreshed on a throttle so that verification stays cheap
without turning the store into a write per request. A token belonging to a
disabled or deleted account stops working immediately: the middleware re-reads
the user on every request rather than trusting the token record.

A request that carries an `Authorization` header is authenticated *as bearer or
not at all*. If the header is present but malformed, or the token is unknown, the
request fails with `401` — it never silently falls back to the session cookie,
because that would let a stripped header quietly downgrade the authentication
method.

## Passwords

Argon2id via `argon2-cffi`, with `time_cost=2`, `memory_cost=19456` KiB,
`parallelism=1`. Parameters are re-checked on every verification and a hash
produced with weaker settings is transparently upgraded on the next successful
login.

Minimum length 12 characters; all-digit passwords are rejected. An unknown
username still performs a dummy verification so that response time does not
reveal whether an account exists. Passwords are never logged, never returned by
any endpoint, and never written to the store in plaintext.

## Secret management

`MALGUARD_SECRET_KEY` signs session IDs and pre-session CSRF tokens.

- In **production** an empty, short, or known-placeholder value is a startup
  error. MalGuard refuses to boot rather than run with a guessable key.
- In **development** an empty value produces a fresh random key at startup. This
  is deliberate: it keeps the no-default-credentials rule without making local
  work impossible. The cost is that sessions do not survive a restart, and
  running more than one worker process gives each an independent key. Set an
  explicit secret for any deployment with more than one process.

`tests/integration/security/test_rate_limit_and_config.py` asserts that neither
shipped `.env` file contains a usable secret, and
`test_authentication.py` greps the source tree for hard-coded password
assignments.

## Endpoints

| Method | Path | Access |
| --- | --- | --- |
| GET | `/api/v1/auth/csrf` | public |
| POST | `/api/v1/auth/login` | public, CSRF + `login` bucket |
| POST | `/api/v1/auth/setup` | public, CSRF + `login` bucket, only while empty |
| POST | `/api/v1/auth/logout` | authenticated, CSRF |
| GET | `/api/v1/auth/me` | authenticated |
| GET | `/api/v1/auth/sessions` | authenticated |
| POST | `/api/v1/auth/password` | authenticated, CSRF |
| GET | `/api/v1/auth/tokens` | authenticated (own tokens) |
| POST | `/api/v1/auth/tokens` | admin, CSRF |
| DELETE | `/api/v1/auth/tokens/{token_id}` | admin, CSRF |

## Known limitations

- Rate limits and sessions are **per process**. Running `uvicorn --workers N`
  multiplies the effective limit by N and requires one shared
  `MALGUARD_SECRET_KEY`. A single shared store across processes is not
  implemented; see `RATE_LIMITING.md`.
- There is no "remember me". Long-lived access is via API tokens, which are
  revocable and digest-stored.
- No MFA, no SSO/OIDC, no password-reset flow. These were out of scope for M5 and
  are the obvious next step for a real deployment.
- Password changes revoke every session for that user, including the current one.
