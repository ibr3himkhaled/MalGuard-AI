# CORS and CSRF

These are two different problems and are documented together because conflating
them is one of the classic ways to end up with neither.

- **CORS** is a *browser* mechanism that decides whether JavaScript on another
  origin may read a response. It is not an access control and does not protect
  anything server-side.
- **CSRF** protects *cookie*-authenticated state changes from a page on another
  origin. CORS does not help: a cross-site `<form>` or `fetch` with
  `no-cors` still sends cookies, and a 401/403 response to a `no-cors` request
  is invisible to the attacker. The defence has to be on the server.

## CORS

Configured by `MALGUARD_CORS_ALLOWED_ORIGINS` (comma separated) with
`MALGUARD_CORS_ALLOW_CREDENTIALS` and `MALGUARD_TRUSTED_PROXIES`.

- The default allow-list is `http://127.0.0.1:8000,http://localhost:8000`. There
  is no wildcard.
- `*` together with credentials is **refused at startup**. Browsers reject that
  combination anyway, and shipping it would signal that credentialed-request
  checks were not thought through.
- Allowed methods: `GET, POST, DELETE, OPTIONS`. Allowed headers include
  `Content-Type`, `Authorization`, `X-CSRF-Token`, `Accept` — without
  `X-CSRF-Token` a cross-origin deployment could never send a CSRF token and so
  could never authenticate.
- `Retry-After` is exposed alongside the `X-RateLimit-*` headers so a browser
  client can honour a `429`.

`CORSMiddleware` is registered **after** `SecurityMiddleware` so that it ends up
outermost. Starlette's `add_middleware` inserts at index 0, so the last
registration is the outermost layer. This ordering is deliberate: preflight
`OPTIONS` requests carry no credentials, and the policy table has no `OPTIONS`
rules, so if the security layer were outermost every preflight would be answered
`404` and cross-origin calls would fail before they started. Ordering is pinned
by a test in `test_cors_and_csrf.py`.

Note that a request from an unlisted origin still *executes* — it simply gets no
`Access-Control-Allow-Origin` header, so the browser refuses to hand the response
to the calling script. CORS is never treated as authorization; that is
`AUTHORIZATION.md`'s job.

## CSRF

Required on every state-changing request authenticated by cookie, and on the two
public credential endpoints.

| Request | CSRF required |
| --- | --- |
| `GET`, `HEAD`, `OPTIONS`, `TRACE` | no |
| any unsafe method with a session cookie | yes |
| `POST /api/v1/auth/login` | yes (pre-session, signed token) |
| `POST /api/v1/auth/setup` | yes (pre-session, signed token) |
| any request authenticated by `Authorization: Bearer` | no |

Failures return `403` with `{"error": "csrf_failed"}`.

### Two phases

**Before login** there is no session to bind to, so the token is a
server-signed value (`nonce.HMAC`) that the client echoes in the header and that
must match the readable `malguard_csrf` cookie. This matters: login and setup are
classic login-CSRF targets, where an attacker forces a victim to authenticate
into the *attacker's* account so the attacker's uploads land in the victim's
history. Both endpoints are therefore marked `csrf_required` in the policy table
rather than relying on the "no ambient credentials, so no risk" shortcut.

**After login** the token is bound server-side to the session id. A request must
present a header that matches what the store holds *for that session*. A token
lifted from another session, or one captured before the login rotation, is
rejected — both cases are covered by tests.

### The header is mandatory

`X-CSRF-Token` must be present. The cookie is never accepted as a substitute.
This was a real bug found during M5: an early version read the cookie when the
header was absent, which reduced the whole mechanism to "a cross-site form sends
the cookie automatically". The regression is now pinned by
`test_missing_token_is_reported_as_csrf_failure` and
`test_state_changing_requests_require_the_header`.

### Cookie attributes

`malguard_csrf` is deliberately **not** `HttpOnly` — the dashboard has to read
it to echo it in the header. That is safe because the token is bound to a
server-side session and is useless on its own; the credential (`malguard_session`)
*is* `HttpOnly`. `malguard_csrf` also gets `Vary: Cookie` so a shared cache
cannot serve one visitor's token to another.

### Layering

- `SameSite=Lax` (configurable) is defence in depth.
- `HttpOnly` on the session cookie keeps the credential away from JavaScript.
- The custom `X-CSRF-Token` header is the actual control, and is what the tests
  exercise.

## Testing approach

`tests/integration/security/test_cors_and_csrf.py` deliberately separates the
concepts: allowed/denied origins and preflight for CORS; header-required,
wrong-token, stale-token, cross-session-token, safe-method and bearer-exempt
cases for CSRF. The `raw_client` fixture in `tests/conftest.py` exists because
`CsrfTestClient` always injects a valid header — negative cases need to send
unsafe requests the way an attacker would, with the cookie but no header.
