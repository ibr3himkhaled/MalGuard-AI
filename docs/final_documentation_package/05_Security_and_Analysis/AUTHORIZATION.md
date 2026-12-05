# Authorization

Status: implemented in M5. Verified by `tests/integration/security/test_authorization.py`.

## The enforcement point

All endpoint access control runs in one place: `SecurityMiddleware`, before the
route handler is reached. There is no per-route decorator and no reliance on the
dashboard hiding a link.

The order in `SecurityMiddleware.__call__` matters and is fixed:

1. **Deny by default** — a path with no matching policy rule is answered `404`
   and never dispatched. A newly added route cannot become public by omission.
2. **Authenticate** — `Authorization: Bearer` first, then the signed session
   cookie. A valid identity is attached to `scope["state"]["principal"]`.
3. **Rate limit** — before the handler, so a blocked request is cheap.
4. **Access control** — `public` / `authenticated` / `admin` from the table.
5. **CSRF** — on state-changing cookie-auth requests.

Rate limiting deliberately precedes credential checking: a blocked login must
not reach the password verifier at all.

## The policy table

`malguard/security/access_control.py` holds a single ordered `POLICY` tuple.
The first match wins, so more specific rules precede general ones. It is the
only place that decides who may reach what.

| Access | Meaning |
| --- | --- |
| `public` | no session required |
| `authenticated` | any valid session or API token |
| `admin` | valid identity with the `admin` role |

Every rule also carries a **rate-limit bucket** (`default`, `login`, `upload`,
`analysis`, `report`, `admin`, or `none` for unlimited), so throttling policy
lives next to the access policy instead of in a second table that could drift.

### Public surface

Deliberately short, because everything else being closed is the point:

- `GET /` — landing page
- `GET /login`
- `GET /static/*`, `GET /favicon.ico`
- `GET /api/v1/health/live` — minimal liveness, no dependency detail
- `GET /api/v1/auth/csrf` — CSRF bootstrap
- `POST /api/v1/auth/login`
- `POST /api/v1/auth/setup` — only while the user store is empty

`/static` and `/favicon.ico` are served by the ASGI stack rather than a FastAPI
route, so they are listed in `AUXILIARY_PATHS`; the coverage test knows about
them explicitly instead of skipping silently.

### Everything else

Closed by default. That includes the detailed health endpoint, all analysis and
report endpoints, the dataset and model listings, every dashboard page, and the
OpenAPI schema and docs UI — the last of which would otherwise publish the
entire internal API surface to an anonymous visitor.

### Admin-only

- `POST /api/v1/models/activate` — changes which model serves predictions
- `POST /api/v1/auth/tokens` — mints credentials
- `DELETE /api/v1/auth/tokens/{token_id}` — revokes credentials

Token minting is admin-only because a token is a durable credential that
outlives the session that created it; allowing any analyst to mint one would
make the analyst role nearly equivalent to admin.

## Keeping the table honest

`tests/integration/security/test_authorization.py` walks the live FastAPI route
tree (handling the lazy `_IncludedRouter` structure of FastAPI 0.140) and
asserts:

- every endpoint has a policy rule, and every rule matches a real route — a new
  route without a policy entry fails the build, and a typo'd or deleted rule is
  caught too;
- no path under `/api/` or `/dashboard` is public by accident;
- the admin rules are exactly the three intended above;
- public rules stay on the short allow-list.

The first of these is what makes "deny by default" more than an intention.

## Roles

Two roles, stored on the user record and re-read from the store on every request
rather than cached in the cookie or the session:

- `analyst` — run analyses, read history and reports, manage their own API tokens
- `admin` — everything an analyst can do, plus model activation and token
  mint/revoke

There is no per-object role. A role change or a disabled account takes effect on
the next request, with no session revocation needed.

## Resource-level authorization

`malguard/security/authorization.py` holds the object-level rules, kept separate
because they will need a database:

- `can_read_analysis` / `can_write_analysis` — ownership plus the admin override
- `authorize_analysis` — the choke point routes will call once analyses have an
  owner column (M7)
- `authorize_role` — the role gate
- `authorize_self_or_admin` — for self-service resources such as sessions

`authorize_analysis` is the deliberate seam: the policy is written and tested
now, while the data model still lacks the owner column it needs.

### Current limitation: shared history

Analyses have **no owner** until feature persistence moves to SQLAlchemy in M7.
Every authenticated user therefore sees the same history. This is a known,
deliberate intermediate state, not an oversight, and it is pinned by
`test_a_different_analyst_sees_the_same_shared_history` so it cannot change
silently. When M7 lands, `authorize_analysis` is the single place that has to be
re-pointed at the stored owner.

Anonymous access is refused before any lookup, so an unauthenticated caller
cannot distinguish "no such analysis" from "not yours" — there is no
enumeration oracle.

## What is deliberately not a control

- The dashboard hides admin-only buttons. The middleware enforces the rule; the
  hidden button is only there so the UI is not misleading.
- `localStorage` holds no credential. The session lives in an `HttpOnly` cookie
  the page cannot read, and the only token JavaScript can see is the CSRF token,
  which is worthless on its own.
- `SameSite=Lax` is defence in depth, not the primary CSRF control. It is not
  relied upon: see `CORS_AND_CSRF.md`.
