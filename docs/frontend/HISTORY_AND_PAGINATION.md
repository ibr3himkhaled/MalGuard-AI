# M10 — History, Pagination and Filtering

How the analysis history is queried, filtered and paginated, and what a caller
is guaranteed about the numbers it gets back.

## The three properties this design guarantees

**Bounded work.** No code path returns an unbounded set of analyses.
`MAX_PAGE_SIZE` caps what one page can cost, and every total is a SQL `COUNT`
rather than the length of a list that was already materialised. A history page
must not get slower because the history grew.

**Deterministic order.** `created_at` is not a total order. Timestamps come
from the clock, so a batch of analyses accepted in the same millisecond has no
defined relative order, and `LIMIT`/`OFFSET` over such an order silently drops
and repeats rows across page boundaries. Every ordering therefore ends with
`external_id`, which is unique. A row has exactly one position, so it cannot
move between pages.

**Ownership decided by the store, not the caller.** `HistoryQuery` carries the
authenticated principal's identity and role. It cannot be constructed to "give
me everything" without also saying `include_all=True`, which only an
administrator's principal sets. There is no request parameter that widens the
scope.

## Where the contract lives

`malguard/history/query.py` is the single definition, shared by the store, the
API route and the dashboard route. Bounds and the ownership rule are therefore
unit-testable without a database.

| Symbol | Purpose |
| --- | --- |
| `HistoryQuery` | A validated, ownership-scoped request |
| `HistoryPage` | Rows plus the counts a pager needs to be honest |
| `build_query` | Raw request parameters -> `HistoryQuery`, or `InvalidHistoryQuery` |
| `coerce_page` / `coerce_page_size` | Bounded pagination |
| `coerce_verdict` / `coerce_file_type` / `coerce_date` / `coerce_search` | Filter validation |
| `escape_like` | Neutralises `%`, `_` and `\` in a search term |

`AnalysisStore.history_page()` and `AnalysisStore.history_counts()` are the SQL
side. The store builds its predicates from the query object and never from raw
request values.

## Parameters

| Parameter | Default | Bound | Rejected value |
| --- | --- | --- | --- |
| `page` | 1 | ≥ 1, ≤ 1,000,000 | `0`, negative, non-numeric |
| `page_size` | 25 | 1 – 200 (**clamped**) | `0`, negative, non-numeric |
| `verdict` | none | `malicious`, `benign`, `inconclusive`, `failed` | anything else |
| `file_type` | none | a format this build recognises | anything else |
| `date_from` / `date_to` | none | `YYYY-MM-DD`, a real calendar date | `2026-13-01`, `yesterday` |
| `search` | none | ≤ 128 characters | longer |

Two decisions worth stating explicitly:

**An over-large `page_size` is clamped, not rejected.** A client asking for
100,000 rows is being optimistic, not broken; it gets the biggest page we are
willing to serve. A malformed value *is* a 400, because silently repairing
`page=abc` would leave the client believing its bug was fixed.

**A date is validated against the calendar, not against a regex.** `2026-13-01`
matches `^\d{4}-\d{2}-\d{2}$`. Checking only the shape defers the failure into
the store as a `ValueError` from `strptime`, after the route has already decided
the request was acceptable. Both date bounds are **inclusive**.

## Two surfaces, two error policies

The server-rendered page is forgiving and the API is strict, on purpose.

| | `/dashboard/history` | `GET /api/v1/analyze` |
| --- | --- | --- |
| Bad parameter | falls back to defaults, keeps the valid filters | `400`, names the field |
| Page past the end | clamps to the last page | empty page, `total` still correct |

A stale bookmark should still load. A client sending `page=0` has a bug, and a
`200` would hide it. `page` and `page_size` are declared as `str` on the route
so that FastAPI does not reject a malformed number with a `422` before the
handler runs — every rejected parameter is then one status code with one shape.

## What `total` means

`total` counts every row matching the filters **for this caller**, across all
pages. It is not the length of `items`. Reporting `len(items)` as the total
tells a user their history is smaller than it is and renders a pager that stops
early.

`verdict_counts` is computed with the verdict filter *removed* and the other
filters kept, so a client can offer the other verdicts as one-click choices
without a second request, and the counts stay consistent with the total.

A hidden row is absent from `total` and from `verdict_counts` alike: a total
that counts another user's rows leaks their activity.

## Ownership

`HistoryQuery.owner_user_id` is the caller's **M5** user id — the value in
`Principal.user_id` — and not the M7 `users.id` surrogate key. The two are
different strings and the mismatch is silent: a check written against the
surrogate compares a real id to a real id, always differs, and therefore always
falls through to the shared-history branch. The M5 id is stable across renames,
which `username` is not.

- Rows with an owner are visible to that owner and to administrators.
- Rows with a **null** owner are the legacy pre-M10 records. They remain shared
  and readable by any authenticated user, because inventing an owner for them
  would be a guess.
- `include_all` is set from `is_admin(principal)`. No parameter can set it.

Refusals are `404`, not `403`, on every read path. A `403` confirms the id is
real, which is itself a disclosure.

## Search

The term is matched against the file name and the SHA-256. It is never matched
against `upload_path`, and it reaches SQL as a bound parameter.

`escape_like` escapes `%`, `_` and `\`, so a search for `100%` finds filenames
containing `100%` rather than every row. `like()` is case sensitive in
SQLAlchemy, so the pattern is issued for both cases explicitly rather than
relying on an unspecified collation.

A search that matches nothing returns nothing. Treating it as "no filter" would
show the user their whole history under a query that implies a subset — the
failure mode a filter bug actually produces.

## The listing is a projection

`HistoryItemSchema` is a summary, not a full `AnalysisResponse`. A page renders
twenty-five rows; hydrating the risk breakdown, model metadata and local
explanation for each of them is work no listing uses, and it is why the previous
page was slow enough to need inventing pagination for. The detail payload is one
request away on `detail_url`, which is a relative route and never a
server-side filesystem path (SEC-16).

## Not implemented

- **FE-14, vendoring the CDN assets.** `malguard/dashboard/static/css` and
  `static/assets` are still empty, and Tailwind Play and Chart.js are still
  loaded from jsDelivr. Consequence: the dashboard needs the network to render,
  so the last G10 condition — "dashboard renders with the network disabled" — is
  **not** met. This is the one part of M10's stated scope not delivered, and it
  is a licensing-plus-bundling job rather than a code change.
- Full-object projection in the store. `history_page()` still hydrates a full
  `AnalysisResult` per row; the *API* response projects to a summary, and the
  page size is bounded. A summary projection in SQL would make this cheaper
  still.
