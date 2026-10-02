# M10 Completion Report — Frontend Completion

**Status:** complete with two accepted, documented gaps.
**Date:** 2026-09-28
**Full suite:** `1235 passed, 1582 warnings` (baseline at M10 start: `1054 passed, 1304 warnings`)
**Protected artifacts:** all 8 hashes byte-identical to the pre-M10 baseline.
**M11:** not started.

> **Superseded in part on 2026-09-29 by `M10_1_COMPLETION_REPORT.md`.** This
> document is the record of M10 as executed and is kept as written. Two of its
> statements are no longer current: FE-14 **was** delivered in M10.1 (all
> external frontend dependencies vendored, 0 external requests with the network
> blocked), and `style-src` no longer permits `'unsafe-inline'`. Gate G10,
> recorded here as not passed, is closed on all four clauses. The other M10
> dispositions and both accepted gaps stand.

---

## 1. Scope, and what was actually delivered

M10's stated scope was FE-09, FE-10, FE-11, FE-12, FE-13, FE-14, FE-15, FE-16,
FE-17, FE-19, FE-20, FE-21, F-3. That is thirteen items plus a cross-cutting
one, and they did not all land. The honest disposition:

| ID | Finding | Status | Note |
| --- | --- | --- | --- |
| FE-09 | `/dashboard/history` duplicates Reports | **Partial** | Server-side paging/filtering/search now work on it, but both routes still render `reports.html`. The duplication is reduced, not removed. |
| FE-10 | No pagination anywhere | **Fixed** | Bounded server-side pagination on history, and SQL-backed aggregates on the dashboard. |
| FE-11 | "Recent Scans" ordered oldest-first | **Fixed** | `created_at DESC, external_id DESC` everywhere. |
| FE-12 | Date Range filter did nothing | **Fixed** | Inclusive `date_from`/`date_to`, calendar-validated, applied in SQL. |
| FE-13 | Decorative `Math.random()` sparkline | **Fixed** | Removed. `grep Math.random` in templates returns nothing. |
| FE-14 | CDN without SRI; offline-broken | **NOT DONE** | See §6. This is why one clause of G10 fails. |
| FE-15 | Dead/duplicated frontend deps | **Fixed** | HTMX removed entirely — no reference in any template or script. Chart.js is now loaded exactly once, from `base.html:8`. |
| FE-16 | Accessibility gaps | **Partial** | Markup asserted in tests; **not** verified in a browser. See §5. |
| FE-17 | `risk-unknown` unstyled; excluded from chart | **Fixed** | Explicit "Not scored" / "No ML verdict available" states; unknown level is represented, not dropped. |
| FE-19 | Inconsistent error/loading states | **Fixed** | One polling state machine; five named terminal outcomes. |
| FE-20 | Wrong upload endpoint; version mismatch | **Fixed** | Form submission is JS-driven against the correct endpoint; `app_version` is rendered from the server. |
| FE-21 | Risk explanation computed but never rendered | **Fixed** | Rendered in `analysis_detail.html`. |
| F-3 | Scalability of history | **Fixed** | Bounded queries, no unbounded list rendering on any page. |

Two items are partial and one is not done. Everything below describes what was
built, and §5–§7 describe the limits.

## 2. Security defect found and fixed: cross-user report disclosure

M10 opened with a live vulnerability, not a cosmetic one.

`/api/v1/reports/{id}/download`, `/api/v1/reports/{id}` and the summary report
were readable by any authenticated user. `download_summary_report` iterated
over **every** analysis in the database and produced one PDF containing all of
them — one request disclosed the entire tenant's scan history, including
filenames and SHA-256 digests.

The generalisation of the bug was worse: every read path in the dashboard and
API that took an `analysis_id` treated it as a capability. It was not. IDs are
UUIDs, which are unguessable but appear in URLs, logs, referrers and browser
history, and any of those is sufficient to borrow one.

Fixed by scoping at the store, so the decision cannot be forgotten at a new call
site:

- `reports.py` and `dashboard/routes.py` resolve the analysis through
  `_authorized_result`, which returns **404** rather than 403 — a 403 confirms
  the id is real, which is itself a disclosure.
- The summary report is now built from an owner-scoped `HistoryQuery`.
- `tests/integration/security/test_authorization.py` (89 tests) asserts
  analyst isolation and administrator bypass. One pre-existing test asserted
  the *old* shared-history behaviour and was inverted, not deleted; the
  administrator-bypass case was added so the new policy cannot be tightened
  into a lockout by accident.

Ownership identity is `Principal.user_id`, the stable M5 external id, not the
M7 `users.id` surrogate. This is called out because the two are different
strings and the failure is silent: a check written against the surrogate
compares two real ids, always differs, and therefore always falls through to
the permissive branch.

## 3. Scalability: the properties the new query guarantees

Full design in `docs/frontend/HISTORY_AND_PAGINATION.md`. The three properties:

**Bounded.** No path returns an unbounded set. `MAX_PAGE_SIZE = 200` caps page
cost; every total is a SQL `COUNT`, not the length of a materialised list.
Over-large `page_size` is clamped; a malformed parameter is a 400.

**Deterministic.** `created_at` is not a total order. A batch of analyses in the
same millisecond has no defined relative order, and `LIMIT`/`OFFSET` over such
an order silently drops and repeats rows across page boundaries. Every
ordering ends with the unique `external_id`, so a row has exactly one position.

**Scoped by the store, not the caller.** `HistoryQuery` carries the principal.
There is no request parameter that widens scope; `include_all` is set from
`is_admin(principal)` and nothing else.

New public endpoint: **`GET /api/v1/analyze`** (not `/api/v1/analyses`).
Returns a summary projection — `HistoryItemSchema`, not a full
`AnalysisResponse` — because hydrating a risk breakdown and model metadata for
each of 25 rows is work no listing uses.

### Route inventory bug

The new endpoint was initially **invisible to the authorization policy**, and
that was a second security defect rather than a test failure. `route_inventory`
skipped routes whose path segment was empty, so a route mounted at a prefix
(`/api/v1` + `""`) was dropped from the inventory. Policy coverage therefore
measured the mounted route as absent and the fail-closed middleware could not
have protected it. Fixed, with a regression test.

## 4. Honesty defects found and fixed

### `risk_score` conflated "zero" with "never measured"

`RiskResult.score` is a plain `float` holding `0.0` for an unscored analysis —
its zero value, not a measurement of zero risk. The dashboard rendered that
`0.0` as a `0/100` score on analyses that had failed, were still queued, or
whose format is unsupported. A green "0 risk" badge on a scan that crashed is
the precise lie M2 and M6 were opened to eliminate.

`AnalysisResponse.is_scored` was added and is now the single discriminator
across the API, the detail page and the history list. It is deliberately *not*
derived from the verdict: a scored analysis can be inconclusive, and an
unscored one still carries a populated, internally consistent `breakdown`
because the explanation engine is a separate component that runs for failures
too. Every risk surface branches on `is_scored`.

### `model_signal` / `model_output` — a latent production bug

The explanation engine emits a risk finding with `evidence = "model_signal"`.
The M7 CHECK constraint on `risk_findings.evidence` allowed only
`static_indicator` and `model_output`, and the ORM declared `model_output` — so
the ORM and the schema agreed with each other and both disagreed with the
engine. Every code path that would have exposed this was a path that had not
yet run with a real finding attached.

Fixed by migration `20260928_2005-f1a7c93be204_m10_risk_finding_evidence_vocabulary`,
which widens the CHECK to include `model_signal` and rewrites existing
`model_output` rows in both directions.

Two defects were found *in the fix itself*, and both are the kind that pass in
a test and fail in a deployment:

1. The initial migration ran the data rewrite **before** dropping the old
   CHECK. `model_signal` is not in the old allowed set, so the `UPDATE` could
   not write its own result. It passed in testing only because the test
   database had no `model_output` rows. Reordered: drop, rewrite, re-add.
2. `drop_constraint` was passed the already-prefixed name. The metadata naming
   convention expands `ck_%(table_name)s_%(constraint_name)s` at render time,
   so the prefix was applied twice and the drop failed with
   `No such constraint: 'ck_risk_findings_ck_risk_findings_evidence_is_known'`.

Both are now covered: the schema test asserts the ORM CHECK, the migration's
CHECK and the engine's emitted value all agree, so the vocabulary cannot drift
silently again.

The 152 protected records in `data/analyses.json` carry no `evidence` key, so
they import as `static_indicator` — unaffected by the constraint change.

## 5. Browser verification: not done

M10's JavaScript is unit-tested and its server-rendered output is
regression-tested. **It has not been verified in a browser**, and no browser or
web driver was available on this machine.

`tests/integration/test_upload_progress.py` (17 tests) runs
`MalGuard.trackAnalysis` under `node v26.5.0` with a stubbed `fetch`. That is
real evidence about the polling logic and no evidence at all about CSS layout,
focus order, contrast, screen-reader announcements, or the real `csrfFetch`
redirect on a 401 — the harness stubs `fetch` and never follows a redirect.
The FE-16 accessibility pass is attribute-level assertions, which catch a
missing label and cannot catch 1.4.3 contrast or 2.5.8 target size.

Full checklist and ordering in `docs/frontend/BROWSER_VERIFICATION.md`.

## 6. G10 status: three of four clauses

| Clause | Result |
| --- | --- |
| History page paginates and filters server-side | **Met** — bounded queries, 51 unit + 46 API + 34 rendering tests |
| `grep Math.random` returns nothing in templates | **Met** — no matches |
| `grep explanation dashboard/templates/` returns a match | **Met** — `analysis_detail.html:95,99,101` |
| Dashboard renders with the network disabled | **NOT MET** |

The fourth clause cannot currently be met. `static/css/` and `static/assets/`
are still empty; Tailwind Play and Chart.js are still fetched from jsDelivr at
runtime. With the network off, the dashboard returns unstyled HTML with no
chart library.

This is FE-14, and it is also what gates removing `'unsafe-inline'` from
`style-src`. It was not delivered in M10 and must not be recorded as done.
Closing it is a vendoring-and-licensing job — pin versions, vendor the files,
and ideally replace Tailwind Play's runtime DOM rewrite with a compiled
stylesheet, which tightens the CSP further — not a code change. Requirements
are listed in `BROWSER_VERIFICATION.md`.

One thing to note for whoever picks it up: `login.html` carries its own
`<script src="https://cdn.tailwindcss.com">` at line 8 and does not extend
`base.html`, because it has to render for an unauthenticated visitor. A vendoring
pass that only edits `base.html` will leave the login page broken offline, and
the offline check will fail in a way that looks like a caching bug.

**G10 is therefore not passed.** It is partially met, with one clause blocked
on FE-14 and the browser clause not attempted.

## 7. Verification detail

Focused results:

| Suite | Result |
| --- | --- |
| `tests/unit/test_history/test_history_pagination.py` | 51 passed |
| `tests/integration/test_history_api.py` | 46 passed |
| `tests/integration/test_history_rendering.py` | 34 passed |
| `tests/integration/test_dashboard_rendering.py` | 19 passed |
| `tests/integration/test_upload_progress.py` | 17 passed |
| `tests/integration/test_result_detail_honesty.py` | 12 passed |
| `tests/integration/test_honest_verdicts.py` | 13 passed |
| `tests/integration/security/test_authorization.py` | 89 passed |
| migration / schema / alembic selection | 133 passed |
| **Full suite** | **1235 passed** |

`ruff check` and `ruff format --check` are clean on every file M10 added or
modified — confirmed by running them against the explicit file list, not
against a directory that would have mixed in pre-existing noise.

The repository is *not* globally ruff-clean. `ruff check .` reports **121**
pre-existing errors, none of them in a file M10 touched: 68 in `malguard/db`
(19 in `malguard/db/models/*`), 10 in `tests/unit`, 9 in `malguard/analyzers`,
and a notebook. `ruff format --check .` would reformat 117 files. That backlog
is M11's job, not M10's — reformatting it here would have produced a diff
spanning the whole codebase and buried the M10 change.

## 8. Protected artifacts

All verified byte-identical after M10. Nothing was imported into the production
database; migration verification ran only against isolated test storage.

| File | SHA-256 |
| --- | --- |
| `data/analyses.json` | `74dbd433eb08f341f8e1d951d978715f400143fcfcf633ded1db34d38d4401ea` |
| `data/malguard.db` | `8f00cad919e2f3aefdc4125b401e570d3d1674b0a6bd81e50a8fac8a98be6d61` |
| `models/xgboost_v1.0.joblib` | `a763c06f3bc03798d6916c335422baa17e650c7a3889a110cf706e7fc58c7ab8` |
| `models/lightgbm_v1.0.joblib` | `71cea658cb6f875882965f107915a1be33e2d88c6aaeccdb636f75a091ded5fe` |
| `models/random_forest_v1.0.joblib` | `9925e613ed71f1e01e8462af0d953597afaf3410d9034e0f0d1cee28e0d19ebd` |
| `models/xgboost_v1.0.json` | `28639dddf77f7c0f8c1d779782d6eff5d6f41df46489f508930dcf95e8bf309f` |
| `models/lightgbm_v1.0.json` | `d5ca9b9efd45db55ce7ad4dfcaf776c11ce63be399392a8c746aa49d239e98c6` |
| `models/random_forest_v1.0.json` | `4ee670e883ebdfccb3171a514a25674aa1de8e5e8738bac0e45b550cbb15baf3` |

## 9. Carried forward, unresolved

- **FE-14** — CDN assets not vendored; G10's offline clause unmet;
  `style-src` still permits `'unsafe-inline'`.
- **Browser verification** — not performed. See §5.
- **History at scale untested** — every history test runs against a database
  with a handful of rows. Pagination, facet counts and the past-the-end state
  are correct by construction and by unit test, but have not been exercised
  against a realistically sized history, which is the only way to catch a
  counting or performance error that a five-row fixture cannot.
- **Production history still unimported** — `data/malguard.db` holds zero
  analysis rows; the 152 protected records remain in JSON. Importing them
  requires explicit authorisation and is a separate task.
- **No accuracy claims.** No labelled PE evaluation set exists locally; the
  six-format historical metrics remain unverified and withheld. Retraining
  remains unauthorised.
- **`train_universal.py` test-AUC selection** is still defective. Untouched
  here; fixing it is not M10 work.

## 10. M11

Not started, and M10 does not authorise starting it. Note for whoever does:
M11's gate is `ruff check .` and `mypy malguard` clean, and the repository
carries 121 pre-existing ruff errors (68 of them in `malguard/db`) plus 117
files that would be reformatted — that backlog is now the first concrete thing
M11 has to deal with, and `mypy` has never been run against this tree.
