# Browser Verification Status

Scope: FE-16 accessibility pass, FE-19 consistent error/loading states, and the
final clause of Gate G10 — "dashboard renders with the network disabled".

## Summary

| Property | Verified | How |
| --- | --- | --- |
| Upload polling state machine (17 cases) | **Yes** | Node v26.5.0 harness driving `app.js` |
| Server-rendered HTML per state | **Yes** | pytest + TestClient, real templates |
| No inline event handlers (CSP-compatible) | **Yes** | template scan in `test_dashboard_rendering.py` |
| Keyboard/label structure of upload controls | **Yes, static** | attribute assertions only |
| **Rendering in a real browser** | **Yes — 6/6 pages, 200** | Playwright 1.56.0 + Chrome 153.0.8010.36, `scripts/verify_browser_offline.py` |
| **Renders with the network disabled** | **Yes — 6/6 pages, 200** | every non-`127.0.0.1` request aborted; 0 external requests observed |
| Dashboard charts actually draw | **Yes** | `Chart.getChart()` bound, 18,458 / 36,880 painted pixels read back |
| Data bars paint their declared width | **Yes** | real Chrome, declared share vs painted width, worst drift 0.02px |
| Workflows at 10,000 rows | **Yes** | `scripts/verify_browser_workflows.py --scale 10000`, 55/55 checks, 0 external requests, no page errors |

The browser run happened, and it found three real defects that every other
verification layer had passed: the two script-load-order bugs below, and the
additivity/importance bars never being drawn at all. See "The browser run found
two silent bugs" (the load-order pair) and "The bars that were never drawn".

## What the JavaScript testing actually is

`tests/integration/test_upload_progress.py` (17 tests) extracts
`MalGuard.trackAnalysis` from `malguard/dashboard/static/js/app.js`, runs it
under `node v26.5.0` with a stubbed `fetch` and `sessionStorage`, and asserts
the returned outcome. It covers: completion, engine failure, exceeding the slow
threshold, exhausting the poll budget, transient 5xx, and the fatal statuses
that must not be retried.

This is real evidence about the polling logic. It is **not** evidence about the
page. Specifically, none of it exercises:

- CSS layout, or whether the state banner is legible or overlaps anything;
- `Tailwind Play CDN` class generation — that is a build-time transform of the
  class names, and the harness renders no DOM;
- focus order, screen-reader announcements, or colour contrast;
- the upload `<form>` submitting through the real `csrfFetch` path, which
  redirects to `/login` on a `401` — the harness stubs `fetch` and never
  follows a redirect;
- timing as a user experiences it, only as the state machine models it.

If the Node harness reports 17 passes, the correct claim is "the polling state
machine is correct under test". Any stronger claim would be unsupported.

The tests `skip` when `node` is absent, so the Python suite has no hard
dependency on it. That is a convenience for other developers, but it also means
a green Python run does **not** imply the JavaScript was exercised. On this
machine Node is present, so the 17 cases did run.

## The accessibility pass is static

FE-16 was covered by asserting the *markup*: that every control has an
accessible name, that the progress region carries `role="status"` /
`aria-live`, that the busy state sets `aria-busy` and disables the submit
button, and that no focusable control is left in a state where activating it
does nothing. These are assertions on attributes, which catch a missing label
or a removed `aria-live`.

They cannot catch a WCAG failure of consequence — 1.4.3 contrast on a
generated Tailwind class, a 2.5.8 target size, a 2.4.7 focus-visible outline
that the stylesheet removes, or a screen-reader announcement that is verbose
enough to be useless. Those need a real browser and, for the last one, a real
screen reader.

## The network-disabled condition — source level (M10.1)

G10 requires the dashboard to render with the network off. **Both the source-level
precondition and the browser confirmation are now met** — see "The browser run"
below. The FE-14 work is recorded first, then the browser result, then the two
bugs the browser run found.

### What FE-14 delivered

| Was | Now | Evidence |
| --- | --- | --- |
| `<script src="https://cdn.tailwindcss.com">` (Play CDN, runtime DOM rewrite) | compiled `static/css/app.css` | `tailwind.config.js` pins Tailwind 3.4.17; `check_frontend_classes.py` |
| `<script src="https://cdn.jsdelivr.net/.../chart.js@4.4.1">` | `static/vendor/chartjs/chart.umd.min.js`, 205,361 bytes, SHA-256 `089cbc3f…d5bce22` | `check_risk_level_classes.py`, `TestNoExternalRuntimeReferences` |
| Google Fonts `css2?family=Inter:wght@400…800` + transitive gstatic | two self-hosted variable subsets, `wght 100..900` | `@font-face` in `malguard.src.css`; fontTools confirms the axis |
| `style-src` allowed `cdn.tailwindcss.com`, `fonts.googleapis.com`; `font-src` allowed `fonts.gstatic.com` | all three origin tuples are **empty**; `script-src` is exactly `'self'` + nonce | `test_no_external_origin_is_permitted`, `test_the_vendored_assets_are_the_only_script_and_style_sources` |

`login.html` was migrated as well. It does not extend `base.html` and carries its
own asset tags, so a pass that touched only `base.html` would have left the login
page broken offline — the exact failure mode this document previously warned
about. It no longer does.

`TestNoExternalRuntimeReferences` now fails the build if any template or JS file
regains an external URL, and also if a template references a `/static/...` path
that does not exist. Both directions were confirmed by deliberately breaking
each and watching the test fail: injecting a `<script src="https://cdn.jsdelivr.net/...">`
and deleting `app.css`.

### The tree-shaking bug this exposed

Worth recording, because it is invisible to review and to the unit tests.

`index.html` and `reports.html` compose the risk colour as
`class="risk-{{ r.risk_level }}"`. The Play CDN found those classes by watching
the live DOM at runtime, so the colours had always worked. A build-time scanner
does the opposite: it strips the Jinja expression and never sees the finished
class name. The **first compiled build silently dropped all four** of
`.risk-critical`, `.risk-high`, `.risk-medium`, `.risk-low` — every risk level
would have rendered in the default text colour, with no test failing and no
browser showing a visible "error".

Three things now prevent a repeat: those rules sit outside every `@layer` in
`malguard.src.css` (Tailwind tree-shakes layered rules it cannot see in content);
`check_risk_level_classes.py` fails the build if any of the four is missing; and
`check_frontend_classes.py` replaces Jinja with a sentinel rather than a space,
so a composed class is recognised as composed instead of being reported as the
bogus token `risk-`.

### The bars that were never drawn

The last `style-src 'unsafe-inline'` exception — three `style="width: N%"`
attributes in `analysis_detail.html` for the per-finding additivity and
feature-importance bars — turned out to be a live defect rather than a documented
trade-off.

A nonce appears in `style-src`, and per CSP a nonce causes `'unsafe-inline'` to
be **ignored**. So the header advertised a permission it did not grant, and the
three attributes it was written for were refused. The page still rendered, the
numbers beside the bars were still correct, and every bar fell back to its
default width: the additivity and importance charts showed a value with nothing
behind it. Measured in Chrome, 30 bars collapsed to two distinct widths, 0 and
100%.

Nothing in the static or unit layers could have caught it. The markup was valid
HTML, the header was if anything stricter than a reader would assume, and no
assertion anywhere claimed a bar was drawn. It took measuring the real painted
width of a real bar in a real browser to find.

The widths are per-row values, so neither a Tailwind arbitrary-value class nor a
safelist can express them — the build-time scanner strips the Jinja, and a
safelist cannot enumerate every finding. They now ride in a per-request
`<style nonce="...">` block, which is exactly what the nonce is for, and
`STYLE_REQUIRES_UNSAFE_INLINE` is `False`. `style-src` is now `'self'` plus a
nonce, with no exception.

The workflow check that found it is deliberately not "is the bar non-zero": that
would pass for a bar painted at the wrong value. It compares each bar's painted
width against the share its own rule declares
(`data bars honour their declared width`, worst drift 0.02px) and separately
requires each bar family to be proportional rather than all-or-nothing. Two
static tests now stop it regressing: no template may carry a `style=` attribute,
and every `<style>` element must carry a nonce.

### The browser run

`scripts/verify_browser_offline.py` creates a disposable data directory, runs
`alembic upgrade head`, seeds it via `scripts/seed_browser_env.py`, launches
uvicorn on a free port, drives real Chrome with `channel="chrome"`, logs in
through the real form, and visits six authenticated pages. Nothing touches
production: the script sets `MALGUARD_DATA_DIR`,
`MALGUARD_REQUIRE_DISPOSABLE_DB=1`, and
`MALGUARD_REQUIRE_DISPOSABLE_STORES=1`, and refuses to start without the
disposable guards agreeing. Machine-readable output is written to
`BROWSER_VERIFICATION_RESULT.json`.

| Check | Result |
| --- | --- |
| Login via the real form | 200; `POST /api/v1/auth/login` → 200, then `/dashboard` → 200 |
| `/dashboard`, `/upload`, `/models`, `/reports`, `/history`, `/about` | all 200 with non-empty body text |
| External requests observed | **0** |
| Every page re-rendered with all non-`127.0.0.1` requests aborted | 6/6 at 200, CSS applied, no new console errors |
| `Chart.getChart()` on both canvases | both bound; 18,458 and 36,880 non-transparent pixels read back |
| Console errors | 1, the expected pre-login `401` from the auth probe |
| Production `malguard.db` / `users.json` | SHA-256 unchanged by the run |

The pixel counts are a smoke signal, not a threshold: they depend on the seeded
data and the canvas width, so they move between runs. The assertion is that each
canvas is bound and has painted a non-zero number of pixels; quoting an exact
count in a report invites the next reader to treat a drifting number as a
regression. Both evidence JSONs now record their own pass/fail verdict for the
same reason — a result file whose verdict the reader has to re-derive is not
evidence.

`scripts/verify_browser_workflows.py` is the second browser harness, and covers
what the page-visiting run cannot: it drives a complete upload through the real
form, the failed and never-scored presentations, interrupted-upload recovery,
session expiry and re-login, two role-scoped sessions live at once, and history
filtering, deep pages, a page past the end, a malformed bookmark, and a literal
`%` in a search term. It aborts every non-`127.0.0.1` request at the driver and
fails on any external request or page error.

| Run | Result |
| --- | --- |
| Small fixture | 55/55 checks, 0 external requests, no page errors |
| `--scale 10000` | 55/55 checks, `SCALE RESULT: PASS`, unfiltered p95 30.8 ms against a 500 ms budget, page 398 of ~403 rendered, 0 external requests, no page errors |
| Data bars, both runs | 30 of 30 matched a declared width rule; worst drift between declared share and painted width 0.02px |
| Production `malguard.db` | SHA-256 `06f2f6cc…d964949`, revision `8c1d4f2a9b30`, 0 analyses — unchanged by both runs |

Two harness defects were found and fixed while building this, both of which had
been passing: the admin-total expectation ignored the scale rows (so it could
only ever pass at fixture size), and the scale rows were seeded *after* the
fixture, which `benchmark_history.py` correctly refuses by refusing to mix runs.
Both were ordering problems in the harness, not the application.

### On what "offline" means here

The run reports two different conditions, and only one of them is a pass/fail
input:

- **Non-`127.0.0.1` requests aborted** — this is the meaningful test of G10's
  clause. All six pages still render 200 with local CSS applied. The app is
  self-contained.
- **`context.set_offline(True)`** — 0/6 pages load, and that is **expected, not
  a failure**. The app is served from `127.0.0.1`, so browser-level offline also
  cuts off the app's own server. Treating that as the requirement would be
  asserting that the page renders when nothing is serving it.

## The browser run found two silent bugs

Both bugs were present while the Node harness passed 17/17, while the template
scan passed, and while every server-rendered assertion passed. They were only
visible in a real browser, and both shared a shape worth recording: **the
markup, the URLs, and the rendered content were all correct; only the order in
which the browser executed scripts was wrong.** No static check of file contents
can see execution order.

**1. `MG.recallPending()` threw on every upload page load.**
`base.html` emitted `{% block extra_scripts %}` *before* `<script src="/static/js/app.js">`.
`upload.html` opens its inline script with `var MG = window.MalGuard;`, so `MG`
was `undefined` and `MG.recallPending()` raised
`Cannot read properties of undefined (reading 'recallPending')` on every load.
The resume-a-pending-upload path — the reason `app.js` exports `rememberPending`
/ `recallPending` / `forgetPending` at all — never worked. The rest of the page
still rendered, so nothing looked broken. Fixed by moving `app.js` ahead of the
block.

**2. The dashboard's two charts never drew.**
Chart.js is loaded with `defer`, which means it executes *after* the document is
parsed. `index.html` called `new Chart(...)` inline, during parsing, so it threw
`Chart is not defined`. The tables beside the charts had data, so the page looked
healthy. Fixed by moving chart creation into `renderCharts()` and calling it from
`DOMContentLoaded` (with a `typeof Chart` guard and an immediate call if the
document is already past loading).

Both are now pinned by `tests/integration/test_frontend_script_order.py` (9
tests), which asserts the load-order relationship, that Chart.js is *still*
deferred (so a future "simplification" is noticed), that the `DOMContentLoaded`
listener is genuinely registered rather than merely mentioned, and that
`renderCharts` is actually invoked. Each assertion was confirmed to fail when its
bug is reintroduced — the first version of that file was not: it matched
`DOMContentLoaded` in a comment, so reverting the fix still passed, and it was
tightened to strip JS comments before matching.

## What the browser run did *not* cover

The run proves the pages render, that they render with the external network
unreachable, that the charts draw, and that the polling script's dependency on
`window.MalGuard` is satisfied. It does not prove:

1. **The terminal upload states in the UI** — completed, failed, slow, and
   retry-exhausted. The state machine is covered by the Node harness; the visual
   presentation of each banner is not. (The completed and failed presentations
   *are* now exercised end-to-end by `scripts/verify_browser_workflows.py`,
   driven by URL rather than by the upload path; slow and retry-exhausted are
   still only covered by the Node harness.)
2. **Upload-then-refresh recovery.** This is the code path bug 1 had disabled, so
   its repair is verified structurally (the ordering test and the clean console)
   rather than by driving an actual interrupted upload.
3. **Accessibility in a real browser.** Focus order, target sizes, contrast on
   generated classes, and screen-reader announcements remain static-only. These
   need a real browser plus a real screen reader.
4. **A genuinely unscored analysis** (an unsupported format) rendering the absent
   states in `RESULT_PRESENTATION.md` with no `0` and no bar. The workflow run
   checks an analysis the engine never scored for exactly this, but does not
   produce one through a real unsupported-format upload.

Items 1, 2 and 4 above were closed by `scripts/verify_browser_workflows.py`,
which drives real Chrome through the real form and the real login, against a
guarded disposable instance: a complete upload to a terminal state, the failed
and never-scored presentations, interrupted-upload recovery, session expiry and
re-login, two role-scoped sessions live at once checked at the rendered-row
level, and history filtering, deep pages, a page past the end, a malformed
bookmark and a literal `%` in a search term. At `--scale 10000` it also renders
page 398 of ~403 and confirms the admin total is the whole table while the
analyst's is not.

## Honest position

M10's JavaScript is unit-tested, its server-rendered output is regression-tested,
and the dashboard is verified in a real browser: six pages at 200, zero external
requests, both charts proven painted by reading pixels back, and the data bars
proven painted by comparing each bar's real width against the share its own rule
declares. The G10 network clause is met on its own terms — the app renders with
the external network unreachable.

The three bugs this work found are the argument against treating any of the
static layers as sufficient. All three were present while every one of them
passed. The two load-order bugs shared a shape: the markup, the URLs and the
rendered content were all correct, and only the order in which the browser
executed scripts was wrong — invisible to any check of file contents. The third
was worse, because the page rendered a correct number next to a bar that was
never drawn, and nothing asserted that the bar existed. The items still listed
under "What the browser run did *not* cover" are unverified, and should not be
claimed on this project's behalf.
