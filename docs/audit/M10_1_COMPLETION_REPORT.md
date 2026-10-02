# M10.1 Completion Report -- Frontend Completion, Recovery & Hardening

**Date:** 2026-09-29
**Gate:** G10 closed -- 4 of 4 clauses met
**Full suite:** 1322 passed, 1684 warnings
**Browser:** 6/6 pages offline; 55/55 workflow checks at 10,000 rows; 0 external
requests; no page errors
**Production:** `data/malguard.db` and `data/users.json` unchanged by hash
across every operation

---

## 1. Summary

M10 closed 3 of its 4 gate clauses and left the fourth blocked on FE-14, the CDN
vendoring task. M10.1 delivered FE-14, verified the result in a real browser,
and in the course of doing so found and fixed defects that the roadmap had not
anticipated -- including one that would have broken the first genuine
production migration, and three presentation defects that had been silently
broken all along.

The most useful outcome is not any single fix. It is that the real-browser run
found bugs which **every other verification layer had already passed**: the
Node harness was 17/17, the template scan was clean, the server-rendered
assertions were green, and the upload page's resume-pending path, the
dashboard's charts, and every data bar on the result page were broken. Only
execution order -- and, for the bars, measuring what a browser actually painted
-- exposed them. The third of these is the sharpest lesson in the milestone: the
page showed a correct number beside a bar that was never drawn, and nothing
anywhere asserted that a bar existed.

The follow-up work in this report also found and fixed two defects of its own,
both in code written earlier the same day: a bearer-authenticated request
clobbered a live session's CSRF cookie, and a test fixture still encoded a
verdict rule that had since been made authoritative.

## 2. Gate G10

| Clause | M10 (2026-09-28) | M10.1 (2026-09-29) |
| --- | --- | --- |
| History paginates and filters server-side | Met | Met |
| No `Math.random` in templates | Met | Met |
| Risk explanation rendered | Met | Met |
| Renders with the network disabled | **Not met -- blocked on FE-14** | **Met** |

The fourth clause is met on its own terms: the dashboard and five other
authenticated pages return 200 and render fully with every non-`127.0.0.1`
request aborted, and **zero** external requests were observed.

## 3. FE-14 -- external dependencies vendored

| Was | Now |
| --- | --- |
| `cdn.tailwindcss.com` (Play CDN, runtime DOM rewrite) | compiled `static/css/app.css` |
| `cdn.jsdelivr.net/.../chart.js@4.4.1` | `static/vendor/chartjs/chart.umd.min.js` (205,361 bytes) |
| Google Fonts `Inter` + transitive gstatic | two self-hosted variable subsets, `wght 100..900` |
| CSP `style-src`/`font-src` permitting CDNs | all three origin tuples empty; `script-src` is `'self'` + nonce |

`login.html` was migrated too. It does not extend `base.html` and carries its own
asset tags, so a pass touching only `base.html` would have left the login page
broken offline.

Vendoring also exposed a **tree-shaking bug**: the Play CDN found risk colour
classes by watching the live DOM, so `class="risk-{{ r.risk_level }}"` always
worked. A build-time scanner strips the Jinja expression and never sees the
finished class name, so the first compiled build silently dropped all four risk
colours -- every risk level would have rendered in default text colour with no
failing test. Those rules now sit outside every `@layer`, and two build checks
guard them.

## 4. The real-browser run

`scripts/verify_browser_offline.py` creates a disposable data directory, migrates
and seeds it, launches uvicorn on a free port, and drives real Chrome
(Playwright 1.56.0, `channel="chrome"`) through a real login.

| Check | Result |
| --- | --- |
| Login via the real form | 200 |
| `/dashboard`, `/upload`, `/models`, `/reports`, `/history`, `/about` | all 200, non-empty |
| External requests | **0** |
| All 6 re-rendered with external origins blocked | 6/6 at 200, CSS applied |
| `Chart.getChart()` on both canvases | both bound; 18,458 and 36,880 painted pixels |
| Console errors | 1 (the expected pre-login 401) |

### Three bugs it found

**`MG.recallPending()` threw on every upload page load.** `base.html` emitted
`{% block extra_scripts %}` *before* `app.js`. `upload.html` opens with
`var MG = window.MalGuard;`, so `MG` was `undefined` and
`MG.recallPending()` raised `Cannot read properties of undefined`. The
resume-a-pending-upload path never worked; the rest of the page still rendered,
so nothing looked broken. Fixed by moving `app.js` ahead of the block.

**The dashboard charts never drew.** Chart.js is `defer`red and therefore runs
*after* parsing, while `index.html` called `new Chart(...)` inline during
parsing -- `Chart is not defined`. The tables beside the charts had data, so the
page looked healthy. Fixed with a `DOMContentLoaded` wrapper and a
`typeof Chart` guard.

**Every data bar on the result page was never drawn.** The additivity and
feature-importance bars carried their width in `style="width: N%"` attributes.
Those were the last reason `style-src` retained `'unsafe-inline'` -- but a nonce
is present in `style-src`, and per CSP a nonce causes `'unsafe-inline'` to be
**ignored**. The header advertised a permission it did not grant, and the
attributes it was written for were refused. Each bar fell back to its default
width: measured in Chrome, 30 bars collapsed to two widths, 0 and 100%. The
numbers beside the bars were correct, so the page showed a correct value next to
a bar that was not there.

This is the one of the three that no static check could have caught. The markup
was valid, the header was if anything stricter than a reader would assume, and
no assertion anywhere claimed a bar was drawn. The widths are per-row values, so
neither a Tailwind arbitrary-value class nor a safelist can express them; they
now ride in a per-request nonce'd `<style>` block, which is what the nonce is
for, and `STYLE_REQUIRES_UNSAFE_INLINE` is `False`.

The workflow check that found it does not assert "the bar is non-zero", which
would pass for a bar painted at the wrong value. It compares each bar's painted
width against the share its own rule declares, and separately requires each bar
family to be proportional rather than all-or-nothing. Worst drift is 0.02px.

The first two are pinned by `tests/integration/test_frontend_script_order.py`
(9 tests). The first draft of that file matched `DOMContentLoaded` **in a
comment**, so reverting the fix still passed; it was tightened to strip JS
comments before matching, and both bugs were then confirmed to fail when
reintroduced. The third is pinned by two static tests in
`tests/integration/security/test_security_headers.py` -- no template may carry a
`style=` attribute, and every `<style>` element must carry a nonce -- plus the
browser measurement. Both static tests were confirmed to fail when an inline
attribute was reintroduced, and `test_style_src_never_permits_inline_style` when
`STYLE_REQUIRES_UNSAFE_INLINE` was flipped back to `True`.

### Workflow coverage at scale

`scripts/verify_browser_workflows.py` is the second harness. It drives real
Chrome through the real upload form to a terminal state, the failed and
never-scored presentations, interrupted-upload recovery, session expiry and
re-login, two role-scoped sessions live at once, and history filtering, deep
pages, a page past the end, a malformed bookmark, and a literal `%` in a search
term. At `--scale 10000` it renders page 398 of ~403 and confirms the admin
total is the whole table while the analyst's is not.

Two harness defects were found and fixed while building it, both of which had
been passing: the admin-total expectation ignored the scale rows, so it could
only ever pass at fixture size; and the scale rows were seeded after the
fixture, which `benchmark_history.py` correctly refuses by refusing to mix runs.
Both were ordering problems in the harness, not the application.

A third was found only after the screenshots were actually looked at. Every
assertion in the harness passed while three of its eight screenshots were
byte-identical: `shot()` ignored which page it had been asked to photograph and
always captured the main admin page, so the file named for the analyst's
history showed the admin's, and the one named for a filtered view had been taken
after a loop that left the browser on `?page_size=99999`. The checks had been
querying the right pages all along, which is precisely why nothing failed — the
evidence was wrong while the evidence's own tests were green.

That is the same shape as the three defects above, one level up: correct
answers to the questions asked, and a shipped artifact that did not correspond
to any of them. A screenshot filed under a name it does not show is worse than
no screenshot, because it is believed. `shot()` now takes the page explicitly,
the filtered view is captured on the filter that was just asserted, and
`tests/integration/test_browser_workflow_evidence.py` fails the build on an
undeclared duplicate screenshot — declaring the one duplicate pair that is real
(`admin_history` and `auth_expiry_recovered_history` are the same page, because
re-login after expiry returns to the history the user was on) with a reason.
Both result JSONs were given the same treatment: each now records its own
pass/fail verdict, decided before it is written, because a result file whose
verdict the reader must re-derive is not evidence.

## 5. Database incident and recovery

A seed script had written synthetic rows into production. Recovery was
rehearsed on copies, then applied by moving the contaminated file aside and
installing a verified copy via same-volume rename. The original was never
modified in place.

| Artifact | SHA-256 |
| --- | --- |
| Recovered production (606,208 bytes, rev `8c1d4f2a9b30`) | `06f2f6cc3b32708549ff9aea9edefcb67fc85db8df6b94633738d0c16d964949` |
| Pre-recovery backup, verified | `3f996ee5f16da288857f7172398bfcc78f69d336d30b4ca965b868821c6935b0` |
| Contaminated file, preserved | `4bcf2bb152e6ec7eeba81794b3921dd5d7a4d0c8810601b4dcbe41a4468ba783` |

State: `integrity_check` ok, `foreign_key_check` clean, every application table
empty. Byte-identical restoration is impossible and is not claimed: SQLite file
layout depends on insertion and free-page history, so the original
`8f00cad9...` hash cannot be reproduced by any correct recovery.

**Production stays at M8.** `MALGUARD_MIGRATE_ON_STARTUP=false` is the shipped
default.

## 6. Migration defect -- the one that mattered

Rehearsing the M10 upgrade against a **populated** copy revealed that
`f1a7c93be204` rewrote `model_output` to `model_signal` *before* widening the
CHECK constraint permitting those values. The upgrade could never have succeeded
on a database with real evidence rows.

Because the recovery leaves no rows, production would not have surfaced this.
The failure would have appeared at the first genuine migration -- on a
non-empty, user-owned database, with no rehearsed rollback.

The migration now widens → rewrites → narrows; the downgrade is symmetric.
`tests/integration/test_migration_matrix.py` (12 tests) covers fresh install,
populated upgrade, downgrade, round-trip, and constraint enforcement, and
asserts the effective target matches the target actually applied. This defect is
the strongest argument in the project for rehearsing migrations on populated
copies rather than empty ones.

## 7. Credential-store isolation gap

Auth in this deployment is backed by `data/users.json`, not SQLite.
`--database` redirects the database, but the seed step still resolved its
credential store from the production data directory, so a **guarded** benchmark
wrote `browser-admin` and `browser-analyst` into production's `users.json` --
which would have let the application accept those accounts and skip first-run
initialisation.

`require_disposable_stores()` now refuses to proceed when the data directory
resolves to production. Both `scripts/seed_browser_env.py` and
`scripts/benchmark_history.py` pass through it. Redirecting
`MALGUARD_DATABASE_URL` alone was never sufficient, and `.env.example` now says
so.

Both accounts were deleted at the user's direction and `users.json` was emptied
(`users: []`), so first-run state is genuine. The seeded file is retained as
evidence (`.incident/20260929/users.json.SEEDED-ACCOUNTS.20260929T1019Z`,
SHA-256 `b072a8572e116bb02adc07570ef2a88108a7c254cef4fbfd7ed5e09e26151bea`).

## 8. Other fixes

- **Seed manifest credential leak.** `docs/frontend/_seed_manifest.json`
  contained seeded passwords inside the repository. Deleted; the seed now writes
  to `<MALGUARD_DATA_DIR>/_seed_manifest.json` and no longer writes passwords.
- **`MALGUARD_REQUIRE_DISPOSABLE_DB` semantics.** Previously it refused *every*
  target, which made it unusable. It now means "refuse production".
- **Stale-schema startup contract.** `Settings.migrate_on_startup` (default
  `false`): with it off the app starts on a stale schema and health reports
  `schema_current: false`, `ok: false`. 7 tests.
- **Seed timestamp bug.** `completed_at` preceded `started_at`. Now 60 rows have
  ordered timestamps and consistent durations. 13 tests.

## 9. Guarded 10,000-row history benchmark

| Scenario | p50 | p95 | max |
| --- | --- | --- | --- |
| Admin view | 26.4 ms | 27.8 ms | 46.7 ms |
| Ownership-scoped | 20.6 ms | 21.8 ms | 22.2 ms |
| Filtered | 17.6 ms | 19.8 ms | 31.4 ms |
| Search | 44.6 ms | 49.2 ms | 62.5 ms |
| Deep page 150 | 37.8 ms | 39.0 ms | 39.1 ms |
| Facets | 3.8 ms | 4.6 ms | 5.2 ms |

Insert of 10,000 rows took 119,659 ms. The unfiltered p95 passed the 500 ms
budget with margin.

## 10. Verification

| Layer | Count | Note |
| --- | --- | --- |
| Full suite | **1322 passed** | 1684 warnings |
| Database isolation | 27 | recovered hash pinned |
| Migration matrix | 12 | fresh, populated, downgrade, round-trip |
| Stale-schema startup | 7 | |
| Seed timestamps | 13 | |
| Frontend script order | 9 | **mutation-checked** |
| Security headers (CSP) | 20 | **mutation-checked** |
| CORS + CSRF | 32 | includes the bearer/session cookie regression |
| Upload polling (Node 26.5.0) | 17 | |
| Browser, six pages offline | 6/6 | 0 external requests, no page errors |
| Browser, workflows at 10,000 rows | 55/55 | deep page 398/403, 0 external requests, no page errors |
| Browser, screenshots | 8 | each shows the state its name claims; see below |
| Data bars, real Chrome | 30/30 | declared share vs painted width, worst drift 0.02px |
| Ruff check + format | clean | on every touched file |
| mypy | clean | on every touched file |

`data/malguard.db` after the final full run: SHA-256
`06f2f6cc3b32708549ff9aea9edefcb67fc85db8df6b94633738d0c16d964949`, 606,208
bytes, revision `8c1d4f2a9b30`, 0 analyses, `integrity_check` `ok`, foreign-key
check clean. `data/users.json` is
`cce7320178bd08a59cf2ca38badc85cab7d4c588da50d2f04fcdd230377620b9` and still
holds an empty user list. The three incident artifacts under `.incident/20260929/`
are unchanged.

## 11. Not done, and not claimed

- Migrating production to `f1a7c93be204` -- requires separate authorisation.
  The fixed migration is verified only on disposable databases.
- Creating the first-run administrator. Authenticated production routes remain
  unavailable until this is done legitimately.
- Browser verification covers rendering, chart drawing, data-bar widths,
  external-network independence, the terminal upload states, interrupted-upload
  recovery, dual role-scoped sessions, and populated history at 10,000 rows. It
  does **not** cover a real screen reader, or a genuinely unscored analysis
  produced through a real unsupported-format upload.
- `EVIDENCE_FEATURE_CONTRIBUTION` is still defined and unused in
  `malguard/common/constants.py`.
- Accessibility remains static-only: focus order, target sizes and screen-reader
  announcements are asserted from markup, not observed in a browser.
- The repo-wide lint and type baselines are not clean and this report does not
  claim they are: `ruff check .` reports 120 errors and `mypy malguard` reports
  27 in 9 files, all pre-existing and all outside the files this milestone
  touched. Every file changed here passes `ruff check`, `ruff format --check`
  and `mypy`.
- Browser verification is real but not exhaustive. It proves the states it
  drives; it does not prove anything about states it does not reach.

## 12. References

- `docs/frontend/BROWSER_VERIFICATION.md` -- the browser run and its limits
- `docs/frontend/BROWSER_WORKFLOW_RESULT.json` -- machine-readable workflow result
- `docs/frontend/BROWSER_VERIFICATION_RESULT.json` -- machine-readable result
- `docs/frontend/screenshots/` -- captured states, checked by
  `tests/integration/test_browser_workflow_evidence.py`
- `docs/audit/DATABASE_INCIDENT_REPORT.md` -- incident, resolution, second incident
- `docs/audit/DATABASE_ISOLATION_FIX.md` -- the isolation contract
- `docs/audit/DATABASE_RECOVERY_PROPOSAL.md` -- recovery rationale and execution
- `M10_COMPLETION_REPORT.md` -- the preceding milestone
