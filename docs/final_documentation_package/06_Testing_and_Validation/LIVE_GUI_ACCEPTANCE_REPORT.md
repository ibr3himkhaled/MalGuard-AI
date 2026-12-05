# Live GUI Acceptance — Signature-First File-Type Validation

**Decision: `LIVE_GUI_ACCEPTANCE_PASSED`**

Every available scenario was exercised through the *real browser interface* — the
rendered pages, the real login form, the real `<input type="file">` and the product's
own upload, progress, result, history and detail views — on a disposable instance.
Nothing in the product required a change; no failure was reclassified to force a pass.

| | |
|---|---|
| Baseline commit | `bd8673275fe4588468618a656267bb987915c0f9` (signature-first file-type detection with pre-inference gating) |
| Branch / push | `main`, not pushed |
| Active production model | `xgboost` v1.0, universal (served for APK, PDF, PE) |
| Window | 2026-10-18 20:03:32 → 20:04:26 (+03:00) |

---

## 1. Credential hygiene (found, then fixed)

`scripts/verify_real_file_validation.py` was inspected before any runtime work and
carried a hardcoded test-account password. It was remediated before this sprint started:

- the username and password now come from the `MALGUARD_VALIDATION_USER` /
  `MALGUARD_VALIDATION_PASSWORD` environment variables, and the script aborts with a
  message naming the missing variable (no secret is ever echoed);
- the failed-login path no longer prints the response body, which could carry tokens.

The remediation is part of the commit for this sprint. No credential appears in this
report, in the machine-readable record, in any committed file, or on the terminal.
The browser fixture account used for the GUI run is the disposable one declared in
`scripts/seed_browser_env.py`; it exists only inside the scratch store this run created.

## 2. Tested application entry point

The instance was started exactly as the repository's M10.1 browser verification does:

- `uvicorn malguard.api.server:app --host 127.0.0.1 --port <auto>` (log level `warning`),
  reached through the same helper (`scripts/verify_browser_workflows.py`) the repository
  already uses;
- `alembic upgrade head` first, then `scripts/seed_browser_env.py` seeded the fixture:
  two disposable users and 60 synthetic analyses, all risk levels, an unscored row, a
  failed row, and enough rows for paging;
- the health endpoint was live before the first browser step (`{"status": "alive"}`).

## 3. Isolated test store

Data, uploads, the Chrome profile and screenshots live in a fresh scratch run
directory **outside the repository** (`E:/MalGuard-data/live_gui_acceptance/run-20261018T200332`).
The database and both credential stores were redirected to it and guarded
(`MALGUARD_REQUIRE_DISPOSABLE_DB=1`, `MALGUARD_REQUIRE_DISPOSABLE_STORES=1`), so the
production database, `models/` artifacts and the normal user data were never opened for
writing. No secret values are recorded anywhere.

## 4. Browser / tool

Playwright is the repository's intended browser tool but is **not installed** here, and
installing a browser framework was out of scope. The run instead drove the system
**Google Chrome** headlessly over the **Chrome DevTools Protocol** (`websockets` is
already a uvicorn dependency — zero new packages). That is a real browser rendering the
real frontend: navigation, the real login form, `DOM.setFileInputFiles` for the real
file input (the same mechanism Playwright uses), real clicks, real polling of the
application's own endpoints. HTTP traffic was only *observed on the way through* as
evidence — no case was satisfied by an out-of-browser API call. Screenshots were taken
per step (14 total, in the scratch directory).

## 5. Samples (hash-verified before reuse)

Staged samples were re-hashed and matched the staged validation record exactly; nothing
was re-downloaded. S6 is a negative control built locally during the run.

| Case | File | Bytes | SHA-256 | Provenance |
|---|---|---|---|---|
| S1 | app-release.apk | 2,442,596 | `d5fae6c7646bbc736daa4b7a9341543eb2e1911416bd714e0196f0561e0369b2` | locally built Android release APK |
| S2 | 0001-pdf.pdf | 1,461,493 | `3f7a8798847f5007989069a05345101d137afcc1e971bc69dbc9fc8f5615b886` | staged PDF sample |
| S3 | where.exe | 61,440 | `ade557dd65848c5cf6565913cf6e01cf5c9a8033f0d784c4d6932394958d743e` | genuine Microsoft System32 PE (never executed) |
| S4 | notreally.pdf | 220 | `6c86ebcd045ae3ae282d23cf2e02db67af9e3df60e801b479110426f2c7b7ce0` | synthetic plain-text negative control, renamed .pdf |
| S5 | empty.pdf | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | empty-file negative control |
| S6 | zip-renamed.pdf | 265 | `8bf494301f7f474b0b058bda605bc610aacd487ba3acc1f8a325b44cd580b3ad` | ZIP container renamed .pdf, built locally with two text entries |

Raw samples remain outside the repo; none were executed, rendered or expanded.

## 6. Observed browser workflow

Supporting checks, all through the rendered UI:

- **Login:** the form submits to the app's own endpoint (HTTP 200), the dashboard renders
  its authenticated marker ("Files Analyzed"), and the session cookie is present.
  5.0 s.
- **Upload screen renders:** form, real file input, drop zone, hidden progress panel, all
  present at `/dashboard/upload`.
- **Recovery:** every later case re-opened the upload screen in a fresh tab and the
  pending-analysis reload prompt was handled without corrupting state; the server stayed
  healthy after every rejection (`{"status": "alive"}` at the end).
- **History:** 50 rows render; detail pages open from history with HTTP 200; no leak
  markers on any rendered page.

## 7. The six cases (browser-driven results)

| Case | Expected | Detected (shown in UI) | Upload HTTP | Verdict shown | Model score shown | Risk score | Result |
|---|---|---|---|---|---|---|---|
| S1 valid APK | apk | `APK` | 200 | `Malicious` | **65.7 %** (xgboost v1.0) | 36.1 | **pass** |
| S2 valid PDF | pdf | `PDF` | 200 | `Benign` | **1.1 %** (xgboost v1.0) | 19.5 | **pass** |
| S3 real PE | pe | `PE` | 200 | `Inconclusive` | withheld — *no active PE model* | — | **pass** |
| S4 text-as-.pdf | reject | not classified | **422** | — | none | — | **pass** |
| S5 empty .pdf | reject | not classified | **422** | — | none | — | **pass** |
| S6 ZIP as .pdf | archive | `ARCHIVE` | 200 | `Inconclusive` | withheld — *universal model not trained on archive* | — | **pass** |

Highlights per case:

- **S1/S2 — production ML honestly attributed.** The result page names the model as
  *xgboost v1.0* and the capability line reads "Served for APK, PDF, PE; measured per
  format for APK, PDF only." Nothing claims a dedicated PDF model was used (none exists);
  recorded `model_name == xgboost` on every scored page. Model score, "Risk Factors
  Breakdown" with signed contributions and "Score basis" all render.
- **S3 — experimental candidates really blocked in the browser path.** The server log of
  this very run shows the PE routing decision refusing the inactive `win64_candidate
  v0.1.0` ("`is_active=false` … not invoked for scoring until it has been explicitly
  activated; static analysis stands and no probability was produced"). The page shows an
  inconclusive verdict, "Model: none", and the PE-declined explanation — no probability
  anywhere.
- **S4/S5 — the fix works as a user experiences it.** The upload is refused with HTTP 422,
  the notice on the page reads "Analysis could not be started" followed by the
  validation reason (S4: no `%PDF` header; S5: empty upload), no `analysis_id` is created,
  and neither file name appears anywhere in history.
- **S6 — extension never overrides signature.** A `.pdf` upload containing a real ZIP is
  recognized as ARCHIVE by the app's own UI, is never routed to PDF ML (the log shows the
  archive rejection from the universal model), and renders the archive's static,
  inconclusive contract.

## 8. Result presentation & honesty

For every scored page the check "UI shows a model score ⇔ backend recorded a confidence"
held, and the page/model attribution matched the recorded model. For every withheld page
(no confidence recorded) the UI showed **no** model score. Inconclusive is presented as
inconclusive, never as benign; "come from static analysis" wording is rendered for the
unscored contracts. A leak scan of every rendered page found no stack traces, no internal
error text, no database paths, no store file names, no CSRF/session material, and no
local scratch paths.

## 9. History & recovery

- Successful analyses (S1, S2, S3, S6) all appear in `/dashboard/history`.
- Rejected uploads (`notreally.pdf`, `empty.pdf`) appear in **no** history row, so no
  misleading "completed" records exist.
- Opening a detail page from history: HTTP 200, full result renders, no cross-user rows,
  no exception content.
- Server responsive after all cases; later cases reused the browser without glitches.

## 10. Failures found and fixes

Three defects were found and fixed — **all in this sprint's own test harness, none in the
product**:

1. `Page.close()` used `ws.closed`, removed in `websockets` 16 → the first full run
   aborted after the upload-screen check. Fixed to close defensively.
2. The terminal poll's response body raced the page navigation to the result view, so
   S1/S2 evidence initially read a stale poll body (`ml_confidence null`) although the
   rendered page already showed a model score. Fixed: analyze-response bodies are
   captured the moment they arrive, the terminal body is selected by status, and an
   in-page same-origin fetch is the fallback.
3. Detail-page facts were read mid-navigation during the history→detail click. Fixed with
   a bounded retry that requires readable content.

### Focused verification performed

- `ruff check scripts/live_gui_acceptance.py scripts/verify_real_file_validation.py` →
  **"All checks passed!"** (both are the only touched Python files; no product code was
  touched, so no product test batch was required beyond the checks below).
- The product behaviors exercised here are the ones already covered by the committed
  regression batch of the previous sprint (181 passed), which this sprint reproduced
  through the browser rather than the API.

## 11. Production safety

- Active `models/xgboost_v1.0.joblib` sha256
  `a763c06f3bc03798d6916c335422baa17e650c7a3889a110cf706e7fc58c7ab8` and sidecar
  `77ada6cbeb4d92f0dd4c21d572f990c38d819a95c3b53f68538a3a61f4780769` — **unchanged**
  (recomputed, not assumed).
- No model training, activation, schema or routing change; no Docker/CI change; no
  database migration beyond the disposable scratch instance.
- No raw sample, no screenshot, no credential store, and no test database is inside the
  repository; nothing was committed of those.

## 12. Git

- Committed in this sprint: this report, `experiments/live_gui_acceptance.json`, the new
  browser harness `scripts/live_gui_acceptance.py`, and the now-credential-free
  `scripts/verify_real_file_validation.py`.
- **No push to origin.** The application, models, and user data outside the scratch store
  were untouched.

## 13. Remaining limitations

- The workflow was driven through the real system Chrome over CDP, not by a human's
  hand — the same automation mechanism the repository's Playwright scripts would use; a
  small human-in-the-loop pass may still be worthwhile.
- Single engine (Chrome) at a 1440×900 headless viewport; keyboard-only and
  small-viewport flows were not exercised.
- S6 used a locally built ZIP container renamed to `.pdf`; the 121 MB staged corpus
  archive was not re-uploaded through the browser this sprint (volume/time), though the
  identical signature path is what the app used here and in the prior API validation.
- PE ML remains withheld by design — this run documents the static/inconclusive contract,
  not a new capability; no PE-capable model became active.
- The failed-login banner, signup, model registry page, and report filtering were outside
  the six-case limit and remain untested in this sprint.
- S1's APK sample provenance is still the locally built release artifact rather than a
  curated malware corpus (unchanged from the earlier validation); verdict classification
  itself is not the acceptance target of this exercise.
