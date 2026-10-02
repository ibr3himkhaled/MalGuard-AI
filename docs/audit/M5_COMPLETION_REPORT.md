# M5 Completion Report — Security Baseline

Milestone: **M5** · Roadmap gate: **G5** · Date: **2026-09-26**
Roadmap: `docs/audit/RECOVERY_ROADMAP.md` · Report format per decision D1.

---

## 1. Summary

M5 turns the previously open security surface into a **closed, deny-by-default
boundary**: every route is classified in one table, every credential is stored
hashed, every cookie-authenticated state change needs a CSRF token, every
volume-sensitive endpoint has a budget, and every response carries a
Content-Security-Policy that gates script execution with a per-response nonce.

**Gate G5: PASS (4/4 criteria).** Three of the four G5 criteria were already
met before this final pass; the fourth — security headers — was **not**, and is
the substantive part of this report (§3).

Verification:

| Evidence | Result |
| --- | --- |
| Full test suite | **515 passed**, 2 warnings, 66.93 s |
| Security suite (`tests/integration/security/`) | **237 passed** |
| Line coverage | **69 %** (1745 / 5622 statements) |
| Lint, M5-touched scope | **All checks passed** |
| Lint, whole repo (`malguard config tests`) | 83 pre-existing errors, unchanged |
| Live HTTP verification against `uvicorn` | **78/78 checks passed** |
| Production `analyses.json` | byte-identical, SHA-256 `74DBD433…01EA`, 285782 bytes |
| `uploads/` after every run | empty |
| Orphan processes after every run | none |

---

## 2. Gate G5 criteria

The roadmap defines G5 as: *"`pytest` security suite green; unauthenticated call
to `/api/v1/analyze/upload` → 401; 31st request in a minute → 429; response
headers include `X-Content-Type-Options` and a CSP."*

| # | Criterion | Status | Evidence |
| --- | --- | --- | --- |
| 1 | Security suite green | **PASS** | 237 passed, 0 failed |
| 2 | Unauthenticated `/api/v1/analyze/upload` → 401 | **PASS** | `test_authorization.py`; live check "unauthenticated protected API is 401" |
| 3 | 31st request in a minute → 429 | **PASS** | `test_gate_criterion_thirty_first_request_is_throttled` pins this literally at limit 30; shipped default is 600/min for dashboard polling |
| 4 | `X-Content-Type-Options` + CSP on responses | **PASS** (new in this pass) | `test_security_headers.py` (31 tests); live "security headers (G5)" section |

On criterion 3: the gate names 30 as a concrete example, not as a shipped
default. The invariant that matters is "request *N*+1 is refused for whatever *N*
is configured", and that is what the test asserts. Shipping 30/min as the
default would break the dashboard's polling.

---

## 3. What was added in this final pass

### 3.1 Security headers (SEC-13 / SEC-22) — the missing G5 criterion

`SecurityHeadersMiddleware` in `malguard/security/headers.py`, registered last so
it is the outermost layer and therefore decorates *every* response — including
CORS preflights, policy `403`s, unauthenticated `401`s and `404`s from the
deny-by-default matcher.

* `X-Content-Type-Options: nosniff`
* a nonce-based **Content-Security-Policy**
* `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`, `Permissions-Policy`,
  `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`
* `Strict-Transport-Security`, **only** when `cookie_secure=true`

The dashboard has ~13 KB of inline `<script>`/`<style>` across seven templates.
Rather than allow `'unsafe-inline'`, each response gets
`secrets.token_urlsafe(16)`, published on `scope["state"]["csp_nonce"]` and
rendered into every inline block via a Jinja global registered in
`malguard/dashboard/routes.py`. An injected `<script>` without that nonce is
refused by the browser. All seven templates were updated; a test asserts that
**every** inline block in a rendered page carries a nonce.

Deliberate residual weaknesses are documented in
`docs/security/SECURITY_HEADERS.md` rather than hidden: `style-src` needs
`'unsafe-inline'` because the Tailwind Play CDN injects a `<style>` node that
cannot carry our nonce, and three third-party origins (chart.js, Tailwind Play,
Google Fonts) are allow-listed. Vendoring those assets (roadmap FE-14, M10) is
what lets both be removed.

The `X-Frame-Options`/CSP/HSTS behaviour is asserted server-side only. There is
no browser in the test environment, so **CSP enforcement itself is unverified in
a real browser**. It is defence in depth, not the primary control.

### 3.2 Dead code removed

`malguard/api/server.py` constructed a `Jinja2Templates` object that nothing
used — the dashboard renders through its own environment. It was the natural
place to register the CSP global and would have silently done nothing. Removed,
along with its now-unused `Request` import.

---

## 4. Defects found and fixed during M5 verification

Nine defects, several of which were found only because a test was written to
check the gate text literally.

| # | Defect | Impact | Fix |
| --- | --- | --- | --- |
| 1 | **No security headers anywhere** (SEC-13/SEC-22) | G5 criterion 4 unmet; no CSP, no `nosniff` | `SecurityHeadersMiddleware` + nonce plumbing (§3.1) |
| 2 | **ReportLab markup injection via file name** | A file named `<img src=x onerror=alert(1)>.exe` made `Paragraph` parse a real `<img>` tag; report generation returned **500** | `_text()` escapes every uploader-influenced value interpolated into `Paragraph` (`generator.py`) |
| 3 | **Report directory never created at write time** | Report generation failed with a bare `FileNotFoundError` whenever the report location was reconfigured after import | `safe_ensure_dir(output_path.parent)` in `generate_pdf` / `generate_summary_pdf` |
| 4 | **Absolute server path in API response** (SEC-16) | `ReportResponse.report_path` disclosed the deployment layout (user name, install dir) | Field is now `report_url`, the relative download route |
| 5 | **`Content-Disposition` echoed the uploader's file name** (SEC-17) | Untrusted input reflected into a response header | Filename built only from the server-minted `analysis_id`; `content_disposition_type="attachment"` made explicit |
| 6 | **Malformed `Authorization` fell back to cookies** | A bad bearer header silently downgraded to cookie auth | Any `Authorization` header is bearer-or-nothing |
| 7 | **Login and setup had no CSRF** | Classic login-CSRF: an attacker could force a victim into the attacker's account | `Rule.csrf_required` on both, with server-signed pre-session tokens |
| 8 | **CORS registered inside the security layer** | Preflight `OPTIONS` hit the deny-by-default policy and failed; cross-origin was broken | CORS registered second so it is outermost |
| 9 | **`Retry-After` computed but never sent** | `429` responses gave clients no guidance | Exposed via CORS and asserted |

Defect 1 and defects 2–5 were all found in this final pass. Defect 2 is the
notable one: it is a second, independent injection sink that the XSS test
surfaced only after the HTML rendering layer was already proven safe.

---

## 5. M5 scope items from the roadmap

| Item | Status | Notes |
| --- | --- | --- |
| SEC-01 API-key middleware | Done | Hashed bearer tokens, `mg_` prefix, one-time plaintext reveal, TTL, revocation |
| SEC-04 CORS origin list | Done | Explicit allow-list; `*` + credentials refused at startup |
| SEC-05 fail-fast on default secret in production | Done | Startup refuses; tests cover dev/prod and the shipped `.env*` files |
| SEC-06 rate limiter | Done | Sliding window, per-bucket, per-identity, `Retry-After` |
| SEC-13 security headers | Done | §3.1 |
| SEC-15 atomic `analyses.json` write | Done | `SecureJsonStore`, temp-file + `os.replace`, loud failure |
| SEC-16 no server path in responses | Done | §4 defect 4 |
| SEC-17 fixed `Content-Disposition` | Done | §4 defect 5 |
| SEC-18 magic-byte detection | Done | `file_type_detector` is magic-byte primary |
| SEC-20 quarantine wiring | **Deferred — see §6** | Trigger condition is unspecified |
| SEC-22 headers (part) | Done; TLS remains | TLS terminates at the edge; HSTS is emitted once `cookie_secure=true` |

Required M5 tests: auth rejection ✅, rate-limit 429 ✅, CORS origin echo ✅,
XSS round-trip ✅ (`test_content_integrity.py`), artifact-hash verification ✅
(same file).

---

## 6. Known limitations and deliberate deferrals

**SEC-20 (quarantine) is not wired, on purpose.** The audit's remedy is "wire
post-fix of C1", and C1 is fixed — but it never states *what triggers
quarantine*. Every plausible trigger changes which files get analysed:

* on "unknown/unsupported type" — quarantines every benign `.txt`;
* on "extension/content mismatch" — interacts with the M3 honest-verdict path;
* on a malware verdict — the model's PE prediction is still unvalidated, so this
  would quarantine on a number nobody has verified.

Guessing would silently change analysis behaviour as a side effect of a security
milestone. `QuarantineManager` is intact and available; closing SEC-20 needs a
decided trigger policy, and it belongs with M7/M8 where ownership and dataset
trust are settled. It remains at 0 % coverage and is listed as open rather than
claimed.

Other limitations carried forward:

* **Rate limiting and sessions are per process.** With `uvicorn --workers N` the
  effective ceiling is roughly `N × limit`. Redis was deliberately not
  introduced; a single instance is assumed and documented.
* **No OS-level memory sandbox on Windows** (M4). RSS polling is best effort.
* **No analysis ownership until M7**, so authenticated analysts share history.
* **PE predictive quality is unvalidated** and the `machine`/`subsystem` feature
  discrepancy is unresolved, so some analyses legitimately return
  `inconclusive` (decision D2 — the system refuses rather than lies).
* **`style-src` permits `'unsafe-inline'`** and three CDN origins are
  allow-listed, pending FE-14 vendoring in M10.
* **83 pre-existing lint errors** remain in `malguard config tests`, all outside
  M5-touched files. A further 43 exist in root-level scripts and notebooks
  (126 across the whole tree). Not fixed here: they are M1–M4 territory.

---

## 7. Documentation delivered

| Document | Contents |
| --- | --- |
| `docs/security/AUTHENTICATION.md` | Setup, CLI, sessions, tokens, password and secret handling |
| `docs/security/AUTHORIZATION.md` | The policy table, middleware order, public surface, resource-level checks |
| `docs/security/CORS_AND_CSRF.md` | Why CORS is not CSRF protection; the two-phase CSRF design; why the header is mandatory |
| `docs/security/RATE_LIMITING.md` | Buckets, algorithm, identity keys, trusted-proxy handling, per-process limit |
| `docs/security/SECURITY_HEADERS.md` | The full policy, the nonce mechanism, and its stated weaknesses |

---

## 8. Reproducing this report

```powershell
& "D:\MalGuard\.venv\Scripts\python.exe" -m pytest -q --cov=malguard --cov-report=term
& "D:\MalGuard\.venv\Scripts\python.exe" -m pytest tests/integration/security/ -q
& "D:\MalGuard\.venv\Scripts\python.exe" -m ruff check config/settings.py malguard/security/ `
    malguard/api/server.py malguard/api/routes/ malguard/api/schemas/__init__.py `
    malguard/api/analysis_store.py malguard/dashboard/routes.py malguard/report/generator.py `
    malguard/execution/executor.py tests/conftest.py tests/integration/security/ `
    tests/integration/test_analysis_status.py
& "D:\MalGuard\.venv\Scripts\python.exe" "C:\Users\Ibrahim\AppData\Local\Temp\opencode\mgaudit\m5_live_verify.py"
```

Saved evidence:

* `…\mgaudit\m5_pytest_output.txt` — full suite and coverage
* `…\mgaudit\m5_ruff_output.txt` — repository lint baseline
* `…\mgaudit\m5_live_output.txt` — 78/78 live checks
* `…\mgaudit\m5_live_verify.py` — the live verification script

### Checkpoint

```
C:\Users\Ibrahim\AppData\Local\Temp\opencode\mgaudit\m5_complete_20260926_100826.zip
sha256  03B6653F79499DE84D6C817E713E30438F2AE0DDE2ACAC0F38D3CD79E61AE9E9
270 files, 3.04 MB
```

Verified after creation: archive integrity OK, all 31 spot-checked M5 files
present, the CSP nonce plumbing present in the archived `server.py`,
`dashboard/routes.py` and `login.html`, and the archived `data/analyses.json`
still hashing to `74DBD433…01EA`.

The archive contains a `CHECKPOINT_MANIFEST.txt` recording what was **not**
archived, with hashes, so a restore cannot be misled into thinking it is
complete:

* `datasets/` — 336 files, 14.4 GB, content digest recorded
* `models/random_forest_v1.0.joblib` — 1.44 GB,
  `sha256=9925E613ED71F1E01E8462AF0D953597AFAF3410D9034E0F0D1CEE28E0D19EBD`

The pre-change baseline excluded the same two, so the two archives are
comparable. Note that a restored checkpoint therefore has no random-forest
*binary*; the model registry metadata (`random_forest_v1.0.json`) is included, so
the omission is detectable at startup rather than silent.

### Housekeeping

A 2.44 GB `m3_completion_checkpoint_20260926_012931.zip`, produced earlier today
by an earlier version of the checkpoint script, filled the `C:` drive to 0 bytes
free. It was deleted: it was the same repository content without
`datasets/`/large-model exclusions, and three small M3 checkpoints plus
`M3_COMPLETION_REPORT.md` remain. **Free space on `C:` is 4.79 GB** and worth
monitoring — `D:` has 88 GB and `E:` 368 GB if the evidence needs relocating.
