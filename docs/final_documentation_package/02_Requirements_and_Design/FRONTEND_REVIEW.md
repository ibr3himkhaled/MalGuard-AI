# FRONTEND REVIEW — MalGuard AI

**Audit date:** 2026-09-25
**Stack:** Jinja2 (server-rendered) + Tailwind CDN + Chart.js + HTMX (loaded, unused) + hand-written canvas JS. 7 templates, 1 HTML route module.

---

## 1. Page Inventory & Routing

| Route | Template | Status |
| --- | --- | --- |
| `GET /` | — | redirects to `/dashboard` |
| `GET /dashboard` | `index.html` | Works; see FE-11, FE-24 |
| `GET /dashboard/upload` | `upload.html` | Works but progress is fake — FE-02 |
| `GET /dashboard/reports` | `reports.html` | Works; see FE-12/FE-13 |
| `GET /dashboard/history` | **`reports.html` (same template)** | **No distinct history view** — FE-09 |
| `GET /dashboard/models` | `models.html` | Works; see FE-08 |
| `GET /dashboard/about` | `about.html` | Renders, but contains false claims — FE-06 |
| `GET /dashboard/analysis/{id}` | `analysis_detail.html` | Renders, but mislabels importance as SHAP — FE-04/FE-05 |

**Missing pages referenced by the platform spec:** standalone *Analysis Results* view, *Dataset Management*, *Settings*, *System Health*. (FE-22)

`malguard/dashboard/static/` contains **zero files** — there is no bundled CSS/JS at all; everything is CDN or inline.

---

## 2. Findings

### FE-01 — XSS via attacker-controlled filename (HIGH)

`upload.html:105` writes `details` straight into `innerHTML`:

```js
if (details) document.getElementById('progressDetails').innerHTML =
    details.map(d=>'<div>'+d+'</div>').join('');
```

and `upload.html:125` feeds it the server-echoed filename:

```js
updateProgress('Detecting file type...', 25, ['File: ' + data.file_name, 'Type: ' + data.file_type]);
```

`sanitize_upload` (`security/upload_sanitizer.py`) only rejects `../` and checks the extension. A file named `<img src=x onerror=alert(1)>.exe` passes (`Path(...).suffix == ".exe"`), is echoed in `UploadResponse.file_name` / `AnalysisResponse.file_name`, and executes in the browser.

Also reachable via `upload.html:152` (`err.message` → `innerHTML`), though that string is server-generated.

**Fix:** use `textContent` / `createElement`, never `innerHTML`, for any value derived from a request. **Effort: S.**

---

### FE-02 — Upload progress bar is entirely simulated (HIGH)

`upload.html:117-134`:

```js
updateProgress('Extracting features...', 40, ...); await sleep(400);
updateProgress('Running ML prediction...', 60, ['Ensemble: RF + XGBoost + LightGBM']); await sleep(400);
updateProgress('Computing risk score...', 80, ...); await sleep(400);
```

- Percentages are a fixed ladder driven by `setTimeout`, **not** by any server signal.
- The stage text claims **"Ensemble: RF + XGBoost + LightGBM"**; `ml/ensemble.py` has zero call sites and only the single active XGBoost model ever runs.
- A real SSE endpoint exists (`GET /api/v1/analyze/{id}/stream`, `api/routes/analyze.py:212`) and is **never subscribed to**.
- Real `progress` events *are* published server-side (`analyze.py:61,74,82`) and are discarded.

**Fix:** subscribe to the SSE stream (or poll `/api/v1/analyze/{id}` once FE-03 is fixed); report the actual `model_name`. **Effort: M.**

---

### FE-03 — Polling loop targets an endpoint that 404s while queued (HIGH)

`upload.html:135-148` polls `GET /api/v1/analyze/{id}` up to 30× at 200 ms. Because `analysis_store.create()` stores `None` (`analysis_store.py:125-127`), that route returns **404** for the whole queued/processing window (GAP C4). The `catch(err){}` at line 146 swallows it, so the loop silently burns ~6 s and then **redirects regardless of completion state**.

Net behaviour: the redirect is a fixed 6-second timeout, not a completion signal. Slow analyses land the user on a page that itself 404s (`dashboard/routes.py:152-153`).

**Fix:** fix the API to report `queued`/`processing` (GAP C4), then poll properly with a real error path. **Effort: S (server) + S (client).**

---

### FE-04 — "SHAP Feature Contribution" panel is not SHAP (HIGH)

`analysis_detail.html:33` titles the panel **"SHAP Feature Contribution"** with signed "Output (Malware)" / "Benign" axes (`:38-40`), rendered by custom canvas code at `:147-198`.

Data source: `dashboard/routes.py:191`

```python
top_features = dict(sorted(response.feature_importance.items(), key=lambda x: x[1], reverse=True)[:15])
```

where `response.feature_importance` is `ml_result.feature_importance` = `ModelRecord.get_feature_importance()` = **unsigned impurity-based `feature_importances_`**. Consequently **every value is ≥ 0**, so every bar renders red on the "Malware" side (`:176-177`: `isPositive = val > 0`).

`ml/explainability/shap_explainer.py` exists but is never called by anything.

**Fix:** rename to "Global Feature Importance (impurity-based)" and remove the signed axis — or actually wire SHAP. **Effort: S / M.**

---

### FE-05 — "Entropy Analysis" panel shows importance weights, not measurements (HIGH)

`analysis_detail.html:119-128` prints:

| Label rendered | Actual value |
| --- | --- |
| "Entropy" | `feature_importance['entropy']` — an importance weight |
| "File Size" | `feature_importance['file_size']` — an importance weight |
| "Num Sections" | `feature_importance['num_sections']` — an importance weight |

The real entropy and file size exist in `result.features` / `result.file_size` and are not shown. The panel is misleading even when the model is fixed.

**Fix:** display `result.features` values here, or delete the panel. **Effort: S.**

---

### FE-06 — About page contains multiple false statements (HIGH)

`about.html`:

| Line | Claim | Reality |
| --- | --- | --- |
| 16 | "extracts thousands of features" | 30 (PE), 19 (script), 16 (pdf), 15 (apk), 14 (archive) |
| 27 | "Python 3.14" | venv is **Python 3.12.0** |
| 31 | "SHAP" in the ML stack | SHAP module is dead code |
| 39 | "ReportLab, Plotly" | `plotly` is **not a dependency** (`pyproject.toml`) and is never imported |
| 51 | "99.19%" Accuracy | recorded XGBoost accuracy = **96.22 %**; AUC = 99.45 % |
| 59 | "2,381" PE Features | the model's schema is **231**; the PE analyzer emits **30** |
| 63 | "5" Formats | 19 extensions across 6 families are accepted |
| 75 | "SHAP Explainability", "Risk Engine v2" capabilities | SHAP dead; Risk Engine raises `NameError` for APK/PDF (GAP C3) |

**Fix:** render these numbers from the registry and the actual feature counts, or correct them. **Effort: S.**

---

### FE-07 — Upload page misstates limits (HIGH)

`upload.html:65`:

> "Max size: 100 MB. Files are auto-deleted after 24 hours."

- Configured maximum is **200 MB** (`config/settings.py:31`).
- **No 24-hour deletion job exists.** Files are deleted only inside `_run_analysis.finally` (`analyze.py:130-131`); one 37.5 MB upload currently persists in `uploads/`.

`upload.html:61` also lists only 6 of the 19 accepted extensions.

**Fix:** read limits from the server and state the real retention behaviour. **Effort: S.**

---

### FE-08 — Models page makes claims it cannot support (HIGH)

- `models.html:9`: *"Universal models trained on all file types — PE, APK, PDF, scripts & archives"* — training `FILE_TYPES` contains **no script and no archive class** (`train_universal.py:39`).
- `models.html:88` (empty state): *"Train models using `python scripts/train_all_models.py`"* — **that file does not exist** (`scripts/` contains only notebook-patching utilities).
- `models.html:43`: the Activate button posts to `/api/v1/models/activate` — path is correct, but errors surface only through `alert()` (`:107,110`).
- Metrics shown are the sidecar's recorded values; there is no indication they are unverifiable (GAP H9).

**Fix:** correct the copy, reference a real entry point, replace `alert()` with an inline error state. **Effort: S.**

---

### FE-09 — `/dashboard/history` is a duplicate of Reports (MEDIUM)

`dashboard/routes.py:119-129` renders `reports.html` with the identical payload as `/dashboard/reports`. There is no history-specific view, no server-side filtering, no pagination.

**Effort: M.**

---

### FE-10 — No pagination anywhere (MEDIUM)

`reports.html` and `index.html` render **every** analysis in one table (limited to 10 only for the dashboard "Recent Scans" header — and even that limit is applied incorrectly, FE-11). With `analysis_store` unbounded in memory, page size grows without limit.

**Effort: M.**

---

### FE-11 — "Recent Scans" is not sorted (MEDIUM)

`dashboard/routes.py:60-61`:

```python
sorted_results = sorted(results, key=..., reverse=True)[:10]
recent = [_to_dict(aid, r) for aid, r in pairs if r in sorted_results]
```

The filter selects the right *set*, but iteration order comes from `pairs` (insertion order = **oldest first**). The panel therefore shows the 10 most recent scans **in oldest-first order**. It is also an O(n²) membership scan using dataclass equality.

**Fix:** build the list from `sorted_results` directly. **Effort: S.**

---

### FE-12 — "Date Range" filter does nothing (MEDIUM)

`reports.html:21-23` renders a `<select>` with three options that has **no `id`, no `onchange`, and no reference in any script**. The Risk/Type/Result filters work (client-side row toggling, `:109-119`); Date Range is decorative.

All filtering is client-side over the fully-rendered table, so it cannot work at all until pagination exists.

**Effort: S (remove) / M (implement server-side).**

---

### FE-13 — Decorative `Math.random()` sparkline (MEDIUM)

`reports.html:131`:

```js
y: 10 + (Math.random() - 0.5) * (risk / 5)
```

The per-row "trend" line is **random noise**, not derived from any data. It implies a time series that does not exist.

**Fix:** remove the column, or plot an actual quantity (e.g. risk contribution history). **Effort: S.**

---

### FE-14 — CDN dependencies without Subresource Integrity, app unusable offline (MEDIUM)

`base.html:7-10` loads Tailwind, HTMX, Chart.js and Google Fonts from four third-party hosts with **no `integrity` attributes** and no local fallback. Consequences:

- Supply-chain exposure: a compromised CDN executes arbitrary JS in the app origin.
- The dashboard **does not render at all without internet access** — a significant problem for a security tool that may be run on an isolated network.

**Fix:** vendor the assets into `dashboard/static/` (currently empty) and add SRI if any CDN is retained. **Effort: M.**

---

### FE-15 — Dead and duplicated frontend dependencies (MEDIUM)

| Dependency | Status |
| --- | --- |
| **HTMX** (`base.html:8`) | Loaded but **zero `hx-*` attributes in any template** — completely unused |
| **Chart.js** (`base.html:9`) | Used by `index.html` only; `analysis_detail.html` hand-rolls the same style of chart on raw canvas (`:146-199`) |
| **`static/` directory** | Empty |

**Effort: S.**

---

### FE-16 — Accessibility gaps (MEDIUM)

- Canvas charts (`detectionChart`, `threatChart`, `shapChart`, all `.sparkline`) have **no ARIA labels, no `role="img"`, no text fallback** — invisible to screen readers.
- Risk level is conveyed by **colour alone** (`risk-critical/high/medium/low` classes) with no text or icon in the tables' Risk column.
- No skip-to-content link; focus states rely on browser defaults.
- `alert()` used for errors (`models.html:107,110`) — poor semantics and blocks the UI.

**Effort: M.**

---

### FE-17 — `risk-unknown` styling does not exist (MEDIUM)

`index.html:106` and `reports.html:77` emit `class="... risk-{{ r.risk_level }}"`. `base.html:40` defines only `.risk-critical/.risk-high/.risk-medium/.risk-low`. Failed and queued analyses carry `risk_level="unknown"` (returned by `analyze.py:199` and by `risk_engine` defaults) → **unstyled text**, and the threat-distribution doughnut (`index.html:151`) has no "Unknown" slice, so those analyses silently disappear from the chart (`routes.py:63-67` only counts 4 levels).

**Effort: S.**

---

### FE-18 — Dashboard headline statistics inherit the broken ML verdict (MEDIUM)

`index.html:29` "Threats Detected" and `:36` "Safe Files" count `is_malicious`, which is derived from `ml_result.prediction` on a zero-filled vector (GAP C1). The average-confidence card (`:43`) averages `P(malware)` values that are meaningless for benign files. **Every headline number on the dashboard is currently unreliable.**

**Effort:** depends on C1 — no independent frontend fix.

---

### FE-19 — Error and loading states are inconsistent (LOW)

- `upload.html` has a well-built error card (`:152`), but `models.html` uses `alert()`.
- No loading skeleton for the dashboard table or models grid.
- `analysis_detail.html:45` shows *"No SHAP data available"* — the message itself is wrong (there is no SHAP data at all, ever).

**Effort: S.**

---

### FE-20 — Miscellaneous (LOW)

| Item | Evidence |
| --- | --- |
| Upload page calls the duplicate `/api/v1/analyze/analyze` endpoint, whose response is pre-filled with zeros and `risk_level="unknown"` before any analysis has run | `upload.html:119`, `analyze.py:190-209` |
| Footer says "5 Formats" while 19 extensions are accepted | `base.html:102` |
| Footer metric hardcoded rather than from the registry | `base.html:98` |
| Nav badge says `v2.0` while `FastAPI(version="0.1.0")` | `base.html:78` vs `server.py:38` |
| Duplicate response-mapping logic between `api/routes/analyze.py:234` and `dashboard/routes.py:155` | two implementations already diverging |
| No `lang`-appropriate handling of special characters in filenames (raw UTF-8 echoed into JS string literals) | `upload.html:125` |

---

## 3. What Works Well

1. **Consistent, clean design system** — `base.html` defines a coherent Tailwind config, badge/risk classes and nav state via template blocks.
2. **Server-side rendering with Jinja2 autoescaping** for all API-independent templates — filenames in `index.html`, `reports.html`, `analysis_detail.html` are correctly escaped (the XSS in FE-01 is a *client-side* sink, not a template escape failure).
3. **Dedicated drag-and-drop zone** with file-size formatting and clear/reset affordances (`upload.html:81-100`).
4. **Client-side filters** for risk/type/result actually work over the rendered table.
5. **Models page reads live registry data** — accuracy, AUC, F1, speed, precision/recall/MCC all come from `models/*.json`, not from hardcoded strings (unlike About/Footer).
6. **`tojson` used safely** for embedding data into `<script>` blocks (`index.html:126-127`, `analysis_detail.html:147`) — no string-concatenation injection there.
7. **Responsive grid layout** with sensible breakpoints.

---

## 4. Frontend Findings Summary

Disposition as of **M10 (2026-09-28)**. "Fixed" means closed by code plus a
regression test; "Partial" and "Not done" are stated in
`M10_COMPLETION_REPORT.md` §1. FE-01–FE-08 and FE-18 were closed in earlier
milestones and are not re-adjudicated here.

| ID | Severity | Finding | File:Line | Effort | M10 disposition |
| --- | --- | --- | --- | --- | --- |
| FE-01 | HIGH | XSS — filename into `innerHTML` | `upload.html:105,125` | S | Fixed earlier |
| FE-02 | HIGH | Fake progress bar; claims a non-existent ensemble; ignores real SSE | `upload.html:117-147` | M | Fixed earlier |
| FE-03 | HIGH | Poll loop targets a 404 endpoint; swallows errors; blind redirect | `upload.html:135-148` | S+S | Fixed in M10 — one bounded state machine, 5 named terminal outcomes, no blind redirect |
| FE-04 | HIGH | "SHAP" panel is unsigned impurity importance | `analysis_detail.html:33,147-198` | S | Fixed earlier |
| FE-05 | HIGH | "Entropy Analysis" shows importance weights | `analysis_detail.html:119-128` | S | Fixed earlier |
| FE-06 | HIGH | About page: 8 false statements | `about.html:16,27,31,39,51,59,63,75` | S | Fixed earlier |
| FE-07 | HIGH | Wrong size limit + non-existent 24 h deletion claim | `upload.html:65` | S | Fixed earlier |
| FE-08 | HIGH | Models page: wrong training claim + non-existent script | `models.html:9,88` | S | Fixed earlier |
| FE-09 | MEDIUM | History page is a duplicate of Reports | `routes.py:119-129` | M | **Partial** — server-side paging/filtering/search work on it, but both routes still render `reports.html` |
| FE-10 | MEDIUM | No pagination | `reports.html`, `index.html` | M | Fixed — bounded, deterministic, owner-scoped |
| FE-11 | MEDIUM | "Recent Scans" ordered oldest-first | `routes.py:60-61` | S | Fixed — `created_at DESC, external_id DESC` |
| FE-12 | MEDIUM | Date Range filter non-functional | `reports.html:21-23` | S | Fixed — inclusive, calendar-validated, applied in SQL |
| FE-13 | MEDIUM | `Math.random()` decorative sparkline | `reports.html:131` | S | Fixed — removed; 0 matches in templates |
| FE-14 | MEDIUM | CDN without SRI; offline-broken | `base.html:7-10` | M | **Fixed in M10.1** — every external dependency vendored (Tailwind compiled, Chart.js and Inter subsets self-hosted); 0 external requests with the network blocked. The `style-src` `'unsafe-inline'` exception went with it, after removing it exposed that the exception had never worked (see `M10_1_COMPLETION_REPORT.md` §4) |
| FE-15 | MEDIUM | HTMX unused; Chart.js duplicated | `base.html:8-9` | S | Fixed — HTMX removed entirely (0 references); Chart.js now loaded exactly once, from `base.html:8` |
| FE-16 | MEDIUM | Accessibility: canvas w/o ARIA, colour-only risk, `alert()` | multiple | M | **Partial** — markup asserted in tests, never verified in a browser |
| FE-17 | MEDIUM | `risk-unknown` unstyled; unknown level excluded from chart | `index.html:106,151` | S | Fixed — explicit "Not scored" / "No ML verdict available" states |
| FE-18 | MEDIUM | All dashboard headline stats derive from the broken verdict | `index.html:29,36,43` | (C1) | Fixed earlier |
| FE-19 | LOW | Inconsistent error/loading states | multiple | S | Fixed |
| FE-20 | LOW | Wrong upload endpoint; wrong format count; version mismatch; duplicate mapping | `upload.html:119`, `base.html:98,102,78` | S | Fixed |
| FE-21 | MEDIUM | The human-readable risk explanation is computed and returned by the API but **never rendered in any template** | `analyze.py:80,265`; 0 matches for `explanation` in `dashboard/templates/` | S | Fixed — rendered in `analysis_detail.html` |

---

## 5. Recommended Frontend Fix Order

1. **FE-01** (XSS) — immediate, one-line-class fix.
2. **FE-07 + FE-06 + FE-08** — remove every untrue claim before any demonstration. Nothing damages credibility faster than a page asserting metrics the artifacts contradict.
3. **FE-03 + FE-02** — after GAP C4 is fixed, replace the fake progress ladder with real polling/SSE.
4. **FE-04 + FE-05** — rename honestly, or wire SHAP.
5. **FE-11, FE-12, FE-13, FE-17** — small correctness fixes.
6. **FE-14 + FE-15** — vendor assets; drop HTMX.
7. **FE-09 + FE-10** — build the real history view with server-side pagination/filtering, then FE-12 becomes implementable.
8. **FE-16** — accessibility pass as a discrete task.
