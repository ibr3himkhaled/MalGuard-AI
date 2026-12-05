# MalGuard Frontend UI/UX Redesign Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver a truthful, accessible, visually cohesive MalGuard frontend in which every capability, model and format claim is derived from the backend registries, all nine production templates share one design system, and the compiled-CSS build-coverage gate is green.

**Architecture:** A new `malguard/dashboard/presentation.py` composes the *existing* authoritative sources (`ModelSelectionManager`, `ModelRegistry`, `MODEL_COMPATIBILITY`, `capability_registry`, `common/constants.py` extension sets, `metric_display`) into one read-only `capabilities` context that the dashboard handlers pass to the templates. A build-free stylesheet `malguard/dashboard/static/css/malguard.components.css` carries the design system, because Tailwind cannot be rebuilt in this environment; `scripts/check_frontend_classes.py` is extended to validate templates against *both* stylesheets. Templates stay server-rendered Jinja2 — no new API, no client-side state, no framework.

**Tech Stack:** FastAPI · Jinja2 · Tailwind 3.4.17 (compiled `app.css`, never edited directly) · hand-written plain CSS component layer · vanilla JS (`window.MalGuard`) · vendored Chart.js 4.4.1 · pytest.

**Spec:** `docs/superpowers/specs/2026-11-20-frontend-ui-ux-redesign-design.md`

---

## Global Constraints

Every task below is subject to these. If a step appears to conflict with one, the constraint wins.

- **No VCS destruction.** No `git commit`, `git reset`, `git revert`, `git checkout --`, `git stash`, `git clean`. The working tree carries ~386 uncommitted paths from earlier missions; all of them must survive untouched. Each task ends with a **diff review**, never a commit.
- **No ML behaviour changes.** Do not touch `models/**` sidecars, artifacts, datasets, thresholds, weights, feature schemas, `malguard/ml/model_selection.py` selection policy, or the executor's `_predict_*` wiring.
- **No Security Intelligence backend redesign.** `malguard/security_intelligence/**` is read-only input to this plan.
- **Stack is fixed.** No React/Vue/SPA, no new runtime dependency, no CDN, no Google Fonts (FE-14 offline-asset policy; Inter stays self-hosted).
- **`app.css` is never edited by hand.** It is compiled output. All new CSS goes in `malguard/dashboard/static/css/malguard.components.css`.
- **Tailwind cannot be rebuilt.** No `node_modules`, no `package.json`, no cached `tailwindcss@3.4.17`; `npx` would need network. Therefore any class not already present in `app.css` **must** be defined in `malguard.components.css` — including hand-written responsive utilities — or it renders unstyled.
- **CSP.** `script-src 'self' 'nonce-…'`, `style-src 'self' 'nonce-…'`, no `'unsafe-inline'`. No `style="…"` attributes. Every inline `<script>`/`<style>` needs `nonce="{{ csp_nonce(request) }}"`. No `onclick=`/`onsubmit=` handlers.
- **One source of truth.** No hardcoded per-template capability lists, no fabricated metrics, no chart data that is not computed by the backend. Every format/route/model/selection fact on screen comes from `presentation.build_capabilities()`.
- **Selection identity.** A candidate's authoritative identifier is the pair `(name, version)`, exposed as `candidate_id = "{name}@{version}"`. `name` alone is **not unique within a route** (`rar_candidate` v0.1.0 and v0.2.0 share it). Every "which candidate is selected" decision uses `candidate_id` equality — never list position, never `name` alone.
- **Backend changes stay minimal and backward-compatible.** No API response shape changes; `presentation.py` is read-only composition, never persistence.
- **Accessibility.** Semantic HTML, labelled controls, `scope` on every `<th>`, visible focus on every interactive element, `role="alert"` for errors, `aria-live` for async status, severity never encoded by colour alone.
- **Test-first.** No production code without a failing test that was observed to fail first (TDD). Templates are covered by render/contract tests; Python by pytest; JS behaviour by the existing Node harness.
- **Run the venv interpreter explicitly:** `.venv\Scripts\python.exe -m pytest …` from `D:\MalGuard`.

## Review Focus

Inputs a reasonable person would expect to work, which the spec implies but individual tasks are unlikely to cover on their own. Each line is pinned by a test in the task named after it.

1. **A format with static analysis but no eligible ML candidate** (e.g. `legacy_office`, `legacy_word` — `INSUFFICIENT_EVIDENCE`, no selection). The upload page must show *"static analysis available, ML scoring unavailable for this format"* — not "unsupported", and not a model name. → Task 5.
2. **A route whose selected candidate is not the first eligible candidate in list order** (`rar`/`tar`/`gzip` select Logistic Regression candidates). The models page must show the candidate named by `SelectionRecord.selected_candidate`; list position must never imply selection. → Task 6.
3. **A route with no persisted selection at all.** The models page must render an explicit "unavailable — no eligible candidate" row with the manager's reason, not a blank cell and not a positional pick. → Task 6.
4. **An empty database / a user with no analyses.** Dashboard, reports and models must show honest empty states — no zero-filled charts presented as data, no fabricated tiles. → Task 7 and Task 9.
5. **A user whose session expired, or whose file exceeds `max_upload_mb`.** The upload page must show a recoverable error with a next step, not a silent failure, and the existing "Still running / Check again" budget-exhaustion path must survive the rewrite. → Task 5.
6. **JavaScript unavailable.** The models and upload pages must still render the authoritative server-side state (selection, format capability) — no state that only exists in JS. → Task 5 and Task 6.

---

## File Structure

| File | Responsibility |
|---|---|
| `malguard/dashboard/presentation.py` **(new)** | Read-only composer: turns the existing registries into one `capabilities` dict. No persistence, no policy, no new registry. |
| `malguard/dashboard/static/css/malguard.components.css` **(new)** | The build-free design-system layer: tokens, focus, buttons, pills, severity, dense tables, expander, dropzone, empty/alert states, plus the hand-written responsive utilities the templates need. |
| `malguard/dashboard/templates/_macros.html` **(new)** | Shared Jinja macros: status pill, severity chip, metric cell, evidence badge, empty state, page header. One place per component. |
| `malguard/dashboard/routes.py` **(modify)** | Handlers pass `capabilities`; `footer_stats()` stops advertising one global model. |
| `malguard/dashboard/templates/base.html` **(rewrite)** | Shared layout: skip link, responsive nav, role/version chips, footer without a global-model claim. |
| `malguard/dashboard/templates/upload.html` **(rewrite)** | Format capability matrix from `capabilities.formats`; keyboard-operable dropzone; progress/error/success states. |
| `malguard/dashboard/templates/models.html` **(rewrite)** | 3 family cards; per-route table from the real `SelectionRecord`; per-route comparison in `<details>`; version history; status legend. |
| `malguard/dashboard/templates/index.html` **(rewrite)** | Dashboard: real stats, chart + text fallback, recent scans. |
| `malguard/dashboard/templates/analysis_detail.html` **(rewrite)** | Structured evidence sections with honest per-engine states. |
| `malguard/dashboard/templates/reports.html` **(rewrite)** | History table, filters, pagination, empty/error states. |
| `malguard/dashboard/templates/about.html` **(rewrite)** | Architecture, families, version, capability summary — no singular `active_model` framing. |
| `malguard/dashboard/templates/login.html`, `signup.html` **(rewrite)** | Consistent auth layout, `role="alert"` banners, de-duplicated JS. |
| `scripts/check_frontend_classes.py` **(modify)** | Validate templates against `app.css` **and** `malguard.components.css`. |
| `tests/unit/test_frontend_class_coverage.py` **(new)** | The gate as a pytest test. |
| `tests/unit/test_presentation.py` **(new)** | `build_capabilities()` contract. |
| `tests/integration/test_frontend_presentation.py` **(new)** | Route → template contract (the honest-claims suite). |
| `tests/integration/test_frontend_a11y.py` **(new)** | Markup-level a11y assertions across all templates. |

---

### Task 1: CSS foundation and a green build-coverage gate

**Files:**
- Create: `malguard/dashboard/static/css/malguard.components.css`
- Modify: `scripts/check_frontend_classes.py:17-20,116-136`
- Modify (gate-blocking minimal edits): `malguard/dashboard/templates/models.html`, `malguard/dashboard/templates/analysis_detail.html`, `malguard/dashboard/templates/login.html`, `malguard/dashboard/templates/signup.html`
- Test: `tests/unit/test_frontend_class_coverage.py`

**Interfaces:**
- Consumes: nothing.
- Produces: `malguard/dashboard/static/css/malguard.components.css` (a stylesheet whose class selectors the checker knows about) and `scripts/check_frontend_classes.py` with `STYLESHEETS: tuple[Path, ...]` and `selectors_in(css) -> set[str]` unchanged in signature.

**Context you need (already measured):**
- `app.css` defines **327** class selectors. Available brand/surface utilities are exactly: `bg-brand-{50,100,600}`, `text-brand-{600,700}`, `border-brand-{200,500}`, `bg-surface-{50,100,200,300}`, `text-surface-{300,400,500,600,700,900}`, `border-surface-{100,200,300}`, `divide-surface-100`, `ring-brand-500`, `focus:ring-brand-500`, `focus:ring-brand-500/20`, `focus:border-brand-500`, `hover:bg-brand-50`, `hover:bg-surface-50`, `hover:border-brand-400`, `hover:text-brand-{600,700}`, `hover:text-surface-{600,700}`, `disabled:bg-surface-100`, `disabled:text-surface-400`, `md:inline`. Everything else must come from the new stylesheet.
- `focus:ring-2` and `ring-brand-500` **are** present; `focus-visible:*`, `tabular-nums`, `whitespace-nowrap`, `text-base`, `text-right` (present), `bg-brand-800` (absent) vary — verify each before using it.
- **11 missing classes pre-exist at HEAD** (`border-amber-100`, `hover:underline`, `max-w-[120px]`, `mt-1.5`, `pr-3`, `px-1`, `sign-in`, `space-y-0.5`, `surface-container`, `text-base`, `text-purple-900`) and **13 more** came from the earlier Models rewrite (`border-l-2`, `divide-surface-200`, `md:grid-cols-2`, `md:grid-cols-4`, `min-w-full`, `ml-2`, `ml-auto`, `pt-6`, `right-align`, `to-green-600`, `to-orange-600`, `transform`, `transition-transform`). The gate is red at HEAD — this task makes it green.

- [ ] **Step 1: Write the failing gate test**

Create `tests/unit/test_frontend_class_coverage.py`:

```python
"""Every class a template references must exist in a stylesheet we ship."""
from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _load_checker():
    spec = importlib.util.spec_from_file_location(
        "check_frontend_classes", ROOT / "scripts" / "check_frontend_classes.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_no_template_class_is_missing_from_the_shipped_stylesheets() -> None:
    checker = _load_checker()
    built: set[str] = set()
    for sheet in checker.STYLESHEETS:
        assert sheet.exists(), f"{sheet} does not exist"
        built |= checker.selectors_in(sheet.read_text(encoding="utf-8"))
    used: set[str] = set()
    for path in sorted((ROOT / "malguard" / "dashboard" / "templates").glob("*.html")):
        used |= checker.classes_in(path.read_text(encoding="utf-8"))
    for path in sorted((ROOT / "malguard" / "dashboard" / "static" / "js").glob("*.js")):
        used |= checker.classes_in(path.read_text(encoding="utf-8"))
    missing = sorted(c for c in used if c not in built)
    assert not missing, f"classes with no stylesheet rule: {missing}"
```

- [ ] **Step 2: Run the test and watch it fail**

Run: `.venv\Scripts\python.exe -m pytest tests/unit/test_frontend_class_coverage.py -v`
Expected: FAIL with `AttributeError: module 'check_frontend_classes' has no attribute 'STYLESHEETS'`.

- [ ] **Step 3: Extend the checker to read both stylesheets**

In `scripts/check_frontend_classes.py`:

- Replace the single `CSS = ROOT / "malguard/dashboard/static/css/app.css"` constant with:
  ```python
  STYLESHEETS: tuple[Path, ...] = (
      ROOT / "malguard/dashboard/static/css/app.css",
      ROOT / "malguard/dashboard/static/css/malguard.components.css",
  )
  ```
  Keep `CSS` as `STYLESHEETS[0]` so nothing else that imports it breaks.
- In `main()`, build `built` as the **union** of `selectors_in()` over every stylesheet in `STYLESHEETS`, and report per-sheet counts.
- Do **not** change `looks_like_utility`, `classes_in`, `selectors_in`, or `KNOWN_NON_UTILITY` semantics.

- [ ] **Step 4: Create `malguard.components.css` with the design system**

Create `malguard/dashboard/static/css/malguard.components.css` (plain CSS, no Tailwind directives, no `@import`):

- A `:root` block with the design tokens from the spec: `--mg-primary: #1E40AF`, `--mg-primary-strong: #1E3A8A`, `--mg-accent: #D97706`, `--mg-danger: #DC2626`, `--mg-bg: #F8FAFC`, `--mg-surface: #FFFFFF`, `--mg-border: #E2E8F0`, `--mg-fg: #1E293B`, `--mg-muted: #475569`, plus severity tokens `--mg-sev-low: #16A34A`, `--mg-sev-medium: #D97706`, `--mg-sev-high: #EA580C`, `--mg-sev-critical: #DC2626`.
- A global `:focus-visible { outline: 2px solid var(--mg-primary); outline-offset: 2px; }` rule (a pseudo-class, not a class — the checker ignores it).
- The **semantic component inventory** the redesigned templates will use. These exact class names must exist:
  `mg-skip-link`, `mg-page-header`, `mg-eyebrow`, `mg-card`, `mg-btn`, `mg-btn-primary`, `mg-btn-secondary`, `mg-btn-danger`, `mg-btn-ghost`, `mg-pill`, `mg-pill-selected`, `mg-pill-eligible`, `mg-pill-candidate`, `mg-pill-historical`, `mg-pill-retired`, `mg-pill-insufficient`, `mg-pill-incompatible`, `mg-pill-unavailable`, `mg-severity`, `mg-severity-low`, `mg-severity-medium`, `mg-severity-high`, `mg-severity-critical`, `mg-table`, `mg-metric`, `mg-dropzone`, `mg-dropzone-active`, `mg-expander`, `mg-expander > summary`, `mg-empty`, `mg-alert`, `mg-alert-error`, `mg-alert-warn`, `mg-alert-info`, `mg-alert-success`, `mg-kv`, `mg-kv-key`, `mg-kv-value`, `mg-chart-fallback`.
  Rules: pills pair a tinted background with a **readable dark text** (≥4.5:1) and a 1px border; `mg-severity-*` set both a colour and a left border so severity is not colour-alone; `mg-metric` sets `font-variant-numeric: tabular-nums`; `mg-dropzone` shows a visible focus ring and a dashed 2px border; `mg-expander > summary` is `cursor:pointer` with `list-style:none` and a `::marker`/`::-webkit-details-marker` reset, plus `display:flex`.
- **Hand-written responsive utilities** for the classes the templates use that Tailwind cannot rebuild: `md:grid-cols-2` (at ≥768px), `md:grid-cols-4` (at ≥768px), plus `lg:grid-cols-4` if used.
- The **legacy utilities the gate is missing**, written out explicitly (same declarations Tailwind would emit): `border-amber-100`, `border-l-2`, `divide-surface-200`, `hover:underline`, `max-w-[120px]`, `min-w-full`, `ml-2`, `ml-auto`, `mt-1.5`, `pr-3`, `pt-6`, `px-1`, `space-y-0.5`, `text-base`, `transform`, `transition-transform`.
  Escape the bracket class in the CSS selector as `.max-w-\[120px\]` — the checker un-escapes `\x` sequences, so it resolves to `max-w-[120px]`.

- [ ] **Step 5: Remove the dead / off-palette classes from the templates**

- `models.html`: replace the `right-align` token on the four metric `<th>` and four metric `<td>` with `text-right` (present in `app.css`); remove the gradient family badges (`bg-gradient-to-br from-green-500 to-green-600`, `from-orange-500 to-orange-600`) and give each family a solid background + a text label (no colour-only encoding); remove the `transform transition-transform` chevron class pair (the expander is rewritten in Task 6 anyway).
- `analysis_detail.html`: replace `surface-container` with the existing `card`; replace `text-purple-900` with a token colour that exists in `app.css` (`text-brand-700`); leave `max-w-[120px]`, `md:grid-cols-2`, `space-y-0.5` in place — they are now defined in `malguard.components.css`.
- `login.html` + `signup.html`: the checker harvests the prose string `sign-in` as a class token. Change the copy to "login" ("Too many login attempts…", "…continue on the login page.") so the prose no longer looks like a utility.

- [ ] **Step 6: Run the gate test and the script**

Run: `.venv\Scripts\python.exe -m pytest tests/unit/test_frontend_class_coverage.py -v` → PASS.
Run: `.venv\Scripts\python.exe scripts/check_frontend_classes.py` → exit 0, `MISSING: 0`.

- [ ] **Step 7: Verify the CSS still loads and nothing else regressed**

Run: `.venv\Scripts\python.exe -m pytest tests/integration/security/test_security_headers.py tests/integration/test_frontend_script_order.py -q` → PASS.
Run: `git diff --stat` and confirm only the files listed in this task changed.

---

### Task 2: `presentation.build_capabilities()` — the single source of truth

**Files:**
- Create: `malguard/dashboard/presentation.py`
- Modify (move only): `malguard/dashboard/routes.py` — move `UPLOAD_TYPE_GROUPS`, `PLANNED_UPLOADS`, `PLANNED_DOCUMENT_EXTENSIONS` and `_types_in_order` into `presentation.py`, and replace them in `routes.py` with `from malguard.dashboard.presentation import UPLOAD_TYPE_GROUPS` (plus a re-export so `from malguard.dashboard.routes import UPLOAD_TYPE_GROUPS` still works — `tests/integration/test_dashboard_rendering.py:23` imports it from there). **No other change to `routes.py` in this task**; the handler wiring is Task 3.
- Test: `tests/unit/test_presentation.py`

**Interfaces:**
- Consumes: `malguard.ml.model_selection.ModelSelectionManager`, `PRODUCTION_ROUTES`; `malguard.ml.compatibility.get_compatibility` / `MODEL_COMPATIBILITY`; `malguard.core.capability_registry.capability_registry`; `malguard.common.constants` extension sets; `malguard.api.routes.health.SERVICE_VERSION`; `malguard.security_intelligence.threat_intelligence.misp.MISPConfig`.
- Produces:
  ```python
  def build_capabilities() -> dict[str, Any]:
      """One read-only view of what MalGuard can actually analyse."""
  ```
  returning exactly these keys:
  - `"formats"`: `list[dict[str, Any]]`, one entry per accepted extension group. Keys: `id` (str), `label` (str), `category` (str), `extensions` (`list[str]`), `static_analysis` (bool), `ml_route` (`str | None`), `ml_state` (str), `ml_candidate` (`str | None`), `ml_algorithm` (`str | None`), `ml_version` (`str | None`), `evidence_class` (`str | None`), `enforcement_mode` (`str | None`), `note` (str).
  - `"routes"`: `list[dict[str, Any]]`, one entry per `PRODUCTION_ROUTES` member. Keys: `route`, `file_type`, `selected_candidate`, `selected_candidate_id`, `version`, `algorithm`, `evidence_class`, `selection_status`, `enforcement_mode`, `candidate_count`, `eligible_count`, `selection_reason`, `selection_policy_version`, `selected_at`, `candidates` (list of dicts with `candidate_id`, `label`, `name`, `version`, `algorithm`, `evidence_class`, `eligible`, `is_active`, `validation_metrics`, `ineligible_reason`, `report_only`, `status`, `display_status`).

    **`candidate_id` is the authoritative candidate identifier.** A route can hold two candidates with the *same* `name` and different versions (`rar_candidate` v0.1.0 = XGBoost, `rar_candidate` v0.2.0 = Logistic Regression), so `name` alone is **not** unique and must never be used to match a selection. `candidate_id` is `f"{name}@{version}"`; the selected candidate's id is `f"{selection.selected_candidate}@{selection.version}"`. Every template match on "which candidate is selected" uses `candidate_id` equality — never list position and never `name` alone.
  - `"algorithms"`: `dict[str, dict[str, int]]` with exactly the keys `"Random Forest"`, `"XGBoost"`, `"LightGBM"`; each value has `selected`, `compatible`, `validated`, `candidate_count` (ints). This dict describes the **three supported primary algorithm families** only. Candidates whose algorithm is outside those three are still listed in `routes[].candidates` with their true `algorithm` value; they are counted in a separate `"other"` bucket (see below), never folded into a family card.
  - `"other_algorithms"`: `dict[str, dict[str, int]]` — one entry per algorithm string that appears in `routes[].candidates` but is **not** one of the three primary families (today: `Logistic_Regression`). Each value has `selected` (routes where this algorithm is the selected candidate), `candidate_count`, and `routes` (list of route names). This is how a non-family algorithm is surfaced **transparently** without creating a fourth family card and without hiding it.
  - `"app"`: `{"version": str}`.
  - `"security_intelligence"`: `{"misp_configured": bool, "misp_enabled": bool}`.

- [ ] **Step 1: Write the failing tests**

Create `tests/unit/test_presentation.py` with at least:

- `test_every_accepted_extension_appears_in_exactly_one_format_group` — the union of `capabilities["formats"][i]["extensions"]` equals `ALL_EXTENSIONS` exactly, with no duplicates.
- `test_format_entries_expose_static_analysis_and_ml_state_separately` — every format entry has both `static_analysis` (bool) and `ml_state` (one of `selected`, `eligible`, `candidate`, `historical`, `retired`, `insufficient_evidence`, `incompatible`, `unavailable`).
- `test_routes_match_the_selection_manager` — for every route in `capabilities["routes"]`, `ModelSelectionManager().evaluate_candidates(route)` agrees on `selected_candidate`, `version`, `algorithm`, `evidence_class`, `enforcement_mode`.
- `test_no_route_is_selected_by_list_position` — for each route, if `selected_candidate` is set, exactly **one** candidate has `candidate_id == entry["selected_candidate_id"]` and its `display_status` is `"selected"`; **no other** candidate has `display_status == "selected"`. The test must also assert that the selected candidate is found by `candidate_id` and not by `name`: for the `rar` route, two candidates share the name `rar_candidate` (v0.1.0 XGBoost and v0.2.0 Logistic Regression) and only the v0.2.0 one may be marked selected.
- `test_candidate_ids_are_unique_within_a_route` — within every route, the set of `candidate_id` values has no duplicates.
- `test_selected_candidate_id_matches_the_manager_record` — for every route, `entry["selected_candidate_id"] == f"{rs.selection.selected_candidate}@{rs.selection.version}"`.
- `test_algorithms_has_exactly_three_families` — `set(capabilities["algorithms"]) == {"Random Forest", "XGBoost", "LightGBM"}`.
- `test_non_family_algorithms_are_surfaced_not_hidden` — every `algorithm` appearing in `routes[].candidates` is either one of the three families or has an entry in `other_algorithms`; and `other_algorithms` contains **no** family name. This is what keeps a Logistic Regression selection visible while the UI still presents exactly three primary family cards.
- `test_other_algorithms_records_the_selected_routes` — for each algorithm in `other_algorithms`, `selected` equals the number of routes whose selected candidate uses that algorithm, and `routes` lists exactly those route names.
- `test_format_ml_state_reflects_the_route_selection` — a format whose route has a selection gets `ml_state == "selected"` and `ml_candidate` equal to the route's `selected_candidate`; a format whose route has no selection and no eligible candidate does **not** get `ml_state == "selected"`.
- `test_capabilities_are_json_serialisable` — `json.dumps(capabilities)` succeeds (the context is rendered into a `tojson` payload in some templates).

- [ ] **Step 2: Run and watch it fail**

Run: `.venv\Scripts\python.exe -m pytest tests/unit/test_presentation.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'malguard.dashboard.presentation'`.

- [ ] **Step 3: Implement `build_capabilities()`**

Create `malguard/dashboard/presentation.py`:

- `FORMAT_GROUPS`: the extension groups already live in `malguard/dashboard/routes.py` as `UPLOAD_TYPE_GROUPS`. **Move that block into `presentation.py`** (together with `PLANNED_UPLOADS`, `PLANNED_DOCUMENT_EXTENSIONS` and `_types_in_order`) and re-import it in `routes.py`, so there is exactly one definition and no circular import. The group **membership** must keep deriving from the shared extension sets in `malguard/common/constants.py` (`PE_EXTENSIONS`, `MSI_EXTENSIONS`, `SCRIPT_EXTENSIONS`, `ARCHIVE_EXTENSIONS`, `PDF_EXTENSIONS`, `APK_EXTENSIONS`, `OOXML_EXTENSIONS`, `LEGACY_OFFICE_EXTENSIONS`, `ELF_EXTENSIONS`) exactly as it does today — only the display order is hand-written. Do not re-declare a second list.
- For each group, derive `static_analysis` from `capability_registry.to_summary()` (`static_analysis.available` for the group's file type) — **not** from a hand-written list.
- Map a group to its ML route via `ROUTE_FILE_TYPES` / `MODEL_COMPATIBILITY`; when a group has no route, `ml_route` is `None` and `ml_state` is `"unavailable"`.
- `ml_state` derivation for a group with a route, in order:
  1. route has a `SelectionRecord` → `"selected"`, and `ml_candidate`/`ml_algorithm`/`ml_version`/`evidence_class`/`enforcement_mode` come from that record.
  2. route has eligible candidates → `"eligible"`.
  3. route has candidates but none eligible → derive from the candidates themselves: if every candidate is `report_only`, the state is `"candidate"` with a note that the model is report-only; otherwise use the first candidate's `display_status` **only** when the candidates all share that status. Never use list order to imply a selection.
  4. no candidates at all → `"unavailable"`.
- `selection_status` for a route: `"selected"` when a `SelectionRecord` exists, `"unavailable"` otherwise — derived from the manager's state, never from list position. The route's unavailable explanation comes from the manager's own `selection_reason` and the candidates' `ineligible_reason`.
- `display_status` mapping from a candidate's sidecar `status` + evaluation flags — one place, used by both `routes` and `formats`:
  - candidate's `candidate_id` equals the route's `selected_candidate_id` → `"selected"`
  - `eligible` → `"eligible"`
  - sidecar `status == "retired"` → `"retired"`
  - sidecar `status == "inactive_superseded"` → `"historical"`
  - `evidence_class == "INSUFFICIENT_EVIDENCE"` → `"insufficient_evidence"`
  - `ineligible_reason` mentions the capability matrix → `"incompatible"`
  - `report_only` is true → `"candidate"`, and the route/format **note** must say in plain language that the model score is recorded but **not enforced** (it does not affect the verdict or the risk score). This is the exact behaviour in production: `executor.py` forces `prediction = 0` and stores the would-be verdict as `shadow_prediction`; `risk/engine.py` excludes the signal.
  - otherwise → `"candidate"`
- `algorithm` values are taken **verbatim** from the manager (`"XGBoost"`, `"Logistic_Regression"`, …). Only the **display** form may replace underscores with spaces; the stored value is never rewritten.
- `other_algorithms`: every distinct `algorithm` across `routes[].candidates` that is not one of `"Random Forest"`, `"XGBoost"`, `"LightGBM"`, with `selected` (count of routes where it is the selected candidate), `candidate_count`, and `routes` (route names).
- `note` must be a plain sentence for the upload page, e.g. "Static analysis only — no ML candidate has trustworthy evaluation evidence for this format." Never claim a model that is not selected.
- `security_intelligence`: `MISPConfig.from_env()` → `is_configured()` and the `MISP_ENABLED` flag. Read it defensively (`try/except` → `False`), because a missing environment must not 500 the About page.
- Do **not** mutate any registry, write any file, or call `activate_selection`. Do not change any model's `is_active`, `report_only` flag, threshold, or ranking.

- [ ] **Step 4: Run and watch it pass**

Run: `.venv\Scripts\python.exe -m pytest tests/unit/test_presentation.py -v` → PASS.

- [ ] **Step 5: Diff review**

Run: `git diff --stat malguard/dashboard/presentation.py tests/unit/test_presentation.py` and confirm only the new files appear.

---

### Task 3: Wire the handlers and fix the footer claim

**Files:**
- Modify: `malguard/dashboard/routes.py:105-148` (`footer_stats`), `:490-503` (`upload_page`), `:736-807` (`models_page`), `:707-733` (`about_page`)
- Test: `tests/integration/test_frontend_presentation.py`

**Interfaces:**
- Consumes: `presentation.build_capabilities()` (Task 2).
- Produces: every dashboard page context gains a `capabilities` key with the Task 2 shape. `footer_stats()` returns `{"route_count": int, "format_count": int, "extension_count": int, "algorithm_family_count": int, "app_version": str}` and **no** `model_name`, `model_version`, `test_accuracy*` keys.

- [ ] **Step 1: Write the failing tests**

Create `tests/integration/test_frontend_presentation.py`:

- `test_upload_page_renders_the_capability_matrix(client)` — `GET /dashboard/upload` → 200 and the body contains every extension from `capabilities["formats"]`, and contains the `ml_state` of at least one format that is **not** `"selected"`.
- `test_upload_page_makes_no_claim_for_a_format_without_ml(client)` — for a format whose `ml_state != "selected"`, its row must not contain the name of any selected candidate of any *other* route. (Guards against a blanket "ML model: X" line.)
- `test_models_page_shows_the_selected_candidate_not_the_first_one(client)` — for every route with a selection, the rendered page contains that candidate's name; and for the `rar` route (whose selected candidate is a Logistic Regression candidate that is **not** an algorithm-family candidate), the page does not label a different candidate `(selected)`.
- `test_models_page_has_no_positional_selection_logic(client)` — the rendered page contains the string `loop.index0` zero times and no `"(selected)"` suffix produced by list position.
- `test_footer_no_longer_advertises_one_global_model(client)` — `GET /dashboard` body does **not** contain the old `Model` + `v` + accuracy footer claim; it contains the route count and format count instead.
- `test_about_page_reports_the_three_families(client)` — `GET /dashboard/about` body contains "Random Forest", "XGBoost" and "LightGBM", and does not present a singular `active_model` headline.

- [ ] **Step 2: Run and watch it fail**

Run: `.venv\Scripts\python.exe -m pytest tests/integration/test_frontend_presentation.py -v`
Expected: FAIL (no `capabilities` in context; footer still shows the global model; models page still has `loop.index0`).

- [ ] **Step 3: Wire the handlers**

In `malguard/dashboard/routes.py`:

- `footer_stats()`: return the new dict. `route_count` = `len(PRODUCTION_ROUTES)`; `format_count` = number of format groups from `capabilities["formats"]`; `extension_count` = `len(ALL_EXTENSIONS)`; `algorithm_family_count` = `len(capabilities["algorithms"])`; `app_version` = `SERVICE_VERSION`. Keep the docstring's warning about pooled class-C accuracy — the fix is *removing* the claim, not relabelling it.
- `upload_page()`: add `"capabilities": build_capabilities()` to the context (keep `max_upload_mb` and `supported_types`).
- `models_page()`: replace the hand-rolled `route_matrix`/`family_stats` construction with `caps = build_capabilities()` and pass `"route_matrix": caps["routes"]`, `"family_stats": caps["algorithms"]`, `"capabilities": caps`. Keep `"models"` and `"compatibility"` keys so existing template references keep working.
- `about_page()`: add `"capabilities": build_capabilities()`; keep `runtime`, `active_model`, `accuracy`, `auc`, `feature_count`, `format_count`, `extension_count` for now (Task 9 removes the singular-model framing).

- [ ] **Step 4: Run and watch it pass**

Run: `.venv\Scripts\python.exe -m pytest tests/integration/test_frontend_presentation.py -v` → PASS.

- [ ] **Step 5: Guard against regressions**

Run: `.venv\Scripts\python.exe -m pytest tests/integration/test_dashboard_rendering.py tests/integration/test_history_rendering.py tests/integration/test_content_integrity.py -q` → PASS.

---

### Task 4: Shared layout — `base.html` and `_macros.html`

**Files:**
- Create: `malguard/dashboard/templates/_macros.html`
- Modify (rewrite): `malguard/dashboard/templates/base.html`
- Test: `tests/integration/test_frontend_a11y.py`

**Interfaces:**
- Consumes: `capabilities` (Task 3), `footer_stats()` (Task 3), `current_user(request)`, `app_version`, `csp_nonce(request)`.
- Produces: `malguard/dashboard/templates/_macros.html` exposing these macros, which later tasks import with `{% from "_macros.html import ... %}`:
  - `status_pill(state, label=None)` → `<span class="mg-pill mg-pill-{{ state }}">{{ label or state|replace('_',' ')|title }}</span>`
  - `severity_chip(level, text)` → `<span class="mg-severity mg-severity-{{ level }}">{{ text }}</span>`
  - `evidence_badge(evidence_class)` → `<span class="mg-pill mg-pill-candidate">{{ evidence_class or 'unrecorded' }}</span>`
  - `metric_cell(value, evidence_class=None)` → formatted number or `—`, plus the evidence badge. Format: `'%.4f'` for floats, `'%s'` otherwise; `None` → `—`.
  - `empty_state(title, body, action_url=None, action_label=None)` → `<div class="mg-empty">…</div>`
  - `page_header(eyebrow, title, lede=None)` → `<header class="mg-page-header">…</header>`
  - `alert(tone, title, body)` → `<div class="mg-alert mg-alert-{{ tone }}" role="alert">…</div>`

- [ ] **Step 1: Write the failing a11y tests**

Create `tests/integration/test_frontend_a11y.py`:

- `test_base_has_a_skip_link_to_the_main_content(client)` — `GET /dashboard` body contains an `<a href="#main-content" class="mg-skip-link">` and an element with `id="main-content"`.
- `test_base_nav_is_a_named_landmark(client)` — the body contains `<nav` with an `aria-label`.
- `test_footer_states_facts_without_a_single_global_model(client)` — the body contains the route count and format count, and contains no `Model` name/version/accuracy trio.
- `test_every_interactive_control_has_an_accessible_name(client)` — for each of `/dashboard`, `/dashboard/upload`, `/dashboard/models`, `/dashboard/reports`, `/dashboard/about`, every `<button>` and `<a>` has text content or an `aria-label`.
- `test_no_template_uses_an_inline_event_handler` — already covered by `tests/integration/test_dashboard_rendering.py::TestNoInlineEventHandlers`; do not duplicate it.
- `test_table_headers_have_scope` — a template-level test that every `<th>` in `malguard/dashboard/templates/*.html` carries `scope="col"` or `scope="row"`.

- [ ] **Step 2: Run and watch it fail**

Run: `.venv\Scripts\python.exe -m pytest tests/integration/test_frontend_a11y.py -v`
Expected: FAIL (no skip link, no `aria-label` on nav, no `mg-skip-link`).

- [ ] **Step 3: Write `_macros.html`**

Create the six macros exactly as specified in the Interfaces block. Every macro must escape its inputs with Jinja's default autoescaping (never `|safe` on user data). `metric_cell` must render `—` (em dash) for `None`.

- [ ] **Step 4: Rewrite `base.html`**

Preserve: the `{% block %}` names `title`, `content`, `extra_scripts`, and the per-page nav markers (`nav_dashboard`, `nav_reports`, `nav_models`, `nav_about`, `nav_upload`) — other templates override them. Preserve: `csp_nonce(request)` on every inline `<script>`, the Chart.js `<script defer src="/static/vendor/chartjs/chart.umd.min.js">` tag, `app.js` loading **before** the `extra_scripts` block, the user menu with `principal.username` / `principal.role` / `principal.auth_method`, and the `v{{ app_version }}` chip.

Change:
- Add `<a href="#main-content" class="mg-skip-link">Skip to main content</a>` as the first element of `<body>`, and `<main id="main-content" tabindex="-1">` around `{% block content %}`.
- `<nav aria-label="Primary">`.
- The footer: replace the single-model line with the facts from `footer_stats()` — `{{ fs.route_count }} format routes · {{ fs.format_count }} format groups · {{ fs.extension_count }} accepted extensions · {{ fs.algorithm_family_count }} algorithm families`, plus `v{{ app_version }}`. **Remove** `model_name`, `model_version`, `test_accuracy` rendering entirely.
- Give the nav a responsive treatment using only classes defined in `app.css` or `malguard.components.css`.
- Keep the existing user-menu JS (it is nonce'd, keyboard-operable, and sets `aria-expanded`). **Do NOT add `role="menu"` / `role="menuitem"`.** The menu is a *disclosure* (a button that shows and hides a panel), not an application menu; labelling it as a menu would require the full menu keyboard contract (arrow-key navigation, `menuitem` focus management, Escape handling) that the component does not implement. Keep the existing pattern: a `<button aria-haspopup="true" aria-expanded="false" aria-controls="user-dropdown">` that toggles the panel, the panel carrying `aria-labelledby` pointing at the button's id, and the existing click-outside close.

- [ ] **Step 5: Run and watch it pass**

Run: `.venv\Scripts\python.exe -m pytest tests/integration/test_frontend_a11y.py tests/integration/test_frontend_script_order.py tests/integration/security/test_security_headers.py -v` → PASS.

- [ ] **Step 6: Run the class gate again**

Run: `.venv\Scripts\python.exe -m pytest tests/unit/test_frontend_class_coverage.py -v` → PASS (the new markup must only use classes that exist).

---

### Task 5: Upload page — honest capability matrix and operable file selection

**Files:**
- Modify (rewrite): `malguard/dashboard/templates/upload.html`
- Test: `tests/integration/test_frontend_presentation.py` (extend), `tests/integration/test_upload_progress.py` (must stay green)

**Interfaces:**
- Consumes: `capabilities["formats"]`, `max_upload_mb`, `supported_types`, `csp_nonce(request)`, `window.MalGuard` (`csrfFetch`, `trackAnalysis`, `rememberPending`, `forgetPending`, `recallPending`, `HttpError`, `OUTCOME`, `redirectToLogin`).
- Produces: the rendered upload page; element ids preserved: `fileInput`, `dropZone`, `fileInfo`, `clearBtn`, `submitBtn`, `btnText`, `btnSpinner`, `progressSection`, `resultSection`.

- [ ] **Step 1: Write the failing tests**

Extend `tests/integration/test_frontend_presentation.py`:

- `test_upload_page_lists_static_and_ml_capability_separately(client)` — the page contains a table whose header row names static analysis and ML scoring as two distinct columns; for every format, the row shows its `static_analysis` truthiness and its `ml_state` label.
- `test_upload_page_never_claims_ml_for_a_format_without_it(client)` — for every format with `ml_state != "selected"`, the rendered row for that format contains no model name and no accuracy number.
- `test_upload_page_omits_retired_formats(client)` — the strings `RTF`, `ODF`, `.rtf`, `.odf` do not appear in the body.
- `test_upload_page_states_the_real_size_limit(client)` — the body contains the value of `settings.max_upload_size_mb`.
- `test_upload_dropzone_is_keyboard_operable(client)` — the element with `id="dropZone"` has `tabindex="0"`, `role="button"`, and an accessible name; the page has no `onclick=`/`onkeydown=` attribute (CSP).
- `test_upload_page_has_no_dead_mode_branches(client)` — the body does not contain `modeOptions` or `modeHelpText`.
- `test_upload_error_region_is_announced(client)` — the body contains `role="alert"` and a progress region with `aria-live`.

- [ ] **Step 2: Run and watch it fail**

Run: `.venv\Scripts\python.exe -m pytest tests/integration/test_frontend_presentation.py -v -k upload`
Expected: FAIL (old hardcoded format claims; no `role="button"` on the dropzone; `modeOptions` still present).

- [ ] **Step 3: Rewrite the page**

Structure (server-rendered, in this order): page header → "supported formats" capability table → file-selection card → progress region → result region.

- Capability table: one row per `capabilities["formats"]` entry. Columns: **Format** (label + extension chips), **Static analysis** (`Available` / `Not available`), **ML scoring** (the `status_pill(ml_state)`), **Model in use** (`ml_candidate` + `ml_algorithm` + `ml_version` when `ml_state == "selected"`, otherwise `—`), **Note** (`note`). Never render a model name for a non-selected format. Render the format group's `category` as a row group label.
- Dropzone: keep `<input type="file" id="fileInput" class="sr-only" required>` with a visible `<label for="fileInput">` **and** make `#dropZone` a `<div role="button" tabindex="0" aria-describedby="dropzone-help">` that forwards Enter/Space to the input. The click target is inside a `<label for="fileInput">` so pointer users still work; the `role="button"` + key handling covers keyboard users.
- Client-side validation before submit: show the chosen file's **name and size** in `#fileInfo`, and refuse (with a `role="alert"` notice) when the size exceeds `max_upload_mb` — using the same value the server enforces.
- Delete the dead `modeOptions` / `modeHelpText` branches.
- Keep the existing submit → `MG.csrfFetch` → `MG.trackAnalysis` flow, the `resumeAfterRefresh` behaviour, and every existing outcome branch (COMPLETED / FAILED / UNAUTHORIZED / UNREACHABLE / SLOW). Keep `role="status" aria-live="polite"` on `#progressSection` and `role="alert"` + `tabindex="-1"` + `focus()` on notices.
- Inline `<script>` keeps `nonce="{{ csp_nonce(request) }}"`. Add no `fetch()` of its own; use `MG.csrfFetch` as today.

- [ ] **Step 4: Run and watch it pass**

Run: `.venv\Scripts\python.exe -m pytest tests/integration/test_frontend_presentation.py -v -k upload` → PASS.

- [ ] **Step 5: Guard the JS contract**

Run: `.venv\Scripts\python.exe -m pytest tests/integration/test_upload_progress.py tests/integration/test_dashboard_rendering.py -q` → PASS (the Node harness drives `app.js`, which must be unchanged).

- [ ] **Step 6: Class gate**

Run: `.venv\Scripts\python.exe -m pytest tests/unit/test_frontend_class_coverage.py -v` → PASS.

---

### Task 6: Models page — selection from the record, not from list position

**Files:**
- Modify (rewrite): `malguard/dashboard/templates/models.html`
- Test: `tests/integration/test_frontend_presentation.py` (extend)

**Interfaces:**
- Consumes: `route_matrix` (= `capabilities["routes"]`), `family_stats` (= `capabilities["algorithms"]`), `models`, `compatibility`, `csp_nonce(request)`.
- Produces: the rendered models page. No inline `<script>` at all (the delegated-listener block is removed in favour of native `<details>`).

- [ ] **Step 1: Write the failing tests**

Extend `tests/integration/test_frontend_presentation.py`:

- `test_models_page_shows_exactly_three_family_cards(client)` — the body contains exactly three family headings: "Random Forest", "XGBoost", "LightGBM"; and contains no fourth algorithm-family heading. (Logistic Regression may appear as a *selected candidate name*, never as a family card.)
- `test_models_page_marks_the_recorded_selection(client)` — for every route with a selection, the rendered row for that route contains the selected candidate's name and a `mg-pill-selected` marker; assert the marker appears once per route.
- `test_models_page_marks_no_other_candidate_as_selected(client)` — for every route, exactly one candidate carries the selected marker; the count of `mg-pill-selected` occurrences equals the number of routes that have a selection.
- `test_models_page_uses_native_details_for_comparison(client)` — the body contains `<details` and `<summary`, and contains **no** `onclick=` attribute.
- `test_models_page_shows_unavailable_routes_explicitly(client)` — a route with no selection shows an "Unavailable" pill and the manager's reason text; the page does not leave that route's row blank.
- `test_models_page_has_no_pooled_metrics(client)` — the body contains no accuracy value that is not attached to a specific candidate; assert the rendered numbers all appear inside a candidate row.
- `test_models_page_separates_version_history(client)` — the version history for a route is inside its own `<details>`/section, distinct from the route comparison.
- `test_retired_candidates_have_no_activate_action(client)` — the body contains no "Activate" control anywhere.

- [ ] **Step 2: Run and watch it fail**

Run: `.venv\Scripts\python.exe -m pytest tests/integration/test_frontend_presentation.py -v -k models`
Expected: FAIL (positional `(selected)` labels, `<div onclick=…>` expanders, no `mg-pill-selected`).

- [ ] **Step 3: Rewrite the page**

Five sections, in this order:

- **A — Algorithm families (exactly three).** One card per key of `family_stats` ("Random Forest", "XGBoost", "LightGBM"). Each card shows `selected`, `compatible`, `validated`, `candidate_count` counts with explanatory labels. **No metric values** — pooled/aggregate performance numbers are forbidden here. Each family gets a distinct, non-colour-only identifier (the family name + a short role line).
- **B — Route selection matrix.** One `<table>` with `<th scope="col">` headers: Route · File type · Selected candidate · Version · Algorithm · Evidence · Enforcement · Status. The **Selected candidate** cell is found by matching `candidate["candidate_id"] == entry["selected_candidate_id"]` — **never** by list position and **never** by `name` alone (two candidates in the same route can share a `name` and differ only by version). The **Status** cell is `status_pill(entry.selection_status)`.
- **C — Per-route comparison.** For each route, a native `<details class="mg-expander"><summary>…</summary>` containing a candidate table: Candidate · Version · Algorithm · Accuracy · F1 · MCC · AUC-ROC · Evidence · Status. The selected candidate's row carries `status_pill("selected")`; eligible-but-not-selected carry `status_pill("eligible")`; others carry their `display_status`. Metrics come from `candidate["validation_metrics"]` via `metric_cell`; a missing metric renders `—`. **The archive routes legitimately have no `accuracy` and no `f1` key** in the authoritative validation block (`provenance.evaluation_report.threshold_selection.selected`) — those cells render `—`; do not derive or invent them. Where the route's enforcement mode is `report_only`, say in plain language that the model score is recorded but **not enforced** (it does not affect the verdict or the risk score).
- **D — Version history.** Per route, a separate `<details>` listing the candidates that are not the current selection (`status` `historical` / `retired` / `candidate`), each with name, version, algorithm, evidence class. No Activate button, no action form.
- **E — Status legend.** The eight states with a one-line explanation each, using the same pills.
- **F — Other algorithms (non-family), rendered transparently.** After the three family cards in Section A, render an `other_algorithms` block: every algorithm that appears in a route's candidate list but is not one of the three primary families (today `Logistic_Regression`), with the routes where it is currently the **selected** candidate, its candidate count, and a plain-language explanation that it is a trainable model type that is **not** one of the product's three advertised primary families, and that on the routes listed it is currently selected in **report-only** mode (its score is recorded, its verdict is not enforced). This block must be rendered from `other_algorithms` (backend truth), never hand-written, and it must appear even when the count is zero (as "No non-family algorithms are currently selected.").

Also: add the **selection reason** for each route (`entry.selection_reason`) and, when a route has no selection, the reason it has none. Use `entry.selection_policy_version` / `entry.selected_at` as provenance lines.

- [ ] **Step 4: Run and watch it pass**

Run: `.venv\Scripts\python.exe -m pytest tests/integration/test_frontend_presentation.py -v -k models` → PASS.

- [ ] **Step 5: Guard the CSP and class gates**

Run: `.venv\Scripts\python.exe -m pytest tests/integration/security/test_security_headers.py tests/unit/test_frontend_class_coverage.py -v` → PASS.

---

### Task 7: Dashboard — real stats, chart with a text equivalent

**Files:**
- Modify (rewrite): `malguard/dashboard/templates/index.html`
- Test: `tests/integration/test_frontend_presentation.py` (extend)

**Interfaces:**
- Consumes: `stats` (`total`, `malicious`, `benign`, `inconclusive`, `failed`), `avg_confidence`, `confidence_sample`, `recent`, `detection_data` (`labels`, `total`, `malware`), `threat_data` (`low`, `medium`, `high`, `critical`), `risk_scope_note`, `recent_scope`, `csp_nonce(request)`.
- Produces: the rendered dashboard; Chart.js chart + an always-present text/table equivalent.

- [ ] **Step 1: Write the failing tests**

Extend `tests/integration/test_frontend_presentation.py`:

- `test_dashboard_stat_tiles_are_labelled(client)` — each of the five numbers has a visible label (`Files analysed`, `Malicious`, `Benign`, `Inconclusive`, `Failed`); assert no bare number is rendered without an adjacent label.
- `test_dashboard_has_a_text_equivalent_for_each_chart(client)` — for both canvases there is a corresponding `<table>`/list in the DOM (not hidden) that carries the same figures.
- `test_dashboard_charts_are_aria_labelled(client)` — each `<canvas>` has `role="img"` and an `aria-label`.
- `test_dashboard_does_not_render_zero_confidence(client)` — the confidence line renders "unavailable"/"—" when `avg_confidence is None`, never `0`.
- `test_dashboard_empty_state_when_no_scans(client)` — with an empty database the page shows the empty state and no chart is drawn from fabricated data (assert the `tojson` payload for `detection_data` has zero-length labels).

- [ ] **Step 2: Run and watch it fail**

Run: `.venv\Scripts\python.exe -m pytest tests/integration/test_frontend_presentation.py -v -k dashboard`
Expected: FAIL (no `role="img"`, no text equivalent, chart labels hardcoded).

- [ ] **Step 3: Rewrite the page**

- Five stat tiles from `stats` (including `failed`, which the old page folded into "Inconclusive / Failed").
- Confidence: render only when `avg_confidence is not none`, and show the sample size (`confidence_sample`) next to it.
- Two charts, each with `role="img"` + `aria-label`, **plus** a visually-present table carrying the same values (`detection_data`: day / total / malware; `threat_data`: level / count).
- The chart script keeps the `typeof Chart === 'undefined'` guard and the `DOMContentLoaded` pattern. Chart **labels** come from the JSON payload only — remove the hardcoded `['Low','Medium','High','Critical']` array and use `Object.keys(threatData)`.
- The recent-scans table gains `scope="col"` on every `<th>`, keeps the `risk-{{ r.risk_level }}` class (defined in `malguard.src.css` → compiled), and shows "Not scored" instead of `0/100` for unscored rows.

- [ ] **Step 4: Run and watch it pass**

Run: `.venv\Scripts\python.exe -m pytest tests/integration/test_frontend_presentation.py -v -k dashboard` → PASS.
Run: `.venv\Scripts\python.exe -m pytest tests/integration/test_dashboard_rendering.py tests/integration/test_frontend_script_order.py -q` → PASS.

---

### Task 8: Analysis detail — honest per-engine states

**Files:**
- Modify (rewrite): `malguard/dashboard/templates/analysis_detail.html`
- Test: `tests/integration/test_frontend_presentation.py` (extend)

**Interfaces:**
- Consumes: `result` (`build_analysis_response` shape), `security_intelligence`, `top_features`, `local`, `explanation_state`, `ml_capability`, `capability_label`, `capability`, `pe_subtype_label`, `ml_declined`, `ml_declined_message`, `not_validated_message`, `csp_nonce(request)`.
- Produces: the rendered analysis page.

- [ ] **Step 1: Write the failing tests**

Extend `tests/integration/test_frontend_presentation.py`:

- `test_analysis_detail_distinguishes_states(client, seeded_analysis)` — for a successful ML analysis the page shows a verdict + confidence; for an analysis with no ML result it shows the decline/unsupported message and **not** a score; for a failed analysis it shows the error, not a verdict.
- `test_analysis_detail_labels_security_intelligence_states(client, seeded_analysis)` — the security-intelligence section renders a distinct label per engine status (`completed_with_findings`, `completed_no_findings`, `not_configured`, `error`, `timeout`, `unsupported_input`) and the labels are not colour-only.
- `test_analysis_detail_has_no_fabricated_sections(client, seeded_analysis)` — the page contains no section for an engine that did not run; assert the rendered body has no "YARA findings" heading when YARA produced nothing.
- `test_analysis_detail_tables_have_scope(client, seeded_analysis)` — every `<th>` in the rendered page has `scope`.

- [ ] **Step 2: Run and watch it fail**

Run: `.venv\Scripts\python.exe -m pytest tests/integration/test_frontend_presentation.py -v -k analysis_detail`
Expected: FAIL on the new state/label assertions.

- [ ] **Step 3: Rewrite the page**

Keep the existing information architecture (file identity, ML result, explanation, global importance, risk breakdown, metadata, evidence & diagnostics, security intelligence) and its existing empty/guard branches — they are already honest. Change:

- Replace the ad-hoc severity chips with `severity_chip(level, text)` so severity always carries a text label.
- Replace the SI status `<span>` with `status_pill(...)` mapped from `EngineStatus` values, so *not configured*, *no findings*, *findings*, *unavailable* and *error* are visually and textually distinct.
- Remove the purple palette (`bg-purple-50`, `text-purple-700`, `border-purple-100`, `text-purple-900`) in favour of the token palette.
- Give every `<th>` a `scope`, every table a `<caption class="sr-only">`, and every `<details>` a `<summary>`.
- Keep the CSP-safe inline `<script>` for the feature-importance chart (nonce'd) and keep `mg-contrib-*` / `mg-imp-*` width classes — they are defined in `malguard.src.css` and compiled.

- [ ] **Step 4: Run and watch it pass**

Run: `.venv\Scripts\python.exe -m pytest tests/integration/test_frontend_presentation.py -v -k analysis_detail` → PASS.
Run: `.venv\Scripts\python.exe -m pytest tests/integration/test_content_integrity.py -q` → PASS.

---

### Task 9: Reports and About — consistent history view and honest architecture

**Files:**
- Modify (rewrite): `malguard/dashboard/templates/reports.html`, `malguard/dashboard/templates/about.html`
- Test: `tests/integration/test_frontend_presentation.py` (extend), `tests/integration/test_history_rendering.py` (must stay green)

**Interfaces:**
- Consumes: `page` (`HistoryPage`), `query` (`HistoryQuery`), `analyses`, `file_type_options`, `capabilities` (Task 3), `runtime`, `active_model`, `accuracy`, `auc`, `feature_count`, `format_count`, `extension_count`.
- Produces: both rendered pages.

- [ ] **Step 1: Write the failing tests**

Extend `tests/integration/test_frontend_presentation.py`:

- `test_reports_page_keeps_server_side_filters(client)` — the filter form is a GET form to `/dashboard/history` with labelled `search`, `verdict`, `file_type`, `date_from`, `date_to` inputs; assert no client-side filtering JS.
- `test_reports_page_shows_honest_empty_states(client)` — with no rows the page shows "No reports yet"; with filters that match nothing it shows "No analyses match these filters" plus a clear-filters link.
- `test_about_page_describes_three_families_not_one_active_model(client)` — the body contains "Random Forest", "XGBoost", "LightGBM" and does not present the singular `active_model` as *the* model.
- `test_about_page_lists_the_real_capabilities(client)` — every entry in the capabilities list comes from `capabilities["formats"]` / the registry, not from the hardcoded nine-item list currently in `routes.py:721-731`.
- `test_about_page_reports_misp_state_honestly(client)` — the page states whether MISP threat intelligence is configured, using the value from `capabilities["security_intelligence"]`.

- [ ] **Step 2: Run and watch it fail**

Run: `.venv\Scripts\python.exe -m pytest tests/integration/test_frontend_presentation.py -v -k "reports or about"`
Expected: FAIL (about still uses the singular `active_model` and the hardcoded capability list).

- [ ] **Step 3: Rewrite `reports.html`**

- Keep the server-side GET filters, the verdict-count summary (`role="status" aria-live="polite"`), the table, the PDF download link, and the pagination (`aria-current`, `aria-disabled`) — all of them already satisfy the spec.
- Change: consistent `mg-*` cards/tables, `scope="col"` on every `<th>`, `status_pill` for verdicts, `severity_chip` for risk, `empty_state` macro for the two empty states, and `metric`-styled numeric columns.

- [ ] **Step 4: Rewrite `about.html`**

- Replace the singular `active_model` headline with: the **service version**, the **three algorithm families** (from `capabilities["algorithms"]`), the **route architecture** (one row per production route: route, selected candidate, algorithm, enforcement — so the page never implies one global model), and the **format capability matrix** (reuse `capabilities["formats"]`).
- Drop the hardcoded nine-item `capabilities` list in `routes.py:721-731` and pass the registry-derived list instead (keep the context key name `capabilities`).
- Replace the orphaned `closed_title` / `closed_explanation` references (they belong to `signup.html`) with nothing.
- Keep the runtime disclosure ("values above are read from the running process").
- Keep `accuracy` / `auc` rendering **only** where a reproduced figure exists (`accuracy.displayable`); otherwise render `—` with the withheld reason — never a pooled class-C number.

- [ ] **Step 5: Run and watch it pass**

Run: `.venv\Scripts\python.exe -m pytest tests/integration/test_frontend_presentation.py -v -k "reports or about"` → PASS.
Run: `.venv\Scripts\python.exe -m pytest tests/integration/test_history_rendering.py -q` → PASS.

---

### Task 10: Login and Signup — one auth layout, de-duplicated JS

**Files:**
- Modify (rewrite): `malguard/dashboard/templates/login.html`, `malguard/dashboard/templates/signup.html`
- Test: `tests/integration/test_frontend_a11y.py` (extend)

**Interfaces:**
- Consumes: `setup_open`, `closed_title`, `closed_explanation`, `csp_nonce(request)`, and the `window.MalGuard` API for CSRF/redirect.
- Produces: both rendered auth pages; a new shared `malguard/dashboard/static/js/auth.js` exposing `window.MalGuardAuth` with `init(options)`.

- [ ] **Step 1: Write the failing tests**

Extend `tests/integration/test_frontend_a11y.py`:

- `test_auth_pages_have_labelled_fields(client)` — every `<input>` on `/login` and `/signup` has a matching `<label for>`.
- `test_auth_banner_is_announced(client)` — the banner container carries `role="alert"`.
- `test_auth_pages_have_no_duplicate_script_logic(client)` — the rendered pages contain no inline `fetch('/api/v1/auth/me')` or `fetch('/api/v1/auth/login')`; they call the shared module instead.
- `test_signup_closed_state_is_clear(client)` — when setup is closed the page shows the closed title/explanation and no password fields.

- [ ] **Step 2: Run and watch it fail**

Run: `.venv\Scripts\python.exe -m pytest tests/integration/test_frontend_a11y.py -v -k auth`
Expected: FAIL (duplicate inline fetch logic; no `role="alert"`).

- [ ] **Step 3: Extract the shared auth script**

Create `malguard/dashboard/static/js/auth.js` (same-origin, no build step) exporting `window.MalGuardAuth.init({ mode })` where `mode` is `"login"` or `"signup"`. Move the shared behaviour exactly as it exists today: `readCsrf` / `csrfHeaders`, `TONES`, `setBusy`, the `/api/v1/auth/me` auto-redirect check, the banner writer (`role="alert"` + focus), the error taxonomy (429 / 403 / 422 / 409 / network), and the "already signed in" redirect. **Behaviour must not change** — only the location and the ARIA attributes.

- [ ] **Step 4: Rewrite the two pages**

- Keep them standalone (they do not extend `base.html` today) but give them the same visual language: `mg-card`, `mg-btn-primary`, the token palette, and the same page shell.
- Keep every existing validation rule (12 characters, not all digits, confirmation match, `maxlength`, `autocomplete`).
- Replace the inline scripts with `<script src="/static/js/auth.js" defer></script>` plus a tiny nonce'd inline bootstrap that calls `window.MalGuardAuth.init({ mode: '…' })` — or, if the init can be data-driven, put the mode in a `data-` attribute on `<body>` and drop the inline script entirely (preferred: no inline JS at all).
- Add `role="alert"` to the banner container and `aria-describedby` from each field to its hint text.

- [ ] **Step 5: Run and watch it pass**

Run: `.venv\Scripts\python.exe -m pytest tests/integration/test_frontend_a11y.py -v` → PASS.
Run: `.venv\Scripts\python.exe -m pytest tests/unit/test_frontend_class_coverage.py tests/integration/security/test_security_headers.py -v` → PASS.

---

### Task 11: Integration verification

**Files:**
- No production changes unless a failure is found.
- Test: the existing suites.

- [ ] **Step 1: Run the focused frontend suites**

Run:
```
.venv\Scripts\python.exe -m pytest tests/unit/test_frontend_class_coverage.py tests/unit/test_presentation.py tests/integration/test_frontend_presentation.py tests/integration/test_frontend_a11y.py tests/integration/test_dashboard_rendering.py tests/integration/test_history_rendering.py tests/integration/test_frontend_script_order.py tests/integration/test_content_integrity.py tests/integration/test_upload_progress.py tests/integration/security/test_security_headers.py -q
```
Expected: all PASS.

- [ ] **Step 2: Run the full unit suite**

Run: `.venv\Scripts\python.exe -m pytest tests/unit -q`
Expected: 0 failures. (The previous mission's baseline was 4085 passed / 0 failed / 152 skipped / 1 xfailed — report the fresh numbers, not these.)

- [ ] **Step 3: Run the class-coverage script as CI does**

Run: `.venv\Scripts\python.exe scripts/check_frontend_classes.py` → exit 0.
Run: `.venv\Scripts\python.exe scripts/check_risk_level_classes.py` → exit 0.

- [ ] **Step 4: Attempt browser verification, honestly**

Run: `.venv\Scripts\python.exe scripts/verify_browser_offline.py` and `.venv\Scripts\python.exe scripts/verify_browser_workflows.py`.
If Playwright or Chrome is unavailable, **record that as a limitation** in the report — do not claim visual verification and do not fabricate screenshots. If they run, record the JSON verdict files' actual contents.

- [ ] **Step 5: Diff review**

Run: `git status --porcelain` and `git diff --stat`. Confirm: no files under `models/`, `data/`, `malguard/security_intelligence/`, `malguard/ml/` were touched; `data/malguard.db` is still absent (it was deleted earlier — do not recreate it); nothing is staged or committed.

---

### Task 12: The two reports and final review

**Files:**
- Create: `docs/reports/MALGUARD_FRONTEND_UI_UX_AUDIT_AND_REDESIGN_REPORT.md`
- Create: `docs/reports/MALGUARD_PAGE_INVENTORY.md` → **the required filename is `docs/reports/MALGUARD_FRONTEND_PAGE_INVENTORY.md`**
- Modify: `.planning/2026-11-20-frontend-ui-ux-redesign/{task_plan.md,findings.md,progress.md}`

- [ ] **Step 1: Write the audit & redesign report**

Include, with evidence and no invented claims: the audit findings (per-page inventory, the 11 pre-existing + 13 introduced missing CSS tokens, the positional-selection defect, the broken `entry.selection` key, the global-model footer claim, the duplicated auth JS, the non-semantic dropzone, the CSP-unsafe inline handlers, the copy with orphaned context variables); the design-system decisions and the **two documented deviations** from the `ui-ux-pro-max` raw output (glassmorphism/hero-pattern rejected; Google-Fonts typography rejected); the **Skills-used table listing only skills actually inspected and applied** (`ui-ux-pro-max`, `brainstorming`, `audit-context-building`, `planning-with-files`, `dispatching-parallel-agents`, `test-driven-development`, `verification-before-completion`, `writing-plans`, `ponytail`) plus an explicit statement that `frontend-design`, `design-system`, `accessibility` and dedicated HTML/CSS/JS skills were **not installed** and what was used instead; the before/after per page; the accessibility work; the frontend security review (`innerHTML`/`unsafe` usage, XSS surface, internal paths, sensitive data, CSRF, client-side-only authorization); the test results with the **fresh** numbers; and an explicit statement of what was **not** checked (browser rendering, if Playwright was unavailable).

- [ ] **Step 2: Write the page inventory**

One section per production template with: path, parent, blocks, purpose, backend route (file:line), every context key consumed and its producer, shared components used, JS/CSS dependencies, interactions, auth requirement, and the outdated information it carried before the redesign. Add a short section listing the **non-production** HTML files (`upload_page.html` at the repo root, the two `experiments/**/index.html`) with the evidence that no route or template references them.

- [ ] **Step 3: Update the planning files**

Mark every phase complete in `task_plan.md`, append the final verification outputs to `progress.md`, and add the "Errors Encountered" entries (the Tailwind rebuild impossibility, the 24 missing tokens, the `git archive | tar` failure on Windows).

- [ ] **Step 4: Final diff review**

Run: `git status --porcelain` → confirm the working tree still contains the pre-existing uncommitted work and that **nothing is staged or committed** (`git diff --cached --stat` must be empty).
Run: `git diff --stat` → confirm only the files listed in this plan changed.

---

## Self-Review

**Spec coverage.** Every section of the spec maps to a task: §4.1 CSS strategy → Task 1; §4.2 single source of truth → Tasks 2–3; §4.3 models structure → Task 6; §4.4 visual direction → Tasks 1 + 4 + 5–10; §5.1 backend surface → Tasks 2–3; §5.2 templates → Tasks 4–10 (all nine files); §5.3 JS → Tasks 5 + 10; §6 testing → Tasks 1–11; §7 deliverables → Task 12; §8 builder's calls → reflected in the Global Constraints and Task 1/6/10.

**Step scan.** No step says "handle edge cases" or "write appropriate tests"; every step names the file, the symbol, and the assertion. Code blocks appear only where the algorithm is not otherwise determined (the test bodies in Tasks 1 and 3, the `build_capabilities()` key list in Task 2).

**Type consistency.** `build_capabilities()` (Task 2) is the sole producer of `capabilities`; Task 3 passes it under the key `capabilities`; `route_matrix`/`family_stats` keep their existing names and are re-pointed at `capabilities["routes"]`/`capabilities["algorithms"]`. The macro names in Task 4 (`status_pill`, `severity_chip`, `evidence_badge`, `metric_cell`, `empty_state`, `page_header`, `alert`) are the only names Tasks 5–10 may call. `capabilities["formats"][i]["ml_state"]` is the single key Tasks 5, 9 and 12 read.

**Review Focus.** All six failure modes are pinned: #1 → Task 5 (`test_upload_page_never_claims_ml_for_a_format_without_it`); #2 → Task 6 (`test_models_page_marks_no_other_candidate_as_selected`); #3 → Task 6 (`test_models_page_shows_unavailable_routes_explicitly`); #4 → Task 7 (`test_dashboard_empty_state_when_no_scans`) + Task 9 (`test_reports_page_shows_honest_empty_states`); #5 → Task 5 (existing recovery branches + the size-limit test); #6 → Task 5/6 (all state is server-rendered).

**Proportion.** The plan is shorter than the code it produces: the nine template rewrites are specified by section, by the data each section consumes, and by the tests that pin them — not by transcribing the HTML.
