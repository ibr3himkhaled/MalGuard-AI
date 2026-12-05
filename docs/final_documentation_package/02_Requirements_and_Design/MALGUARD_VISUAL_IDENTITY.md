# MalGuard Visual Identity — React Console

Status: approved design source for the React transformation. Supersedes the generic palette in `design-system/malguard/MASTER.md` for the React frontend only; the Jinja frontend and its files stay untouched as the rollback path.

## 1. Direction

A restrained SOC/EDR/SIEM console: deep graphite and midnight-navy surfaces, steel-blue structural lines, one teal/cyan action accent, and severity used only as evidence. Data density is deliberate — 12px/14px type, compact rows, sticky table headers — but nothing glows, floats, or pretends to be real time. Every number on screen comes from a backend response; unavailable values render as `—`.

Style reference chosen with `ui-ux-pro-max` (`style:data-dense-dashboard`, variance 3, motion 2, density 8) over `hud-sci-fi-fui` and `bento-box-grid`: high information density without neon, blur, glow, or decorative cards.

## 2. Colour tokens and measured contrast

Contrast ratios below are WCAG 2.1 text-on-surface ratios computed for this palette. Minimum for body text is 4.5:1; all adopted pairs clear it on every surface where they are used.

### Dark (default)

| Token | Hex | Use |
|---|---|---|
| `bg-base` | `#0B1220` | Application canvas |
| `bg-surface` | `#101A2B` | Panels, tables, cards |
| `bg-surface-2` | `#142034` | Nested panels, toolbars |
| `bg-elevated` | `#1A2940` | Menus, dialogs, hover fill |
| `border` | `#29384D` | Hairline borders |
| `border-strong` | `#3B4D66` | Focused/highlighted borders |
| `text-primary` | `#E8EEF5` | Headings, values |
| `text-secondary` | `#A3B1C2` | Labels, secondary copy |
| `text-subtle` | `#8A99AD` | Metadata, timestamps (6.01:1 on `#101A2B`, 5.05:1 on `#1A2940`) |
| `accent` | `#38B6C8` | Primary actions, active nav, links (7.22:1 on `#101A2B`) |
| `accent-hover` | `#64A6B9` | Accent hover/focus |
| `success` | `#22C55E` | Benign / healthy |
| `warning` | `#F59E0B` | Warning |
| `high` | `#F97316` | High severity |
| `critical` | `#F87171` | Critical severity (6.30:1 on `#101A2B`; `#EF4444` is only 4.63:1 there and is not used for text) |

### Light

| Token | Hex | Use |
|---|---|---|
| `bg-base` | `#F4F7FB` | Application canvas |
| `bg-surface` | `#FFFFFF` | Panels, tables, cards |
| `bg-surface-2` | `#F8FAFC` | Nested panels, toolbars |
| `bg-elevated` | `#E8EEF5` | Menus, dialogs, hover fill |
| `border` | `#CBD5E1` | Hairline borders |
| `border-strong` | `#94A3B8` | Focused/highlighted borders |
| `text-primary` | `#0B1220` | Headings, values |
| `text-secondary` | `#334155` | Labels, secondary copy |
| `text-subtle` | `#5B6B80` | Metadata, timestamps |
| `accent` | `#0E7490` | Primary actions, active nav, links (5.36:1 on white) |
| `accent-hover` | `#0369A1` | Accent hover/focus |
| `success` | `#15803D` | Benign / healthy |
| `warning` | `#B45309` | Warning |
| `high` | `#C2410C` | High severity |
| `critical` | `#B91C1C` | Critical severity |

Severity is never colour-only: each badge carries a text label and, where it encodes risk, a numeric value. Charts use direct labels and distinct line styles alongside colour.

## 3. Typography

- Sans: self-hosted **IBM Plex Sans** (UI, 400/500/600/700).
- Mono: self-hosted **IBM Plex Mono** (hashes, file names, model IDs, versions, feature names, timestamps).
- Scale: 11px eyebrow / 12px metadata / 13px table / 14px body / 16px panel title / 20px page title / 28px auth title. Line heights 1.25–1.5. No headings above 28px inside the authenticated app.
- Hashes and IDs use `font-mono`, `tracking-tight`, and truncation with a copy action — never wrapping mid-hash.

Font files are served from the app origin under `/static/fonts/`; no Google Fonts request, no CDN, no `font-src` addition to the CSP.

## 4. Space, grid, border, radius, elevation, motion

- Spacing scale: 2/4/6/8/12/16/24/32px. Panel padding 16px; dense table cells 8px 12px.
- Shell: 240px desktop sidebar (collapsed 64px), 56px top bar, 12px gutter; content max-width 1600px. Breakpoints 1280/1024/768/480.
- Borders: 1px solid `border`. No coloured gradient borders.
- Radius: 6px controls, 8px panels, 10px dialogs. No pill-shaped containers; status chips use 4px radius and are used sparingly.
- Elevation: borders and background steps only; shadow is limited to a 0 8px 24px rgba(0,0,0,.24) dialog shadow. No glow, blur, glassmorphism, or hover scale.
- Motion: 120–180ms colour/border/background transitions; one 8px fade-in for route content. `prefers-reduced-motion: reduce` disables all non-essential motion. No library that writes inline styles is used because the CSP rejects inline style attributes.

## 5. Component language

- Sidebar: grouped real routes only, active item has accent left rail and `aria-current="page"`; collapse state persisted in `localStorage`.
- Top bar: breadcrumb, theme toggle, user menu with real sign-out. No fake search box; a command palette exists only if it searches real loaded data.
- Panels: header with eyebrow label, title, provenance note, action slot; body uses tables/lists, not fake charts.
- Buttons: primary accent fill, secondary outlined, ghost for table rows; icon buttons carry `aria-label`. No hover translation.
- Badges: verdict and severity are textual; ML availability states say `Selected`, `Report only`, `Candidate`, `Static analysis only`, `Unavailable`.
- Tables: sticky header, mono hashes, sortable columns, inline empty/loading/error states, server-driven filters and pagination, horizontal scroll wrapper on small screens.
- Dialogs/drawers: native `<dialog>` with CSS; focus returns to the trigger; Escape closes. No popper inline styles.
- Feedback: toasts for action results only, deterministic skeleton shapes sized to the loaded content, error panels with a retry action.
- Charts: ECharts canvas only, `richText` tooltips, accompanied by a real data table and a text summary. No decoration charts.

## 6. Page compositions

### Dashboard
Header: scope note naming the population being counted. A compact verdict strip (total / malicious / benign / inconclusive / failed) uses text values and is not five identical marketing cards. Main row: ECharts 10-day analyses/malware trend with its underlying day table, plus risk distribution for the 10 most recent analyses. Table: recent analyses with file, type, verdict, risk, confidence (with sample size), and a detail link. Empty state points to Upload.

### Analysis Details
Two-column investigation workspace. Left: identity (name, SHA-256 copy, type/subtype, size, time), verdict/risk with score basis, ML status and candidate identity, explanation state (local / model-level / unavailable with reason). Right: static findings, YARA/IOC/threat-intel/capon/MITRE sections only when evidence exists; otherwise explicit "not recorded". Evidence panel shows recorded/unrecorded sections, decision trace, feature diagnostics, consistency findings, feature contributions with numeric labels. No section renders success for a missing integration.

### Upload
Format groups with actual extensions, static-analysis flag, ML state and enforcement mode. Dropzone is the only file entry point; validation errors come from the server. Progress reflects real upload/analysis status, never a simulated percentage.

### Models
Three family panels — Random Forest, XGBoost, LightGBM — with per-route selected/compatible/validated counts from `build_capabilities()`. Route matrix shows candidate identity as `name@version`, selection reason/policy, enforcement mode, and per-candidate validation metrics or `—`. Logistic Regression appears only in "other algorithms"/route detail as the report-only archive selection, never as a fourth family.

### Reports / History
Server-driven filters (search, verdict, file type, date range, risk/severity where backed by API), sorting, pagination, row detail link, PDF download. Loading and empty states are explicit; no client-side filtering of a full download.

### About
Architecture, real format/extension counts, algorithm families and route selections, Security Intelligence status, and version/runtime facts. Metrics are scoped and withheld when not reproducible.

### Auth
Distinctive but restrained: dark navy field with a thin teal rule, no hero photography, no promo copy, no fake trust badges. Errors are inline and announced; password visibility toggle; responsive single column on mobile.

## 7. Rejected patterns

Purple/pink AI gradients; neon/HUD glow; excessive blur or glass; large decorative cards; floating ornaments; chat/assistant panels; promo heroes in dashboards; emoji icons; arbitrary gradients; fake real-time dots; fabricated stats; repeated identical card grids; inline style attributes; external assets; any CSP relaxation.

## 8. Pre-delivery checklist

- Contrast for all adopted pairs ≥ 4.5:1 for text.
- Visible keyboard focus, `aria-current`, labelled icon buttons, announced errors.
- Layout verified at 1920×1080, 1600×900, 1366×768, 1024×768, 768×1024, 390×844.
- No horizontal page scroll on mobile; tables scroll inside their panel.
- `prefers-reduced-motion` honoured.
- No `dangerouslySetInnerHTML`, no inline style attributes, no external requests, no secrets in the bundle.
