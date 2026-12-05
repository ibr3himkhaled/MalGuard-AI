# MalGuard — New Visual Identity v2

**Status:** Implemented in the React SPA (`frontend/`).
**Directive:** Replace the rejected navy/cyan dashboard with a genuinely new identity, using Motion for React, without changing backend behaviour.
**Accessibility baseline:** WCAG 2.2 AA contrast targets, keyboard-operable controls, visible focus rings, reduced-motion support.

---

## 1. Concept — "Intelligence Workstation"

The rejected interface was a conventional SaaS dashboard: navy gradient surfaces, cyan accents, rounded cards, decorative glows. The replacement is a **technical instrument panel** — closer to a signal console than a marketing dashboard.

| Dimension | Rejected (v1) | New (v2) |
|---|---|---|
| Surface | Navy `#0a0f1a` / `#111827`, gradients | Graphite ink `#0b0e14`, flat surfaces `#11161f` |
| Accent | Cyan `#38b6c8` / `#06b6d4` | Ion blue `#7ba7ff` (dark) / `#245bd8` (paper) |
| Action colour | Accent-filled | High-contrast "paper" button `#e9eff8` on ink |
| Corners | 8–12px rounded cards | 2–4px, hairline borders, flat panels |
| Texture | None / soft gradients | 48px blueprint grid on the page canvas |
| Typography | Inter only, 14px body | Inter Variable + JetBrains Mono Variable, 13px body, monospace metadata |
| Layout | Centered card grid | Asymmetric editorial columns, indexed sections |
| Motion | CSS transitions only | Centralised Motion system with stagger, page transitions, shared-layout nav |

The identity is **not** a theme swap: the shell, page composition, information hierarchy, component geometry and motion behaviour all changed.

---

## 2. Colour system

Defined as CSS custom properties in `frontend/src/index.css` and exposed to Tailwind v4 through `@theme inline`. Compatibility aliases (`--color-primary`, `--color-card`, `--color-border`, …) keep shared primitives working while mapping them onto the new palette.

### Dark — "Ink" (default)
| Token | Value | Role |
|---|---|---|
| `--bg` | `#0b0e14` | Page canvas |
| `--bg-deep` | `#07090d` | Rail, command strip, inputs |
| `--surface` | `#11161f` | Panels |
| `--surface-2` | `#161c27` | Panel heads, hover |
| `--surface-3` | `#1d2431` | Tracks, wells |
| `--line` / `--line-strong` | `#242d3b` / `#374357` | Hairlines, input borders |
| `--text` / `--text-2` / `--text-3` | `#e8eef7` / `#9dabbe` / `#68788e` | Primary / secondary / tertiary |
| `--accent` | `#7ba7ff` | Signal, links, active states |
| `--action` / `--action-ink` | `#e9eff8` / `#0b0e14` | Primary button ("paper") |
| `--success` / `--warning` / `--high` / `--critical` | `#48d6a2` / `#f2c66d` / `#f39b60` / `#ff7179` | Verdict & risk semantics |

### Light — "Paper" (not an inversion)
| Token | Value | Role |
|---|---|---|
| `--bg` | `#f3f5f9` | Cool paper canvas |
| `--surface` | `#ffffff` | Panels |
| `--line` | `#d9e0ea` | Hairlines |
| `--text` | `#131b2a` | Ink |
| `--accent` | `#245bd8` | Deep azure signal |
| `--action` | `#1a2942` | Dark navy "action" on paper |
| semantic tones | darkened variants (`#0d8259`, `#9a6700`, `#b45309`, `#c0272d`) | AA contrast on white |

Theme is driven by `html.dark` / `html[data-theme]` from the existing `ThemeProvider`; no new state model.

---

## 3. Typography

Both families are **self-hosted** `@fontsource-variable` packages bundled by Vite — no CDN, no external requests.

- **Inter Variable** (`wght` 100–900) — interface text, headings.
- **JetBrains Mono Variable** (`wght` 100–800) — IDs, hashes, metrics, labels, breadcrumbs, status strip, table headers.

Set via `.mg-eyebrow`, `.mg-mono`, `.mg-num` primitives. Body size is 13px with 1.55 line-height; tabular numerals on all figures.

---

## 4. Components

| Primitive | Purpose |
|---|---|
| `.mg-panel` | Flat hairline panel; head/body split, indexed eyebrow tag |
| `.mg-stat` | Metric as an instrument readout, not a card |
| `.mg-table` | Dense data table with sticky mono headers and row hover |
| `.mg-btn` / `-primary` / `-outline` / `-ghost` / `-danger` / `-link` | Buttons with 160ms microtransitions |
| `.mg-badge-*` | Semantic verdict/risk/status tokens |
| `.mg-dropzone` | Grid-backed upload target with active state |
| `.mg-verdict` | Investigation hero with tone rail, gauge and fingerprint |
| `.mg-def` | Definition lists for technical evidence |
| `.mg-error` / `.mg-empty` / `.mg-skeleton` | Feedback states |

Shared React primitives (`components/common.tsx`, `components/ui/*`) were rebuilt on these classes so every page inherits the identity without duplicating styles.

---

## 5. Shell

`components/shell/AppShell.tsx`:

- Fixed **navigation rail** (216px, collapsible to 56px with a Motion width animation, persisted in `localStorage`). Numbered nav items (`01`–`06`) with a shared-layout active indicator.
- **Command strip** — a mono status line using real bootstrap values: declared format count, extension count, app version, session role, "analysis engine operational".
- **Topbar** — breadcrumb with section index, theme toggle, collapsed-rail toggle, account menu.
- **Page transitions** — `AnimatePresence mode="wait"` keyed by pathname; content settles upward (260ms) on navigation.
- Mobile: off-canvas drawer with scrim and keyboard-accessible close.
- Skip link, focus-visible rings, semantic nav/landmarks retained.

`components/shell/AuthFrame.tsx` gives Login/Signup a two-column editorial treatment: a brand plate with technical radial graphic and capability index on desktop, a focused form column on all sizes.

---

## 6. Motion system

`frontend/src/animations/`:

| File | Contents |
|---|---|
| `presets.ts` | `MOTION` timings (micro 160ms, base 240ms, layout 320ms, page 260ms, stagger 45ms), easing curves, helpers |
| `variants.ts` | `staggerGroup`, `riseItem`, `panelItem`, `rowItem`, disclosure/drawer/scrim/status/toast/badge variants |
| `page-transitions.ts` | `pageVariants`, `authPageVariants`, `dataVariants` |
| `motion-provider.tsx` | `MotionConfig reducedMotion="user"` + `useMotionPreference()` |

Motion for React **14.14.0** (pinned), imports from `motion/react`. React 19.3 compatible. Only transform/opacity/height are animated; timing stays inside 160–320ms. No GSAP.

`components/motion/Primitives.tsx` exposes `Stagger`, `Reveal`, `PanelReveal` and an accessible animated `Disclosure` used by the investigation workspace.

**Reduced motion:** `MotionConfig reducedMotion="user"` disables transforms globally; the CSS `@media (prefers-reduced-motion: reduce)` block collapses animations/transitions; chart animations receive the same preference from `useMotionPreference()`.

---

## 7. Page composition

- **Dashboard (01)** — asymmetric instrument cluster: dominant total figure, animated verdict-distribution bars, confidence/scored sample, trend + risk charts, recent-analysis ledger. All values from `api.dashboard()`.
- **Upload (02)** — capability matrix above a grid-backed dropzone; live processing stage and success/failure outcomes with tone rails.
- **Reports (03) / History (04)** — one server-driven `HistoryList` with filters, verdict counts and pagination.
- **Models (05)** — indexed sections for families, non-family algorithms, route selection matrix, per-route comparison, version history and status legend.
- **About (06)** — runtime facts, architecture, format capability and performance evidence straight from bootstrap.
- **Analysis detail (↳)** — verdict hero (tone rail + confidence gauge + fingerprint), two-column investigation layout, and collapsible evidence records (threat intel, decision trace, feature diagnostics, consistency).

No data, capability, verdict, metric or model selection is fabricated; missing values render as `—` or explicit "not recorded" states.

---

## 8. Constraints preserved

- Strict CSP: `default-src 'self'`, no `unsafe-inline` / `unsafe-eval`; static CSS overrides for ECharts inline geometry; `renderMode: 'richText'`.
- All fonts/assets self-hosted under `frontend/dist/assets`.
- No client-side auth trust: session/CSRF behaviour untouched; Jinja UI retained as `MALGUARD_FRONTEND_LEGACY=1` rollback.
- Backend analysis, models, datasets, thresholds and security services unchanged.
