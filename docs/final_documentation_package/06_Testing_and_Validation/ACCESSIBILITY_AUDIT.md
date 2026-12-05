# Accessibility Audit

**MalGuard does not claim WCAG conformance at any level.** This document records
what was checked, what was found, and what could not be checked without a human
using a screen reader and a keyboard.

An audit that concludes "no issues found" from automated tooling alone is
worse than no audit, because automated tooling detects roughly a third of WCAG
issues and reliably misses the rest. The findings below are real and two of them
are failures.

---

## 1. Scope

Server-rendered Jinja templates and their compiled CSS:

| Template | Purpose |
| --- | --- |
| `base.html` | Shell: nav, user menu, footer, CSP nonced script |
| `login.html` | Sign-in |
| `upload.html` | File selection, drag-and-drop, progress |
| `index.html` | Dashboard |
| `reports.html` | History table, filters, pagination |
| `analysis_detail.html` | Per-analysis results |
| `models.html` | Model registry |
| `about.html` | Static information |

Method: source inspection of markup semantics, plus computed WCAG contrast
ratios from the real `tailwind.config.js` palette via
`scripts/check_contrast_ratios.py`.

**Not performed:** testing with NVDA/JAWS/VoiceOver, keyboard-only walkthrough
by a person, zoom to 400%, reflow at 320 CSS px, Windows High Contrast Mode, or
any testing by a disabled user. Those are the checks that would be needed to
make any conformance statement, and they are out of scope for M11.

---

## 2. What is already correct

These were verified, not assumed:

| Criterion | Evidence |
| --- | --- |
| **1.3.1** Info and relationships | Every page has exactly one `<h1>` (7/7 templates). History table headers all carry `scope="col"` (`reports.html:88-93`). |
| **3.1.1** Language of page | `<html lang="en">` (`base.html:2`). |
| **1.1.1** Non-text content | Zero `<img>` elements without `alt` across all templates. Decorative icons are inline SVG; the two that are controls carry `aria-label` (`reports.html:127,130`, `upload.html:41`). |
| **3.3.2** Labels or instructions | Every visible input and select has a `<label for=…>`: `login.html:32,40`, `reports.html:30,37,46,55,60`. The file input has an `sr-only` label (`upload.html:25`). |
| **4.1.2** Name, role, value | The user menu toggle carries `aria-haspopup` and maintains `aria-expanded` (`base.html:65`, `base.html:148`). Pagination marks the current page `aria-current="page"` and removes disabled links from the tab order with `tabindex="-1"` (`reports.html:162-172`). |
| **4.1.3** Status messages | Async progress uses `role="status"` with `aria-live="polite"`, and `aria-atomic="true"` on the upload progress region (`upload.html:60`, `reports.html:74`). |
| **2.1.1** Keyboard (partly) | The file input is `sr-only`, not `display:none`, specifically so it stays in the tab order — a deliberate decision documented in `upload.html:18-24`, because the drop zone is a `<div>` with a click handler and would otherwise be unreachable. |

---

## 3. Findings

### F1 — Focus indicator missing on the file input (WCAG 2.4.7, failure)

**Severity: high.** `upload.html:13`

The drop zone is a `<div id="dropZone">` with `hover:border-brand-400` but no
focus styling. The file input inside it is `sr-only` — clipped, not hidden — so
it *is* focusable, which is correct, and focusing it renders **no visible
indicator at all**. There is no `:focus-within` rule anywhere in `app.css`
(verified by search).

A sighted keyboard user tabs through the upload form and cannot tell where they
are. The visible affordance ("click to browse") is a mouse-only affordance.

**Fix:** add a `:focus-within` ring on the drop zone, e.g.

```css
#dropZone:focus-within {
  outline: 2px solid #2563eb;   /* brand-600, 5.17:1 on white */
  outline-offset: 2px;
}
```

Not applied in M11: it is a visual change and belongs with the accessibility
remediation work, not inside a milestone whose diff is meant to be reviewable.

### F2 — Icon-only controls below the 3:1 non-text threshold (WCAG 1.4.11, failure)

**Severity: medium.** Measured, not estimated.

`text-surface-400` is `#94a3b8`. On white its contrast ratio is **2.56:1**, which
fails the 3:1 minimum for non-text content (1.4.11) as well as the 4.5:1 for
text. It is used for icon-only controls:

- `reports.html:127` — the "View" link (`text-surface-400 … hover:text-brand-600`)
- `reports.html:130` — the "Download PDF" link
- `upload.html:41` — the "Remove the selected file" button

These are the least visible controls on their pages, and they are the ones a
low-vision user is least likely to be able to find.

Reproduce: `python scripts/check_contrast_ratios.py`

```
text-surface-400 on white              2.56    3.0  FAIL  (non-text/icon only)
```

**Fix:** use `text-surface-500` (`#64748b`, **4.76:1**) for these controls. The
script already confirms `surface-500` passes every threshold it checks.

### F3 — User menu: no Escape, no focus management (WCAG 2.1.1, partial)

**Severity: medium.** `base.html:143-156`

The menu opens on click and closes on an outside click. It has no:

- **Escape** key handler — WCAG 2.1.1 requires that a component opened with a
  keyboard can be dismissed with Escape. Opening with Enter/Space works (it is a
  real `<button>`), but there is no way to close it with the keyboard except
  Tab-ing away or clicking elsewhere.
- **Focus move into the menu** on open, or **focus return** to the trigger on
  close. Focus stays on the chip, so the "Sign out" button is only reachable by
  continuing to Tab.
- `aria-controls="user-dropdown"` on the trigger.

**Fix:** add an Escape handler that closes the dropdown, returns focus to
`#user-chip`, and resets `aria-expanded`; add `aria-controls`.

### F4 — No skip-to-content link (WCAG 2.4.1, failure)

**Severity: medium.** `base.html:26-93`

The `<nav>` is `sticky top-0 z-50` and contains the user menu, then `<main>`
follows. There is no skip link, so a keyboard user must traverse every nav
control on every page load to reach page content.

**Fix:** as the first element in `<body>`, a visually-hidden-until-focused
anchor to `#main`, plus `id="main"` and `tabindex="-1"` on `<main>`.

### F5 — `<html lang="en">` on a monolingual UI is fine; verify no i18n is claimed

No action. Recorded because `lang` is checked as part of 3.1.1 and the answer is
that the UI is English-only.

---

## 4. Contrast: full results

Computed from `tailwind.config.js` by `scripts/check_contrast_ratios.py`:

| Pair | Ratio | Need | Result |
| --- | --- | --- | --- |
| `text-surface-400` on white | 2.56 | 3.0 | **FAIL** (F2) |
| `text-surface-500` on white | 4.76 | 4.5 | PASS |
| `text-surface-600` on white | 7.58 | 4.5 | PASS |
| `text-surface-700` on white | 10.35 | 4.5 | PASS |
| `text-surface-900` on white | 17.85 | 4.5 | PASS |
| `text-brand-500` on white | 3.68 | 3.0 | PASS (non-text) |
| `text-brand-600` on white | 5.17 | 4.5 | PASS |
| `text-brand-700` on white | 6.70 | 4.5 | PASS |
| `text-brand-700` on brand-50 | 6.16 | 4.5 | PASS |
| `text-brand-700` on brand-100 | 5.49 | 4.5 | PASS |
| `text-white` on brand-500 | 3.68 | 3.0 | PASS (large text / UI) |
| `text-white` on brand-600 | 5.17 | 4.5 | PASS |
| `text-white` on brand-700 | 6.70 | 4.5 | PASS |
| `text-surface-500` on surface-50 | 4.55 | 4.5 | PASS |
| `text-surface-700` on surface-100 | 9.45 | 4.5 | PASS |

The body-text palette is comfortable: every muted grey used for readable text
(500 and darker) clears 4.5:1. The single failure is the 400 step, which is used
for icons rather than prose — see F2.

`text-surface-400` must not be used for readable text: at 2.56:1 it fails even
the large-text threshold of 3:1.

The script exits non-zero while F2 is open, and is therefore **not** wired into
CI as a blocking gate. It is a reproducible check, not an automated assertion
that the product is accessible.

---

## 5. Not verified

| Area | Why it matters | Status |
| --- | --- | --- |
| Screen reader output | Whether labels, table headers and status regions are actually announced | Not tested — needs NVDA/JAWS/VoiceOver |
| Keyboard-only walkthrough | F1 and F3 were found by reading code; a walkthrough would likely find more | Not tested |
| Focus order and traps | Modal behaviour, if any | Not tested |
| 400% zoom / 320px reflow | Layout robustness | Not tested |
| Windows High Contrast Mode | `background-color` overrides and border-based affordances | Not tested |
| Motion / `prefers-reduced-motion` | Transitions are used throughout (`transition-colors`, `transition-all`) | Not tested; no reduced-motion query in the CSS |
| Colour as sole indicator | Risk levels use colour plus text, but that pairing was not verified in every context | Partially — badges carry text labels |

---

## 6. Summary

| | |
| --- | --- |
| Templates reviewed | 7 + shared shell |
| Contrast pairs computed | 15 |
| Contrast failures | 1 (F2) |
| Accessibility failures found | 2 (F1, F3 partial, F4) |
| WCAG conformance claimed | **None** |
| Manual testing performed | **None** |

F1, F3 and F4 are each a small, well-localised change. They are recorded rather
than applied so that the milestone diff stays reviewable, and they should be the
first items in accessibility remediation work.

---

## 7. Related documents

- `docs/quality/CI_AND_TESTING.md` — the frontend checks that run in CI
- `docs/deployment/SECURITY_LIMITATIONS.md` §8 — why no conformance is claimed
