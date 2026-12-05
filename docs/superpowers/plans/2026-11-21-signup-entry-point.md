# Always-visible sign-up entry point Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make a sign-up link visible on the login screen whether or not first-run setup is open, without claiming account creation is possible when it is closed.

**Architecture:** `Login.tsx` already receives `bootstrap.signup` (`open`, `title`, `explanation`) from the public bootstrap endpoint and passes a `footer` node into `AuthFrame`. Change only the footer: render it unconditionally, with two truthful copy variants that both link to `/signup`. The destination page already renders the backend's explanation when closed, so no other file needs to change.

**Tech Stack:** React 19, TypeScript, existing `AuthFrame`/`mg-*` classes, Vitest + Playwright (Chrome).

**Spec:** `docs/superpowers/specs/2026-11-21-signup-entry-point-design.md`

## Global Constraints
- Frontend-only: no backend, API, auth or security-service changes.
- No commits, staging, resets, reverts, stash, clean or discard. Preserve all pre-existing uncommitted work.
- No subagents — implement in this session.
- No new dependencies; reuse the existing `text-signal underline underline-offset-2 hover:text-ink` link styling.
- Do not show a form that can only fail; `/signup` remains truthful.

## Review Focus
- Closed setup state (`signup.open === false`, admin exists): login must still show a sign-up link, and the link must not say "Create one". Tested by the Playwright assertion below.
- Open setup state (`signup.open === true`, no users): copy must remain "Create one" and the link must still target `/signup`. Verified by reading the branch; no fresh no-user fixture is created.
- `bootstrap.signup.title` text is backend-owned: use it verbatim, never synthesise a reason.
- `/signup` closed page must still show "Setup is already complete" and a sign-in action — no changes there.
- No horizontal overflow or styling regression at 390×844 from the longer footer copy — covered by the existing viewport test.

---

### Task 1: Always render the login footer

**Files:**
- Modify: `frontend/src/pages/Login.tsx` (the `AuthFrame` `footer` prop on the final return)

**Interfaces:**
- Consumes: `bootstrap.signup.open: boolean`, `bootstrap.signup.title: string` from `Bootstrap` (already in scope).
- Produces: no new exports.

- [ ] **Step 1: Add a browser assertion that login always links to sign-up**

In `frontend/e2e/design-verification.spec.ts`, inside the first test after `login(page)` is not possible (login navigates away), add a standalone check in the login screenshot loop: when `shot.name.includes('login')`, assert `page.locator('a[href="/signup"]')` is visible and its text does not contain "Create one" for the seeded admin DB (closed setup).

- [ ] **Step 2: Run it to verify it fails**

Run: `npx playwright test --config playwright.design.config.ts --grep "all pages render"`
Expected: FAIL because no `/signup` link exists on `/login` when `signup.open === false`.

- [ ] **Step 3: Change the footer to unconditional copy**

Replace the conditional `footer={bootstrap.signup.open ? (...) : undefined}` with an unconditional footer:
- open → `No account yet? Create one during first-run setup.`
- closed → `Need an account? View sign-up status — {bootstrap.signup.title}.`

Both links use `className="text-signal underline underline-offset-2 hover:text-ink"` and `to="/signup"`.

- [ ] **Step 4: Run verification**

Run: `npm run typecheck && npm run lint && npm test && npm run build`
Expected: all pass.
Run: `npx playwright test --config playwright.design.config.ts`
Expected: 2 passed, including the new sign-up link assertion.

- [ ] **Step 5: Confirm git safety**

Run: `git diff --cached --name-only` (expect empty) and confirm no backend files changed.
