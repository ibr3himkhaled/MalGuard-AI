# Design — Always-visible sign-up entry point

**Date:** 2026-11-21
**Size:** Small change

## Intent
The user likes the new visual identity but sees no way to reach sign-up from the login screen. Make the sign-up entry point visible without promising an account the backend will not create.

## Why / current behaviour
`malguard.dashboard.routes.signup_state()` makes account creation first-run only. It is closed when `enable_first_run_setup` is off or when any user exists, and it never reopens. `GET /api/v1/ui/bootstrap` exposes this as `signup.open`, plus `title`/`explanation`. The demo database has `browser-admin`, so `signup.open === false`.

`frontend/src/pages/Login.tsx` currently renders its `AuthFrame` footer only when `signup.open` is true. With an admin present the footer is `undefined`, so no sign-up link appears at all. `/signup` still works and honestly explains "Setup is already complete" with a "Sign in" action.

## Goals
- A visible "sign-up" link on the login screen in every bootstrap state.
- No claim that account creation is possible when it is closed.
- Preserve the truthful explanation already on `/signup`.

## Non-goals / anti-goals
- No backend change, no new user-management endpoint, no reopening first-run setup.
- No form that can only produce a 409.
- No client-side auth or account-state trust beyond the existing bootstrap field.

## Approaches considered
- **A (chosen): always render the footer.** Two copy variants driven by `bootstrap.signup.open`; both link to `/signup`. Frontend-only, one file, honest because the destination states the real status.
- **B: real account creation** via an admin-only endpoint. Requires backend/auth/CSRF work and breaks the frontend-only constraint. Rejected.
- **C: leave as-is.** A fresh install would show the link, but the current demo has an admin. Rejected — does not solve the user's problem.

## Design
In `Login.tsx`, replace the conditional `footer` with an unconditional one:

- when `open`: "No account yet? **Create one** during first-run setup."
- when closed: "Need an account? **View sign-up status** — {`bootstrap.signup.title`}."

Both use the existing `AuthFrame` footer slot and the existing `text-signal underline underline-offset-2 hover:text-ink` link styling already used elsewhere, so nothing new is added to the design system. `/signup` is unchanged: it renders the backend's `title`/`explanation` when closed, and the real form only when `open`.

## Verification
- `npm run typecheck`, `npm run lint`, `npm test`, `npm run build`.
- Browser check on `/login` with the current demo DB: link is visible and reads "View sign-up status"; clicking lands on `/signup` showing "Setup is already complete".
- Confirm no backend file changes and no git staging.
