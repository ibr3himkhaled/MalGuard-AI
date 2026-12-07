# MalGuard — Current Release Gate (2026-12-07)

**Snapshot branch:** `main`  
**Snapshot commit:** `52764e74d1d0473784de6e1ce8e485dd1fb41c14`  
**Status:** **CI GREEN — FINAL WINDOWS ACCEPTANCE STILL REQUIRED**  
**Purpose:** supersede outdated release-readiness snapshots without rewriting historical audit evidence.

> This is a point-in-time engineering status, not a certification or a claim that every optional integration, model route, Windows installer, or production deployment has been exercised.

## 1. Current source-of-truth snapshot

The current `main` commit at the time of this report is `52764e74d1d0473784de6e1ce8e485dd1fb41c14`.

The latest push-triggered GitHub Actions runs for that exact commit completed successfully:

- **CI:** [run 47797650869](https://github.com/ibr3himkhaled/MalGuard-AI/actions/runs/47797650869)
- **CodeQL:** [run 47797650738](https://github.com/ibr3himkhaled/MalGuard-AI/actions/runs/47797650738)

The CI run reports 13 successful jobs: Ruff ratchet, Mypy ratchet, frontend/security checks, React typecheck/lint/unit tests/build, Alembic, dependency audit, container build, four core-test shards, combined coverage gate, and quality gate. CodeQL completed successfully for Python and JavaScript/TypeScript.

**Test-scope qualification:** the four core shards run the core profile marked `not requires_model_artifacts and not requires_external_corpus`. The green run therefore does not mean that every optional model-artifact or external-corpus evaluation was executed. The exact marker expression is in `.github/workflows/ci.yml`.

## 2. Changes already on main

- **Login throttling — merged:** PR [#35](https://github.com/ibr3himkhaled/MalGuard-AI/pull/35) was merged into `main` as commit `52764e7`. The login route applies both the source-address limit and a normalized-account limit. The default account budget is 20 attempts per 15 minutes; successful authentication resets that account window.
- **Deployment limitation:** the limiter is in-memory and process-local. The documented deployment assumes one API process; multiple API workers do not share a single account budget. A shared limiter backend would be needed before horizontal scaling. See [RATE_LIMITING.md](../security/RATE_LIMITING.md).
- **Account availability trade-off:** because the account budget is checked before password verification, someone who knows a username can exhaust its 20-attempt window and temporarily rate-limit that account. The window expires; this is not a permanent lockout. This trade-off is now explicit in [RATE_LIMITING.md](../security/RATE_LIMITING.md).
- **Linux Bubblewrap worker isolation — deferred, not merged:** PR [#33](https://github.com/ibr3himkhaled/MalGuard-AI/pull/33) was closed without merge because the required host-level Linux/AppArmor/Bubblewrap verification was not available within the delivery window. Its code is not part of this `main` snapshot. No Linux VM or Linux setup is a requirement for this release scope.
- The current security limitations remain those documented in [SECURITY_LIMITATIONS.md](../deployment/SECURITY_LIMITATIONS.md). Do not describe the current main branch as providing per-worker filesystem isolation or a complete malware sandbox.

## 3. Product claims and limitations

The repository describes MalGuard as a **pre-release static malware triage and investigation application**, not a certified antivirus product or a dynamic malware sandbox. Keep these boundaries explicit in the defense and README:

- Static analysis does not intentionally execute uploaded samples.
- A successful model inference is not proof that the classification is correct.
- A score must not be presented as a calibrated probability unless calibration evidence exists.
- Model eligibility is format- and subtype-specific. An unsupported or unvalidated route must remain inconclusive rather than being described as a successful ML detection.
- Optional external integrations depend on their configured datasets or services; unavailable integrations are not negative findings.

Use the current [README](../../README.md), [ML capability and routing record](../ml/ML_CAPABILITY_AND_ROUTING.md), and [security limitations](../deployment/SECURITY_LIMITATIONS.md) as the concise references. Older dated audits and graduation-readiness documents remain historical records; their recorded HEADs, model inventories and test counts must not be repeated as current facts without re-verification.

## 4. What this CI run proves — and what it does not

| Area | Current evidence | Interpretation |
|---|---|---|
| Python quality | Ruff and Mypy ratchets passed | No new findings against the configured ratchet gates |
| Backend tests | Four core-profile shards passed | Core test profile green; model-artifact and external-corpus markers excluded |
| Coverage | Combined coverage gate passed | Configured repository coverage threshold passed |
| Frontend | Typecheck, lint, unit tests and production build passed | React console build/test contract green on CI |
| Security | Frontend/security job and CodeQL passed | Configured automated checks passed; not a manual penetration test |
| Database | Alembic job passed | Migration history and disposable-database checks passed |
| Dependencies | Python/npm dependency audit passed | Configured advisory thresholds passed at this commit |
| Container | Container build job passed | Image build contract passed; not a live deployment or host sandbox test |
| Windows desktop | Not exercised by this Ubuntu CI run | Installer verification remains a separate Windows acceptance step |
| Real-world detection effectiveness | Not established by CI | Requires representative, independently labelled datasets and evaluation |

## 5. Final Windows acceptance checklist

Run these only on the Windows machine/environment intended for the defense. Use benign test files and do not execute uploaded samples.

- [ ] Pull the intended final `main` commit and record its full SHA.
- [ ] Start the application using the current Windows development/deployment instructions.
- [ ] Confirm login and logout work; verify a failed-login burst is throttled and a successful login restores the account attempt budget.
- [ ] Confirm the React dashboard loads and its main navigation/pages do not show fatal errors.
- [ ] Upload a harmless representative PDF and a harmless PE file; verify analysis reaches a terminal state and that unsupported ML capability is shown honestly.
- [ ] Open the analysis detail and download its report; verify history still shows the analysis after navigation or restart where persistence is expected.
- [ ] Confirm the liveness endpoint returns healthy while the API is running.
- [ ] If the Windows installer is part of the defense deliverable, follow [WINDOWS_DESKTOP_BUILD.md](../desktop/WINDOWS_DESKTOP_BUILD.md), then run `packaging/verify_desktop.ps1` and `packaging/smoke_installed.ps1`. This is not covered by the current Ubuntu CI run.

Do not mark this checklist complete until the corresponding Windows output has actually been observed and recorded.

## 6. Release decision

**Engineering CI status: PASS on `main` at `52764e74d1d0473784de6e1ce8e485dd1fb41c14`.**

**Final submission status: CONDITIONAL until the Windows acceptance items relevant to the actual demonstration are completed and the final presentation/report claims are reconciled against the current README and model capability record.**

No Linux environment, VM, Bubblewrap, or AppArmor setup is required for this one-week delivery scope. Do not merge deferred Linux isolation work into this release merely to close the historical PR.
