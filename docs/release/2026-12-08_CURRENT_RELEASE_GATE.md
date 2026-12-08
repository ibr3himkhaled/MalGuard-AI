# MalGuard — Current Release Gate (2026-12-08)

**Snapshot branch:** `main`  
**Snapshot commit:** `3f0aced00ed63644117df61927532f5a624234e2`  
**Engineering CI status:** **PASS**  
**Final Windows acceptance:** **STILL REQUIRED**  
**Purpose:** refresh the release-gate evidence after the dependency/security merges on 2026-12-07 and 2026-12-08, while retaining the prior dated snapshot as historical evidence.

> This is a point-in-time engineering status, not a certification or a claim that every optional integration, model route, Windows installer, or production deployment has been exercised.

## 1. Source-of-truth snapshot

The verified `main` ref points to `3f0aced00ed63644117df61927532f5a624234e2`, the merge commit for PR #50.

The push-triggered GitHub Actions runs attached to that exact commit completed successfully:

- **CI:** [run #369](https://github.com/ibr3himkhaled/MalGuard-AI/actions/runs/47973810422)
- **CodeQL:** [run #188](https://github.com/ibr3himkhaled/MalGuard-AI/actions/runs/47973810528)

CI contains 13 successful jobs: Ruff ratchet, Mypy ratchet, frontend/security, React typecheck/lint/unit tests/build, Alembic, Python and npm dependency audit, container build, four core-test shards, combined coverage gate, and quality gate. CodeQL passed for Python and JavaScript/TypeScript (2/2 jobs).

The core-test shards use the marker expression:

```text
not requires_model_artifacts and not requires_external_corpus
```

Therefore, this green run proves the configured core profile passed. It does **not** prove that optional model-artifact tests or external-corpus evaluations ran.

## 2. Changes merged since the prior snapshot

- **PR #49 — frontend dependency security:** merged as `ed8e01c1f3061d33af03e42cad26a3029d876360`. It pins `cross-spawn 7.1.2` and `minimatch 11.0.10`, and expands npm audit to include development dependencies.
- **PR #50 — safe dependency refresh:** merged as `3f0aced00ed63644117df61927532f5a624234e2`. It refreshes the selected frontend and Python dependencies and aligns `kaggle 2.2.5` with `kagglesdk 0.1.38`.
- Both changes were validated by the PR CI and CodeQL workflows before merge. The exact final `main` merge commit was then validated by CI #369 and CodeQL #188.

The previous dated report remains in the repository as a historical snapshot; this document supersedes it for the current release-gate SHA.

## 3. Product claims and security boundaries

MalGuard remains a **pre-release static malware triage and investigation application**, not a certified antivirus product or a dynamic malware sandbox.

- Static analysis does not intentionally execute uploaded samples.
- A successful model inference is not proof that the classification is correct.
- Do not describe model scores as calibrated probabilities without calibration evidence.
- Model eligibility is format- and subtype-specific. Unsupported or unvalidated routes must remain inconclusive.
- Optional external integrations depend on their configured datasets or services; an unavailable integration is not a negative finding.
- Worker processes have resource/time supervision, but the current system is not a complete malware sandbox with per-worker filesystem isolation. Do not claim that it provides such isolation.
- Linux Bubblewrap/AppArmor host-level isolation remains deferred and is not part of this release gate. No Linux VM or Linux setup is required for the Windows acceptance work listed below.

Use the current [README](../../README.md), [ML capability and routing record](../ml/ML_CAPABILITY_AND_ROUTING.md), and [security limitations](../deployment/SECURITY_LIMITATIONS.md) as the product-claim references.

## 4. What the green checks prove — and do not prove

| Area | Evidence on this snapshot | Interpretation |
|---|---|---|
| Python quality | Ruff and Mypy ratchets passed | No new findings against the configured gates |
| Backend tests | Four core-profile shards passed | Core profile green; model-artifact and external-corpus markers excluded |
| Coverage | Combined coverage gate passed | Configured repository coverage threshold passed |
| Frontend | Typecheck, lint, unit tests and production build passed | React console build/test contract green on CI |
| Security | Frontend/security job and CodeQL passed | Configured automated checks passed; this is not a manual penetration test |
| Dependencies | Python and npm dependency audit passed | Configured advisory thresholds passed; this is not a claim of zero advisories |
| Database | Alembic job passed | Configured migration checks passed |
| Container | Container build job passed | Image build contract passed; not a live deployment or host-isolation test |
| Windows desktop | Not exercised by the Ubuntu CI run | Windows acceptance remains separate |
| Detection effectiveness | Not established by CI | Requires representative, independently labelled datasets and evaluation |

## 5. Final Windows acceptance checklist

Run these checks on the Windows machine/environment intended for the demonstration. Use benign test files only; do not execute uploaded samples.

- [ ] Pull the intended final `main` and record its full SHA (`3f0aced00ed63644117df61927532f5a624234e2` for this snapshot).
- [ ] Start the application using the current Windows development/deployment instructions.
- [ ] Confirm login and logout work; verify a failed-login burst is throttled and a successful login restores the account attempt budget.
- [ ] Confirm the React dashboard and its main navigation/pages load without fatal errors.
- [ ] Upload a harmless representative PDF and a harmless PE file; verify analysis reaches a terminal state and unsupported ML capability is displayed honestly.
- [ ] Open the analysis detail and download its report; verify history persists across navigation or restart where persistence is expected.
- [ ] Confirm the liveness endpoint returns healthy while the API is running.
- [ ] If the Windows installer is part of the deliverable, follow [WINDOWS_DESKTOP_BUILD.md](../desktop/WINDOWS_DESKTOP_BUILD.md), then run `packaging/verify_desktop.ps1` and `packaging/smoke_installed.ps1`.

Do not mark an item complete until the corresponding Windows output has actually been observed and recorded. Ubuntu CI does not substitute for this acceptance.

## 6. Operational limitations to retain in the defense

- Login account throttling is in-memory and process-local. Multiple API processes do not share one account-attempt budget until a shared limiter backend exists. The documented default account budget and its temporary account-availability trade-off remain relevant.
- The verified deployment/migration/backup path is SQLite. PostgreSQL may be accepted by parts of the SQLAlchemy layer, but production migrations and backup/restore have not been certified against it.
- Python lock versions are pinned, but the main requirements lock does not provide per-distribution hashes for every package.
- Quarantine is opt-in and copy-only; retention expiry and an external quarantine sink are not implemented.
- The current model sidecar digest is co-located with the model and is not independently signed or anchored to a trusted manifest.

See [SECURITY_LIMITATIONS.md](../deployment/SECURITY_LIMITATIONS.md) and [DATABASE_OPERATIONS.md](../deployment/DATABASE_OPERATIONS.md) for the complete current wording.

## 7. Release decision

**Engineering CI status: PASS** on `main` at `3f0aced00ed63644117df61927532f5a624234e2`.

**Final demonstration/submission status: CONDITIONAL** until the applicable Windows acceptance checks are completed and the presentation/report claims are reconciled against the current README, ML capability record, and security limitations.

Do not merge deferred Linux worker-isolation work into this release merely to close a historical branch. The current release gate does not require Linux setup.
