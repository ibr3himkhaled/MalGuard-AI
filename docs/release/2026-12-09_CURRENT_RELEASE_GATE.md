# MalGuard — Current Release Gate (2026-12-09)

**Snapshot branch:** `main`
**Snapshot commit:** `9421d23ee1de77813ce245adcb320735fda7b769`
**Engineering CI status:** **PASS**
**Windows acceptance on this snapshot:** **PASS (executed 2026-12-09)**
**Purpose:** record the result of the Windows acceptance run that the 2026-12-08 gate left outstanding, and supersede that gate for the current release SHA while retaining it as historical evidence.

> This is a point-in-time engineering and acceptance status, not a certification and not a claim that every optional integration, model route, Windows installer, or PostgreSQL deployment has been exercised. It does not claim production readiness.

## 1. Source-of-truth snapshot

The verified `main` ref points to `9421d23ee1de77813ce245adcb320735fda7b769`, the merge commit for PR #56 (`perf(apk): avoid unused DEX/xref analysis during static extraction`, merged 2026-12-08).

The push-triggered GitHub Actions runs attached to that exact commit both completed successfully:

- **CI:** [run #48156722263](https://github.com/ibr3himkhaled/MalGuard-AI/actions/runs/48156722263)
- **CodeQL:** [run #48156722494](https://github.com/ibr3himkhaled/MalGuard-AI/actions/runs/48156722494)

All 16 check runs recorded against the commit report `success` (CI plus CodeQL for Python and JavaScript/TypeScript).

The core-test shards still use the marker expression:

```text
not requires_model_artifacts and not requires_external_corpus
```

Therefore, this green run proves the configured core profile passed. It does **not** prove that optional model-artifact tests or external-corpus evaluations ran, and it does not prove detection effectiveness.

## 2. Changes since the prior snapshot

- **PR #49 — frontend dependency security:** merged as `ed8e01c1f3061d33af03e42cad26a3029d876360`.
- **PR #50 — safe dependency refresh:** merged as `3f0aced00ed63644117df61927532f5a624234e2` (the 2026-12-08 snapshot).
- **PR #56 — APK extraction cost:** merged as `9421d23ee1de77813ce245adcb320735fda7b769`. It stops the APK static extractor from running a DEX cross-reference pass whose result the feature vector never consumed. It changes no detection rule, threshold, model artifact, or API contract; the benign APK result in §4 is identical to the pre-change audit.

The 2026-12-08 gate and earlier dated reports remain in the repository as historical snapshots; this document supersedes them for the current release-gate SHA.

## 3. Product claims and security boundaries

MalGuard remains a **pre-release static malware triage and investigation application**, not a certified antivirus product or a dynamic malware sandbox.

- Static analysis does not intentionally execute uploaded samples.
- A successful model inference is not proof that the classification is correct.
- Model scores are **not calibrated probabilities** and are not described as such.
- Model eligibility is format- and subtype-specific. Unsupported or unvalidated routes must remain inconclusive.
- Optional external integrations depend on their configured datasets or services; an unavailable integration is not a negative finding.
- Windows workers have process-tree RSS and wall-clock supervision but not Linux resource limits, seccomp, or filesystem isolation. Do not claim sandbox-grade isolation.
- Linux Bubblewrap/AppArmor host-level isolation remains deferred and is not part of this release gate.

Use the current [README](../../README.md), [ML capability and routing record](../ml/ML_CAPABILITY_AND_ROUTING.md), and [security limitations](../deployment/SECURITY_LIMITATIONS.md) as the product-claim references.

## 4. What the green checks prove — and do not prove

| Area | Evidence on this snapshot | Interpretation |
|---|---|---|
| Python quality | Ruff and Mypy ratchets passed | No new findings against the configured gates |
| Backend tests | Core-profile shards passed | Core profile green; model-artifact and external-corpus markers excluded |
| Coverage | Combined coverage gate passed | Configured repository coverage threshold passed |
| Frontend | Typecheck, lint, unit tests and production build passed | React console build/test contract green on CI |
| Security | Frontend/security job and CodeQL passed | Configured automated checks passed; this is not a manual penetration test |
| Dependencies | Python and npm dependency audit passed | Configured advisory thresholds passed; not a claim of zero advisories |
| Database | Alembic job passed | Configured migration checks passed |
| Container | Container build job passed | Image build contract passed; not a live deployment or host-isolation test |
| Windows desktop | Executed this run on Windows 11 (build 22631) | See §5; installer packaging was not executed |
| Detection effectiveness | Not established by CI | Requires representative, independently labelled datasets and evaluation |

## 5. Windows acceptance — executed 2026-12-09

A disposable instance was started on Windows 11 Pro (build 22631, 16 GB RAM, Python 3.12.0, Node v26.5.0, npm 11.17.0, Git 2.55.0, Google Chrome 153) using the documented `run_gui.bat` launcher. Its SQLite database, upload, report, log and credential stores were redirected to a scratch directory and the process ran with `MALGUARD_REQUIRE_DISPOSABLE_DB=1` and `MALGUARD_REQUIRE_DISPOSABLE_STORES=1`; the production database and the production `users.json`/`sessions.json` were never opened. The effective settings under test were archive depth 5, decompression ratio 100, 10,000 archive entries, 512 MB extracted cap, 200 MB upload cap, 2 concurrent analysis workers, 8 queued analyses and a 2,048 MB soft worker-memory cap.

The launcher built the React console (Vite production build, only a chunk-size warning), printed the resolved disposable database target, opened the browser on the first-run sign-up page and served the real React console (`/assets/*` chunks plus `/api/v1/ui/bootstrap`).

| Check | Result | Observed evidence |
|---|---|---|
| First-run setup creates the administrator, then closes | **PASS** | `POST /api/v1/auth/setup` → `201`; the sign-up form is gone on reload |
| Unauthenticated `/dashboard` redirects to sign-in | **PASS** | landed on `/login?next=%2Fdashboard` |
| Invalid login rejected without account disclosure | **PASS** | generic "Invalid username or password"; no existence hint |
| Valid login establishes an HttpOnly session | **PASS** | `malguard_session` `HttpOnly`, `SameSite=Lax`; CSRF cookie present |
| Logout revokes the session | **PASS** | returns to `/login`; `/dashboard` then redirects again |
| Login throttling | **PASS** | burst produced `429` after the per-window budget |
| CSRF on state-changing requests | **PASS** | token-less `POST` → `403`; same call with the token → `200` |
| All nine authenticated console routes render | **PASS** | `/dashboard` and 8 sub-pages: zero page exceptions, zero console errors, zero failed requests |
| Benign APK end-to-end | **PASS** | terminal `completed`, type `apk`, risk `0.0/100` low, advisory benign `p=0.0219`, report `application/pdf` (25,592 bytes) |
| Benign PDF end-to-end | **PASS** | terminal `completed`, type `pdf`, risk `0.5/100` low, advisory malicious-class `p=0.776`, report `application/pdf` (27,580 bytes) |
| Benign tiny PE end-to-end | **PASS** | terminal `completed`, type `pe`, risk `0.0/100` low, advisory malicious-class `p=0.989`, report `application/pdf` (28,437 bytes) |
| Text/empty file renamed `.pdf` | **PASS** | rejected at upload with `422` before inference |
| ZIP container renamed `.pdf` | **PASS** | accepted through the archive static path and analysed; a container is not a parse failure |
| History, detail and report survive a restart | **PASS** | all three analyses still `completed`, still in history, reports byte-identical after relaunch |
| Health endpoints | **PASS** | `/api/v1/health/live` → `{"status":"alive"}`; `/api/v1/health` → `healthy`, schema current |
| Modest concurrency (3 at once) | **PASS** | all admitted (`200`) |
| Over-capacity / rate-limited burst (12 at once) | **PASS** | 4 admitted, 8 rejected `429`; liveness still `alive` afterwards |
| Worker killed mid-analysis | **PASS** | analysis marked `failed` with "Analysis worker closed its output before reporting a result" and static analysis "incomplete"; API and health stayed up |
| Database operations | **PASS** | `PRAGMA integrity_check` `ok`, WAL journal, Alembic head `r14s2s3t4u5v6w7x8y9z0`; online backup and restore both retained all 16 analysis rows |
| Windows installer packaging | **NOT TESTED** | a pre-existing NSIS setup artifact is present but was not executed; installing would modify the host and is outside this read-only acceptance |
| Full local pytest suite on Windows | **NOT TESTED** | the automated test evidence is the Linux CI run in §1, not a second local suite run |
| PostgreSQL deployment | **NOT TESTED** | verified database path is SQLite only |
| Detection effectiveness | **NOT TESTED** | out of scope; requires labelled datasets and evaluation |

**Demonstration caveat that must be repeated out loud:** on these benign fixtures the *advisory* ML output was high malicious-class for the PDF (`77.6%`) and the PE (`98.9%`) while the static risk score stayed `0.0–0.5/100` and the verdict stayed Low Risk. The console and the PDF report label this "advisory", "uncalibrated score", "report-only" and "not enforced"; the static score is what decides the verdict. A viewer who reads the percentage as a verdict will misread it. This is expected behaviour for an uncalibrated report-only model, not a regression.

## 6. Operational limitations to retain in the defense

- Analysis workers are separate processes with supervisor-sampled RSS and wall-clock limits, not a sandbox. Windows runs do **not** receive `RLIMIT_AS`/`RLIMIT_FSIZE`, `no_new_privs` or the seccomp network-deny filter used by the Linux production profile, and do not get per-worker filesystem isolation.
- Login throttling is in-memory and process-local; multiple API processes do not share one account-attempt budget.
- The verified deployment/migration/backup path is SQLite. PostgreSQL may be accepted by parts of the SQLAlchemy layer, but production migrations and backup/restore have not been certified against it.
- Python lock versions are pinned, but the main requirements lock does not provide per-distribution hashes for every package; installs are not hash-verified end to end.
- Quarantine is opt-in and copy-only; automatic expiry and an external quarantine sink are not implemented.
- The model sidecar digest is co-located with the model and is not independently signed or anchored to a trusted manifest.
- Model scores are uncalibrated and report-only. Model eligibility is format- and subtype-specific; unsupported routes are inconclusive rather than guessed.
- Threat-intelligence enrichment depends on external configuration (for example MISP); unconfigured or unreachable providers are reported as unavailable, not as negative findings. The IOC pivot over stored analyses works without external services.
- Accessibility has not been verified to WCAG at any level.
- Static analysis is not proof of malicious or benign behaviour; a low risk score is not a clean bill of health.

See [SECURITY_LIMITATIONS.md](../deployment/SECURITY_LIMITATIONS.md), [DATABASE_OPERATIONS.md](../deployment/DATABASE_OPERATIONS.md) and [EXECUTION_ISOLATION.md](../security/EXECUTION_ISOLATION.md) for the complete current wording.

## 7. Release decision

**Engineering CI status: PASS** on `main` at `9421d23ee1de77813ce245adcb320735fda7b769` (CI and both CodeQL analyses green).

**Windows acceptance status: PASS** for the checks in §5, with the items marked **NOT TESTED** explicitly excluded from that claim.

Classification on this evidence:

| Class | Status | Basis |
|---|---|---|
| A — Engineering CI verified | **PASS** | CI and CodeQL green on the exact snapshot SHA |
| B — Windows acceptance verified | **PASS** | §5 executed on Windows 11 through the real launcher against a disposable instance |
| C — Demonstration ready | **PASS** | React console, auth, three benign formats, reports and restart persistence observed live |
| D — Submission ready | **PASS with the §6 limitations retained** | Engineering and Windows evidence are recorded; not every optional integration or the installer was exercised |
| E — Production readiness | **NOT CLAIMED** | Local-development configuration, single-process in-memory limits, SQLite-only certification, no sandbox-grade isolation, unsigned model sidecars, uncalibrated models |

This snapshot does not demonstrate production readiness (class E). Demonstrations must use benign fixtures only, and every claim about detection quality must stay within the wording in §3 and §6.