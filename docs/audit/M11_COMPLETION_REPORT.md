# M11 Completion Report — Engineering Verification

**Scope:** the reduced M11 scope as agreed — migration source-control
safeguards, deployment documentation, Docker and CI verification, repository
quality, subprocess behaviour coverage, accessibility review, and SEC-20
documentation.

**Explicitly out of scope:** a standalone native-Linux lockfile. No WSL lock
resolution was performed and none is claimed.

This report records what was verified and what remains open. It does not
request G11 approval: see §7 and `M11_1_COMPLETION_REPORT.md`.

> **Superseded in part by M11.1 (2026-10-03).** The Git blocker in §7 is now
> resolved — the repository is under version control and the migration safeguard
> is unblocked and test-pinned. M11.1 also found that the test suite could not run
> on a clean checkout at all (65 of 1434 tests failing), which meant the G11 clause
> "CI green on a clean checkout" was unreachable rather than merely unmet. That is
> fixed and verified: 1074 passed, 360 skipped, 0 failed on a fresh clone.
>
> **Second M11.1 pass, 2026-10-03.** The Docker blocker in §7.3 is now **closed**:
> the daemon was started, the image was rebuilt from the clean checkout, and it was
> verified — non-root uid 10001, no data/secrets/tests/datasets, thrember 9/9
> against the pinned wheel, 228 feature keys with 0 missing, `docker compose up
> --build` healthy and serving, all 180 tracked source files byte-identical to that
> checkout, persistent storage surviving restart and `down`/`up`, lifespan
> shutdown handler running to completion, and 6/6 dashboard pages rendering in real
> Chrome with 0 external requests. Those 180 files equal the committed blobs for 33
> of them; the other 147 differ only in line endings, because the clone had
> `core.autocrlf=true` and the repository has no `.gitattributes` (M11.1 §D6, E7).
> The CI blocker in §7.2 **remains open**: there is
> still no remote, no provider credential and no runner, and creating one is out of
> scope. **G11 is therefore still OPEN.** Coverage, which the first M11.1 pass
> declined to claim, is now measured on a clean checkout at **77.93 %** against the
> 70 % gate. See `M11_1_COMPLETION_REPORT.md`.

---

## 1. Result summary

| Area | Status |
| --- | --- |
| Migration source-control safeguard | Done — **resolved in M11.1**, git initialised, 457 files tracked, regression test-pinned |
| Deployment documentation | Done — 4 documents created |
| Document reference integrity | 47 references, 0 dangling |
| CI pipeline | 7 jobs authored, **still never executed on a runner** (§7, M11.1 §C) |
| Ruff lint | Clean |
| Ruff format | **118 files would change** — recorded deviation (M11.1 touched 3) |
| Mypy (configured shipped scope) | Clean, 198 files |
| Test suite | 1433 passed, 1 xfailed (1434 collected) |
| Coverage | **81.65 %** with the deployment, **77.93 % on a clean checkout** — gate 70 % met on both (M11.1 §A, §B1) |
| Clean-checkout suite | **1074 passed, 360 skipped, 0 failed** — M11.1 §B |
| Alembic chain and drift | Clean |
| Subprocess behaviour coverage | worker.py 0% → 95% |
| SEC-20 documentation | Done, including the unresolved-policy finding |
| Accessibility audit | Done, **no conformance claimed**, 3 findings open |
| Docker image rebuild | **DONE — verified** from the clean checkout; image matches that checkout 180/180, and the committed blobs up to line-ending normalisation (M11.1 §D6, §E7) |

---

## 2. Migrations

Three revisions form a single linear chain:

```
1ec6034b4791  m7 initial normalized persistence schema
8c1d4f2a9b30  m8 dataset validation state, integrity and manifest binding   <- production
f1a7c93be204  m10 risk-finding evidence vocabulary aligned with the risk engine  <- head
```

Verified:

- `alembic history` loads the full chain.
- Fresh disposable database upgrades to `f1a7c93be204`; `alembic check` then
  reports `No new upgrade operations detected`.
- A **copy** of the production database at `8c1d4f2a9b30` backed up and migrated
  to head successfully.
- Production was not migrated. After all verification the digests are unchanged:

  | Artifact | SHA-256 |
  | --- | --- |
  | `data/malguard.db` | `06f2f6cc3b32708549ff9aea9edefcb67fc85db8df6b94633738d0c16d964949` |
  | `data/users.json` | `cce7320178bd08a59cf2ca38badc85cab7d4c588da50d2f04fcdd230377620b9` |

  `tests/integration/test_database_isolation.py::PROTECTED_BASELINE` (27 tests)
  passes.

**Source control.** `.gitignore` had `malguard/db/migrations/versions/` in it —
the migration chain was *ignored*. That rule is removed, and
`tests/unit/test_migration_tracking.py` (13 tests) fails if it ever returns.
`data/`, `*.db-wal`, `*.db-shm` and tool caches are now ignored instead.

---

## 3. Quality

| Check | Command | Result |
| --- | --- | --- |
| Lint | `ruff check .` | All checks passed |
| Format | `ruff format --check .` | 118 files would change — deviation |
| Types | `mypy malguard config main.py scripts` | no issues, 198 files |
| Frontend classes | `check_frontend_classes.py` | 279/279, 0 missing |
| Risk classes | `check_risk_level_classes.py` | all four styled |
| Migrations | `test_migration_matrix` + `test_migrate_verified` + `test_stale_schema_startup` + `test_migration_tracking` | 44 passed |
| Security | `tests/integration/security` + isolation + `test_quarantine` | 309 passed |
| Full suite | `pytest tests -q` | 1433 passed, 1 xfailed (1434 collected) |

### The format deviation

`ruff format --check .` reports 105 `.py` files, 8 Markdown files and 2 Colab
notebooks. It was **not** applied: it would bury the M11 changes under a
repository-wide cosmetic diff, and this codebase uses hand-aligned formatting
next to comments that document intent — a reflow detaches them from their
subjects.

The CI step is `continue-on-error: true` so the count stays visible without
turning CI permanently red. `ruff check` (lint) is unaffected and clean.

M11.1 raised the count from 115 to 118: three test files it touched had
pre-existing formatting drift and the change did not fix it. The deviation is
the same one, not a new one, and the decision to leave it stands.

---

## 4. Subprocess coverage

`worker.py` reported 0% despite its protocol being exercised, because the
parent process cannot observe a child's lines. Fixed properly:

- `parallel = true` in `[tool.coverage.run]`, so children write separate data
  files;
- `COVERAGE_PROCESS_START` set in `tests/conftest.py`, which the `.pth` hook in
  `site-packages` turns on in every Python process.

| Module | Before | After |
| --- | --- | --- |
| `execution/worker.py` | 0% | 95% |
| `ml/ensemble.py` | 0% | 92% |
| `security/quarantine.py` | 0% | 100% |
| `ml/models/random_forest.py` | 78% | 100% |
| `ml/models/xgboost_model.py` | 0% | 96% |
| `ml/models/lightgbm_model.py` | 0% | 78% |
| `ml/models/logistic_regression.py` | 68% | 83% |
| `ml/models/svm_model.py` | 0% | 78% |

Overall: **77.22% → 82.22%**. No `omit`, no `# pragma: no cover`, no threshold
lowered.

New behavioural tests: `tests/integration/test_worker_protocol.py` (15 — real
worker process, real frames: handshake, ping, run, error frames, unknown op,
shutdown, EOF, oversized frame), `tests/unit/test_ml_wrappers.py` (23),
`tests/unit/test_quarantine.py` (16).

---

## 5. SEC-20

`QuarantineManager` is referenced by **nothing**. A file classified as malicious
is not quarantined and not removed from the upload area; only the verdict is
recorded.

Recorded in `SECURITY_LIMITATIONS.md` §2 along with the two properties that make
wiring it up a real decision: `quarantine_file` **deletes the original**, and
`get_quarantine_path` / `is_quarantined` join a bare filename with no
containment check.

**No trigger policy was selected.** The options and their consequences are
tabulated rather than chosen, because the choice depends on retention and
false-positive requirements that are not specified.

`tests/unit/test_quarantine.py::TestNotEnforced` asserts by AST scan that nothing
imports the manager, and its failure message points at this section — so wiring
it up cannot happen silently.

---

## 6. Accessibility

Seven templates plus the shell reviewed. Documented in
`docs/quality/ACCESSIBILITY_AUDIT.md`.

Verified correct: one `<h1>` per page, `<html lang="en">`, `scope="col"` on every
history header, no unlabelled inputs, `aria-live` on async status regions,
`aria-current`/`aria-disabled` on pagination.

Open findings:

| ID | Issue | Criterion |
| --- | --- | --- |
| F1 | File input has no visible focus indicator (no `:focus-within` on the drop zone) | 2.4.7 |
| F2 | `text-surface-400` on white is **2.56:1**, below the 3:1 non-text minimum, on icon-only controls | 1.4.11 |
| F3 | User menu has no Escape handler and no focus management | 2.1.1 |
| F4 | No skip-to-content link | 2.4.1 |

F2 is measured, not estimated: `scripts/check_contrast_ratios.py` computes all
15 pairs from `tailwind.config.js`. It exits non-zero while F2 is open and is
therefore **not** a blocking CI gate.

**No WCAG conformance is claimed at any level.** No screen-reader testing,
keyboard-only walkthrough by a person, zoom/reflow, or forced-colours testing was
performed.

---

## 7. Blockers

### 7.1 RESOLVED in M11.1 — now a Git repository

`D:\MalGuard` has no `.git` directory. Migration files are unignored and
eligible for tracking, but they cannot be shown to be **committed**, and the
image cannot be built from a clean checkout. `git init` was not run: the working
tree contains large data directories and initialising a repository is not a
step to take unasked.

**Needed:** the project placed under version control.

> **Resolved 2026-10-03.** The repository is under version control on branch
> `main`, HEAD `5240dc2`, 456 tracked files, no remote. `.gitignore` was
> hardened to exclude the deployment (`data/`, `models/`, `datasets/`,
> `uploads/`, `quarantine/`, `.env`, `.incident/`) while keeping every migration
> revision and all three Alembic files trackable.
>
> Two defects surfaced only because the clean checkout was actually exercised.
> An unanchored `models/` rule had excluded the source packages
> `malguard/db/models/` and `malguard/ml/models/`, and an unanchored
> `datasets/` had excluded `malguard/datasets/` — so the ORM was absent from the
> baseline commit and a clone could not import it. Separately, 65 tests asserted
> properties of the excluded deployment and failed on every fresh clone. Both are
> fixed and pinned by tests. See `M11_1_COMPLETION_REPORT.md`.

### 7.2 CI has never run

`.github/workflows/ci.yml` is authored and its individual commands were run by
hand, but there is no remote, so it has never executed on a runner. A real defect
was found by inspection that hand-running would never surface: every job
installed with `pip install --require-virtualenv`, which fails on
`actions/setup-python` because it does not create a virtualenv. Fixed with an
explicit `python -m venv` step in all six jobs. Further runner-only failures are
possible.

**Needed:** a remote to run CI against.

> **M11.1, 2026-10-03 — still open, and one more defect found.** No remote was
> created, as instructed. M11.1 inspected the workflow and found that the `test`
> job did not set the isolation flags, while `docs/quality/CI_AND_TESTING.md`
> stated that it did; fixed in `5240dc2`. That is still inspection, not
> execution. The lock file is also Windows-resolved and the `test` job installs
> it on `ubuntu-latest`, so dependency resolution on Linux remains untested and
> is the most likely first-run failure.
>
> **M11.1 second pass, 2026-10-03 — still open.** Re-checked and unchanged:
> `git remote -v` is empty, `.git/config` has no `[remote]` section, the `gh` CLI
> is not installed, and no `GITHUB_*`/`GITLAB_*`/`ACTIONS_*`/`RUNNER_*`/`CI`
> environment variable is set. The missing external condition is a GitHub remote
> plus push plus workflow dispatch, and creating one is outside what this phase
> is authorised to do.
>
> One predicted risk *was* retired, though not on a runner: the entire lock file
> resolved cleanly on `linux/amd64` during the Docker build, so the
> Windows-resolved-lock concern is no longer the most likely first-run failure.
> That is Debian-bookworm inside the image, not `ubuntu-latest` with its own
> `apt-get` toolchain step, and it is still not a CI result.

### 7.3 Docker daemon unavailable — RESOLVED in the second M11.1 pass

`docker version` reports the daemon is not running, so the image cannot be
rebuilt from the final tree. The previously built image
(`sha256:fd9c8473…`) predates the documentation, CI, contrast-check and test
changes. Its build and verification evidence remain valid for the source state it
was built from, and the source changes since then do not affect the runtime —
but the image has not been rebuilt and re-verified against the current tree.

**Needed:** Docker running for a final rebuild and re-verification.

> **M11.1, 2026-10-03 — still open.** Rechecked: `docker version` still reports
> `failed to connect to the docker API at npipe:////./pipe/dockerDesktopLinuxEngine`.
> The existing image is not accepted as M11.1 evidence, since M11.1's clause is a
> build from the clean checkout. Playwright is also absent from the project
> virtualenv, so the browser and offline smoke checks cannot start even once the
> daemon is up.
>
> **M11.1 second pass, 2026-10-03 — CLOSED.** The daemon was found installed but
> not started (Docker Desktop under `%LOCALAPPDATA%\Programs\DockerDesktop`, its
> WSL2 `docker-desktop` distribution in state `Stopped`). It was started; server
> 29.7.2, `linux/amd64`, overlayfs, cgroup v2. No MalGuard image pre-existed, so
> the new one is unambiguous.
>
> Built from the clean checkout at `1daa820`:
> `sha256:897591be94eaa45c5437a1f7b2b5949ca44bdc11ffae29ef60c48ce69910138a`,
> 905,557,102 bytes, base `python@sha256:392307d2…`. Verified: uid 10001;
> `/srv/app` holds only `alembic.ini`, `config`, `malguard`, `pyproject.toml`;
> no data, `.env`, datasets, tests, scripts, docs or database; `/root` empty;
> the oscrypto patch self-checks as applied; thrember matches the pinned wheel's
> `RECORD` 9/9; 228 feature keys with 0 missing on a real PE. `docker compose
> up --build` came up healthy and served `/api/v1/health/live` 200; storage
> survived `restart` and `down`/`up`; the lifespan shutdown handler ran to
> completion in 1.3 s of a 60 s grace (exit 143, not OOM-killed); and real Chrome
> rendered 6/6 dashboard pages with **0** external requests, including with every
> non-same-origin request aborted.
>
> The decisive check: **180/180** tracked files under `malguard/` and `config/`
> in the image are byte-identical to the checkout that was the build context.
> That is what separates "rebuilt from this tree" from "an image exists".
>
> Two honest caveats recorded rather than smoothed over. The build is
> reproducible in content but **not in digest** (one `.pyc` embeds its build
> mtime, and `Created` differs). And the image's bytes are **not** identical to
> the committed blobs for 147 of the 180 files, differing only in line endings,
> because the build clone had `core.autocrlf=true` and the repository has no
> `.gitattributes` — so a Linux runner would build the same commit into a
> different image. Both are recorded as deviations, not smoothed over. The
> graceful drain also ran with 0 in-flight
> workers, so the 30 s drain under load is still untested. Playwright was
> installed into an isolated temp virtualenv, not added to the lock file, and the
> browser driver was kept out of the repo so it could not disturb the
> image↔commit correspondence.

---

## 8. Not claimed

- Native Linux dependency reproducibility (out of scope).
- Hash-verified artefact integrity for the Windows lockfile (no `--hash` pins).
- Automated production migration (manual procedure only).
- OS-level sandboxing of analysis (process isolation and resource limits exist;
  no seccomp, namespace or chroot).
- WCAG conformance at any level.
- That any accessibility remediation has been applied.
- Bit-reproducible image builds. The rebuild is reproducible in *content* — all
  37,094 virtualenv files match except one `.pyc` whose embedded source mtime is
  the build time — but not in digest, because that `.pyc` and the `Created`
  timestamp differ between runs. Nor is the source layer portable across build
  hosts: 147 of the 180 tracked files carry CRLF inside the image because the
  build clone had `core.autocrlf=true` and the repo has no `.gitattributes`. M11.1
  §D6, §D7, §E7.
- Graceful drain under load. The shutdown handler was observed running to
  completion, but with 0 in-flight workers, so the 30 s drain window is untested
  against real work.
- CI green. Nothing in this document is a runner result; see §7.2.

---

## 9. Documentation created

| Document | Purpose |
| --- | --- |
| `docs/deployment/DATABASE_OPERATIONS.md` | Target resolution, isolation flags, the empty-vs-populated startup rule, migration procedure, backup/restore |
| `docs/deployment/DOCKER_DEPLOYMENT.md` | Base digest, build hygiene, entrypoint, Compose services, health, shutdown, resource limits |
| `docs/deployment/SECURITY_LIMITATIONS.md` | No OS sandbox; SEC-20; the oscrypto patch; unhashed lockfile; proxy trust; upload limits; health disclosure; a11y; model integrity |
| `docs/deployment/ENVIRONMENT_CONFIGURATION.md` | All 53 `MALGUARD_*` settings, machine-verified against `Settings.model_fields` |
| `docs/quality/CI_AND_TESTING.md` | The pipeline, what each check proves, known deviations, recorded results |
| `docs/quality/ACCESSIBILITY_AUDIT.md` | Review method, verified-correct criteria, four findings, measured contrast, what was not tested |

All 47 document references across the repository resolve.

---

## 10. Next steps

1. ~~Place the project under Git control; confirm the three revisions are tracked
   and build the image from a clean checkout.~~ **Done** — 457 files tracked, three
   revisions committed, image built from a fresh clone.
2. Run the pipeline on a runner; fix whatever runner-only failures appear.
   **Still the only blocker on G11.**
3. ~~Rebuild and re-verify the image with the daemon available.~~ **Done** — see
   §7.3 and M11.1 §D.
4. Decide the SEC-20 trigger policy, then update `SECURITY_LIMITATIONS.md` §2.
5. Apply F1–F4 from the accessibility audit; then make
   `check_contrast_ratios.py` a blocking gate.
6. Format the tree and remove the `continue-on-error` from the format step.
