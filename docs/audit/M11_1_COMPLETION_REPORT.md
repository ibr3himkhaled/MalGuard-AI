# M11.1 Completion Report — Environmental Verification Blockers

**Scope:** unlock Gate G11 by producing the evidence that could only come from a
real environment. M11.1 changes no application behaviour, adds no feature,
trains no model, and touches no production data.

**Date:** 2026-10-03
**Repository state:** local Git repository, branch `main`, HEAD `5240dc2`, working tree clean, **no remote configured**.

---

## Verdict

**G11 is OPEN.** Two of its three environmental clauses cannot be satisfied on
this machine, and both are blocked on an action only the operator can take. The
third clause, a green suite on a clean checkout, was not merely satisfied — it
did not work at all until this phase, and the reason it did not work is the
substantive finding of this report.

| Clause | Status |
| --- | --- |
| CI green on a clean checkout | **PARTIAL** — clean checkout is green locally; no runner has ever executed the workflow |
| `ruff check .` and `mypy` clean | **MET** |
| coverage >= 70 % | **PARTIAL** — measured on a machine that has the deployment; see B4 |
| `docker compose up --build` serves a working dashboard | **NOT VERIFIED** — Docker daemon unavailable |

---

## The finding: the test suite could not run on a clean checkout

M11 initialised git and hardened `.gitignore`. Verifying the result by cloning
the repository and running the suite there produced **65 failures out of 1434**,
in about five minutes, on a machine with nothing wrong with it.

All 65 were the same defect wearing different clothes. The repository tracks
source and deliberately excludes the deployment:

- `models/` — 1.4 GB of trained binaries and their JSON sidecars
- `data/` — the production database, the analysis history, and `users.json`,
  the Argon2id credential store
- `datasets/MANIFEST.json` — the corpus census
- `.env` — local configuration

That exclusion is correct and was never the problem. The problem is that a large
part of the suite asserts things *about the deployment* rather than about the
code: that the shipped `xgboost_v1.0.json` sidecar reports 231 features in
`UNIVERSAL_SCHEMA` order, that the manifest covers every source, that the
production database sits at revision `8c1d4f2a9b30`, that the seed script is
refused when pointed at `data/malguard.db`. Every one of those assertions is
true on this machine and *unfalsifiable* on a fresh clone — where the artefact
simply is not there.

They would have failed identically on every GitHub Actions runner. The G11
clause "CI green on a clean checkout" was not merely unmet at the time of M11.
1; it was unreachable, because the workflow had never been executed by anything
that lacked a local deployment.

### The fix, and the distinction it rests on

`tests/conftest.py` now exposes three importable guards — `requires_models`,
`requires_dataset_manifest`, `requires_production_state` — that skip on the
absence of the artefacts a module inspects. They are applied at module level
where every test in the module inspects the deployment, and at class or
function level where a module mixes disposable-target tests with
production-path assertions.

Two properties of the fix are worth stating explicitly, because a weaker version
of this change would have been worse than none:

- **Absence is a skip, never a pass.** "There is no production database on this
  machine" is not a statement that the production database is unmodified. It is
  the absence of a subject. Treating it as a pass would have converted a real
  drift check into a green light; treating it as a failure would have made a
  clean clone permanently red. Skip is the only honest answer.
- **Nothing is skipped that can still run.** Where the deployment exists the
  assertions execute unchanged. On this machine, with `models/` and `data/`
  present, all of them still pass — the guards are inert here, and only inert
  where the artefacts are missing.

Two further fixes fell out of the same investigation:

- `test_shipped_env_files_contain_no_usable_secret` read `.env` unconditionally
  and raised `FileNotFoundError` on a clean clone. It now checks the env files
  that exist and asserts `.env.example` is among them, so it cannot pass by
  checking nothing.
- `.github/workflows/ci.yml` set both isolation flags in the `alembic` job but
  not in the `test` job, while `docs/quality/CI_AND_TESTING.md` stated that both
  did. The workflow was wrong. The `test` job — 1400+ tests writing disposable
  databases and credential stores — now carries the guard.

---

## A. Verified locally

All of the following ran against the working tree, which has the deployment.

| Check | Command | Result |
| --- | --- | --- |
| Lint | `ruff check .` | All checks passed |
| Types | `mypy malguard config main.py scripts` | no issues in 198 source files |
| Format | `ruff format --check .` | **118 files would be reformatted** — see E2 |
| Full suite | `pytest tests -q` | **1434 passed, 1 xfailed** |
| Coverage | `coverage report -m` | 82 % total; `worker.py` 95 %, quarantine 100 % |
| Migration chain | `alembic history` / `alembic heads` | linear `1ec6034b4791 -> 8c1d4f2a9b30 -> f1a7c93be204` |
| Wheel integrity | `sha256(thrember-0.1.0-py3-none-any.whl)` | `412109e2...3265`, matches the pin in CI |
| Touched modules | 12 modules after the guard change | 268 passed with models present |

The 118-file format deviation is pre-existing and is deliberately not
reformatted. Reformatting 118 files as a side effect of a verification phase
would bury the substantive change under 118 unrelated diffs. `docs/quality/
CI_AND_TESTING.md` records the decision and CI carries it as
`continue-on-error`.

---

## B. Verified on a clean checkout

**This is the evidence that did not previously exist.** A fresh `git clone` of
HEAD `5240dc2` into an empty directory, with its own Python 3.12 virtualenv
installed from the supported dependency path, and no access to this machine's
`data/`, `models/`, `datasets/` or `.env`.

| Check | Result |
| --- | --- |
| Tracked files | 456 |
| Excluded paths present | none — `data/`, `models/`, `datasets/`, `.env`, `.incident/`, `uploads/`, `quarantine/` all absent |
| Required source present | `malguard/db/models/`, `malguard/ml/models/`, `malguard/datasets/`, `scripts/datasets/`, `docs/datasets/`, all three migration revisions, the thrember wheel |
| Dependencies | installed into a fresh venv from `requirements-toolchain.txt` + `requirements.lock.txt`; package installed `.[dev]` |
| Lint | `ruff check .` — All checks passed |
| Types | `mypy malguard config main.py scripts` — no issues in 198 source files |
| Format | `ruff format --check .` — 118 files would be reformatted (same deviation, same count) |
| **Full suite** | **1074 passed, 360 skipped, 0 failed** |
| Migration chain | `alembic history` linear; single head `f1a7c93be204` |
| Migration, disposable | `alembic upgrade head` against a throwaway SQLite file → head reached |
| `alembic check` | No new upgrade operations detected |
| Docs reference audit | 47 distinct references, 0 dangling |

The delta between 1434 passed here and 1074 passed there is exactly the 360
deployment-assertion skips, and it is the correct size: 360 is the population of
tests that cannot be evaluated without a deployment.

### B4. Coverage is measured on the wrong side of this line

Coverage of 82 % is real, but it was measured on a machine that has the
deployment, where those 360 tests run. On a clean checkout the same suite skips
them. The clean-checkout figure is therefore lower, and G11's "coverage >= 70 %"
clause has not been demonstrated against a clean checkout by any runner. This
report does not claim it has.

---

## C. Actual CI runner

**NOT VERIFIED.** No CI provider has executed this workflow.

- Provider: GitHub Actions, `.github/workflows/ci.yml`, seven jobs — `lint`,
  `types`, `frontend`, `alembic`, `test`, `image`, `gate`.
- **There is no remote.** `git remote -v` is empty; M11 initialised a local
  repository and no remote was created or modified, as instructed.
- The workflow YAML is syntactically valid and its job graph was verified by
  parsing it, but that is not a runner. No job has been dispatched, no runner OS
  or Python version has been observed, no dependency resolution has happened on
  Linux, and `lief`, `androguard` and `xgboost` have not been built from source
  anywhere. M11.1 did not treat a locally-valid workflow as CI evidence.

**Operator action required:** create or authorise a GitHub remote for this
repository, push the `main` branch, and run `.github/workflows/ci.yml`. Record
the runner OS, the resolved Python version, every job result, the test count and
the coverage figure. Note that the `image` job builds the Docker image and will
fail for as long as the daemon problem in section D persists on a runner.

---

## D. Final Docker build from the clean checkout

**NOT VERIFIED.**

- `docker version` fails: `failed to connect to the docker API at
  npipe:////./pipe/dockerDesktopLinuxEngine`. The daemon is not running.
- An image `sha256:fd9c8473...` exists from M11-era work. It is **not** accepted
  as M11.1 evidence: it was built before the guard changes, and M11.1's clause
  is specifically a build from the clean checkout.
- Not verified: image digest, base digest, layer hygiene, non-root `USER`,
  `HEALTHCHECK`, vendored wheel present in the image, thrember imports and
  feature output, application start, health endpoint, browser and offline smoke,
  graceful shutdown, volume behaviour.

**Operator action required:** start Docker Desktop (or the Linux engine), confirm
`docker version` reports a server, then build from the clean checkout:

```
git clone <remote> malguard && cd malguard
docker compose up --build
```

---

## E. Not verified / known deviations

1. **G11 as a whole is not passed.** Two clauses lack the environment that would
   produce the evidence.
2. **`ruff format --check .` reports 118 files.** Known, recorded, and
   deliberately not fixed in this phase.
3. **Coverage on a clean checkout is unmeasured.** 82 % is the
   deployment-present figure.
4. **No Linux dependency resolution.** The lock file is Windows-resolved.
   `requirements.lock.txt` pins Windows wheels; the `test` job installs it on
   `ubuntu-latest`. Whether it resolves there is untested, and if it does not,
   the job will fail on the first run.
5. **SEC-20 is unchanged.** The quarantine is still not enforced by the analysis
   pipeline. `tests/unit/test_quarantine.py` asserts this with an AST scan rather
   than pretending otherwise.
6. **No WCAG conformance is claimed.** `docs/quality/ACCESSIBILITY_AUDIT.md`
   records findings F1–F4 and a measured `text-surface-400` contrast of
   2.56:1. No remediation was attempted.
7. **Playwright is not installed** in the project virtualenv, so the
   containerised browser and offline smoke checks in section D cannot start even
   once the daemon is up.

---

## Protected state

Re-verified after all work in this phase, against the values pinned in
`tests/integration/test_database_isolation.py` and `scripts/m11_checkpoint.py`.

| Artefact | SHA-256 | Status |
| --- | --- | --- |
| `data/malguard.db` | `06f2f6cc...d964949` | unchanged |
| `data/analyses.json` | `74dbd433...d4401ea` | unchanged |
| `data/users.json` | `cce73201...620b9` | unchanged |
| `models/xgboost_v1.0.joblib` | `a763c06f...c7ab8` | unchanged |
| `models/lightgbm_v1.0.joblib` | `71cea658...ded5fe` | unchanged |
| `models/random_forest_v1.0.joblib` | `9925e613...d19ebd` | unchanged |
| `models/xgboost_v1.0.json` | `28639ddd...bf309f` | unchanged |
| `models/lightgbm_v1.0.json` | `d5ca9b9e...398c6` | unchanged |
| `models/random_forest_v1.0.json` | `4ee670e8...baf3` | unchanged |
| `datasets/MANIFEST.json` | `1f951d5f...32f093` | unchanged |

Production database state: revision `8c1d4f2a9b30`, **0** analyses, **0** users.
The revision is one behind head by design — migrating production is a separate,
deliberate act.

**No model was trained. No migration was run against production. No credential
was created, modified or deleted.** The test suite trained tiny synthetic models
into `tmp_path` only; the production `models/` directory was read and never
written.

---

## Commits

| SHA | Subject |
| --- | --- |
| `ece1cf9` | Baseline import of MalGuard AI at M11 |
| `5a2fac4` | tests: skip deployment-state assertions where the deployment is absent |
| `ae9242e` | tests: guard the remaining mixed deployment/production assertions |
| `5240dc2` | ci: set both isolation flags in the test job |

`ece1cf9` also carries the `.gitignore` anchoring fix. An unanchored `models/`
had excluded `malguard/db/models/` and `malguard/ml/models/`, and an unanchored
`datasets/` had excluded `malguard/datasets/` — so the ORM was missing from the
baseline commit and a clone could not import it at all. `tests/unit/
test_migration_tracking.py` now asserts the rules are root-anchored and, via
`git check-ignore`, that the source packages are not ignored. That regression is
pinned; it is not merely fixed once.

---

## What would close G11

1. Start the Docker daemon; build and smoke from the clean checkout (D).
2. Create a GitHub remote, push `main`, run the workflow; record the runner
   evidence (C).
3. Confirm the coverage figure reported by that run meets 70 % (B4).
4. Update this report with both results and flip G11 to CLOSED, or record why it
   is still open.
