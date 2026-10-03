# M11.1 Completion Report — Environmental Verification Blockers

**Scope:** unlock Gate G11 by producing the evidence that could only come from a
real environment. M11.1 changes no application behaviour, adds no feature,
trains no model, and touches no production data.

**Date:** 2026-10-03
**Repository state:** local Git repository, branch `main`, **no remote
configured**, working tree clean. 457 tracked files.

**Evidence commit:** all clean-checkout and Docker evidence below was produced
against commit `1daa820`. The only tree change made after that evidence was this
report and its two companions, all under `docs/audit/`; §D6 records the
re-verification against the resulting `HEAD`.

---

## Verdict

**G11 is OPEN.** Two of its three environmental blockers now have real evidence.
The third — an actual CI runner — cannot be produced on this machine, and this
report does not convert that into a pass.

| Blocker | Status |
| --- | --- |
| Git clean-checkout verification | **MET** — fresh clone, fresh venv, 1074 passed / 360 skipped / 0 failed, coverage 77.93 % |
| Docker rebuild from the final committed tree | **MET** — built from the clean checkout; all 180 tracked source files in the image are byte-identical to that checkout, and equal to the committed blobs up to git's own line-ending normalisation (§D6, E7) |
| Real CI runner execution | **NOT VERIFIED** — blocked on an external condition only the operator can supply (§C) |

Of the four G11 clauses as written in `RECOVERY_ROADMAP.md`:

| Clause | Status |
| --- | --- |
| `docker compose up --build` serves a working dashboard | **MET** — healthy, dashboard renders, 6/6 pages, offline-clean |
| CI green on a clean checkout | **PARTIAL** — the clean checkout is green everywhere it can be measured locally; no runner has ever executed the workflow |
| `ruff check .` and `mypy malguard` clean | **MET** |
| coverage ≥ 70 % | **MET** — 81.65 % with the deployment, **77.93 % on a clean checkout** |

The previous M11.1 pass left all three blockers open. Two of them were open
because the environment was not prepared; one of those was prepared here.

---

## What changed since the previous M11.1 pass

Two things, and both are environmental rather than code.

**The Docker daemon is now running.** The previous pass recorded
`failed to connect to the docker API at npipe:////./pipe/dockerDesktopLinuxEngine`.
Docker Desktop was present but not started — installed under
`%LOCALAPPDATA%\Programs\DockerDesktop`, with its WSL2 `docker-desktop`
distribution in state `Stopped`. It was started, and the server came up:

```
Server Version: 29.7.2
Operating System: Docker Desktop   OSType: linux   Architecture: x86_64
Storage Driver: overlayfs          Cgroup: cgroupfs / v2
Kernel Version: 6.18.33.2-microsoft-standard-WSL2
Total Memory: 7.653GiB
```

**Playwright is now usable.** It is deliberately *not* a project dependency and
was not added to `requirements.lock.txt`. It was installed into an isolated
virtualenv under the temp directory, and the browser smoke driver was written
there too, so that the committed tree — and therefore the image↔commit
correspondence — is untouched by the verification itself.

No source file was modified. `git status` is clean; the only commits are the two
`docs/audit/` reports listed under **Commits**.

---

## A. Verified locally

Against the working tree, which has the deployment present.

| Check | Command | Result |
| --- | --- | --- |
| Lint | `ruff check .` | All checks passed |
| Types | `mypy malguard config main.py scripts` | Success: no issues found in 198 source files |
| Format | `ruff format --check .` | 118 files would be reformatted, 250 already formatted — see E2 |
| Full suite | `pytest tests/ -q --cov=malguard --cov=config --cov-branch` | **1433 passed, 1 xfailed, 0 failed** in 1031.61 s |
| Coverage | `coverage report` | **81.65 %** total — gate 70 % reached |
| Migration chain | `alembic history` / `alembic heads` | linear `<base> → 1ec6034b4791 → 8c1d4f2a9b30 → f1a7c93be204`, single head |
| Migration, disposable | `alembic upgrade head` on a temp SQLite file | head reached, all three revisions applied |
| Drift | `alembic check` on a disposable file | `No new upgrade operations detected.` |

### A1. The production guard fired, and that is the result

The first `alembic check` was run with no database override, against the
machine's default target. It refused:

```
config.database.UnsafeDatabaseTargetError: refusing to run alembic migrations on
the protected production database:
  D:\MalGuard\data\malguard.db  (exists, holds real analysis history)
  source: MALGUARD_DATABASE_URL (process environment)
```

That refusal is the intended behaviour and is recorded here as evidence that the
guard is live, not as a failed check. Every subsequent migration command in this
report was pointed at a disposable database under the temp directory.

### A2. Test-count reconciliation

| | Collected | Passed | Skipped | xfailed |
| --- | --- | --- | --- | --- |
| Working tree (deployment present) | 1434 | 1433 | 0 | 1 |
| Clean checkout (no deployment) | 1434 | 1074 | 360 | 0 |

1434 collected in both. The 360 are exactly the deployment-assertion guards
introduced in the previous M11.1 pass, and they are the entire difference.

---

## B. Verified on a clean checkout

A fresh `git clone --no-hardlinks` of `1daa820` into an empty temp directory,
with its own virtualenv, and with no access to this machine's `data/`,
`models/`, `datasets/` or `.env`. The original working tree was not used as
evidence of anything.

```
C:\Users\Ibrahim\AppData\Local\Temp\opencode\malguard-clean-1daa820
```

| Check | Result |
| --- | --- |
| Tracked files | 457 |
| Clone status | clean, `git status --porcelain` empty |
| Excluded paths present | **none** — `data/`, `models/`, `datasets/`, `.env`, `.incident/`, `uploads/`, `quarantine/`, `logs/`, `reports/`, `dist/`, `build/` all absent |
| Required source present | `malguard/db/models/`, `malguard/ml/models/`, `malguard/datasets/`, `scripts/datasets/`, `docs/datasets/`, all three migration revisions, the thrember wheel |
| Dependencies | fresh venv, CPython 3.12.0, 186 packages, from `requirements-toolchain.txt` + `requirements.lock.txt`, package installed `.[dev]` |
| **thrember wheel integrity** | `sha256 = 412109e22110a1a5dbf8aeee5f667dc2a2cb3b1326307f3709321609dcaf3265` — **matches the pin in `ci.yml`** |
| thrember import | resolves from the clean venv's `site-packages` |
| Lint | `ruff check .` — All checks passed |
| Types | `mypy malguard config main.py scripts` — Success, 198 source files |
| Format | `ruff format --check .` — 118 files would be reformatted (same deviation, same count as A) |
| Migration chain | linear, single head `f1a7c93be204` |
| Migration, disposable | `alembic upgrade head` on a throwaway file → head reached |
| Drift | `alembic check` → **exit 0**, `No new upgrade operations detected.` |
| Frontend | `check_risk_level_classes.py` → exit 0, all four risk levels styled |
| Frontend | `check_frontend_classes.py` → exit 0, 279/279 classes, 0 missing |
| **Application start** | `uvicorn malguard.api.server:app` on `127.0.0.1:8123` → `GET /api/v1/health/live` **200 `{"status":"alive"}`**; `Application startup complete`; analysis pool armed |
| Dashboard, unauthenticated | `GET /dashboard` → **401** — correct, it is an authenticated route |
| **Full suite** | **1074 passed, 360 skipped, 0 failed** in 383.25 s |
| **Coverage** | **77.93 %** — `Required test coverage of 70.0% reached.` |
| Doc link audit | 25 distinct relative Markdown references, 0 dangling |

### B1. The coverage gap from the last pass is closed

The previous report refused to claim G11's coverage clause because 82 % had only
been measured on a machine with the deployment. That gap is now closed by
measurement rather than by argument: **77.93 % on a clean checkout**, which
clears the 70 % gate with 7.93 points of headroom. The deployment-present figure
is 81.65 %, and the 3.72-point difference is the 360 skipped tests.

### B2. No required source depends on an untracked file

Every tracked file was scanned for references to the original working tree's
path. 31 files matched `D:\MalGuard` or `D:/MalGuard`, and every one was
classified:

| Category | Files | Assessment |
| --- | --- | --- |
| Audit/roadmap prose describing past incidents | 17 | documentation |
| Comments and docstrings recording the *removal* of a hardcoded path | 5 (`malguard/ml/training_entrypoint.py`, `train_universal.py`, `scripts/ml/train_universal_safe.py`, and two notebook-fix helpers) | not a dependency |
| A test asserting the hardcode is *absent* | `tests/unit/test_ml/test_m9_1_training_safety.py` | the assertion is the point |
| Unreferenced ad-hoc notebook/debug helpers | `scripts/verify_notebook.py`, `scripts/debug2.py`, `scripts/debug_notebook.py`, `scripts/fix_cell7.py`, `scripts/fix_kernel.py`, `scripts/fix_notebook.py`, `scripts/fix_xgb_nb.py`, `scripts/test_replace.py`, `scripts/check_notebook.py`, `scripts/verify_notebook.py` | grepped the whole tracked tree: **zero references from any test, workflow, or module**. They are pre-existing orphans, not required source, and are not part of any gate |

The strongest evidence is behavioural rather than textual: 1434 tests collected
and 0 failures with the deployment entirely absent. A hidden dependency on an
untracked file cannot survive that.

---

## C. Real CI runner — NOT VERIFIED

**No CI provider has ever executed this workflow, and none can from this
machine.** This is reported as a missing external condition, not worked around.

What was checked, and what it showed:

| Probe | Result |
| --- | --- |
| `git remote -v` | **empty** — no remote |
| `.git/config` | no `[remote]` section |
| `gh` CLI | **not installed** |
| `GITHUB_*`, `GITLAB_*`, `ACTIONS_*`, `RUNNER_*`, `CI` environment | **none set** |
| Registered self-hosted runner | none |

The missing external condition, stated precisely:

> A GitHub (or equivalent) remote for this repository, credentials able to push
> to it, and a workflow dispatch. Creating or configuring that remote is
> explicitly out of scope for this task ("Do not configure or push to a
> remote"), so it was not done.

The workflow itself is authored and internally coherent — seven jobs, `lint`,
`types`, `frontend`, `alembic`, `test`, `image`, `gate`, with `gate` requiring
all six to have succeeded so a green run cannot be reported while a job was
skipped. Nothing about it has been executed by a runner.

### C1. One predicted CI risk is now retired — but it is not CI evidence

The previous report flagged the single most likely first-run failure: the lock
file is Windows-resolved, and the `test` job installs it on `ubuntu-latest`, so
Linux dependency resolution had never been exercised.

That has now been exercised, **inside the Docker build** rather than on a
runner. `pip install -r requirements.lock.txt` resolved the entire lock on
`linux/amd64` against the pinned base: manylinux wheels throughout, `signify`
built from sdist, `polars-runtime-32` at 57.3 MB, `xgboost` at 98.7 MB plus
`nvidia-nccl-cu12` at 351.5 MB. No resolution failure, no build failure.

This is worth recording and worth being precise about what it is not: it means
the lock file is installable on Linux, which removes the most likely first-run
CI failure. It is **not** a CI runner result. No job was dispatched, no
`ubuntu-latest` VM was provisioned, and no GitHub Actions log exists.

---

## D. Docker — verified

### D1. Daemon

Available only after starting Docker Desktop; see the header of this report for
the server details. No pre-existing MalGuard image was present, so the image
built below is unambiguously new rather than a M11-era leftover.

One detail corrected afterwards: the daemon reported server **29.7.2** during the
build and verification, and reported **29.8.1** when the post-commit re-check in
§D6 was run — Docker Desktop (4.93.0.240920) updated itself in between. The
images were built by the older engine and are still present and still match the
tree under the newer one; the recorded digests are unchanged, since the update
touched the daemon and not the stored images.

### D2. Build from the clean checkout

```
docker build -t malguard:m11-1 -f Dockerfile .     # cwd = the clean checkout
→ exit 0
```

| | |
| --- | --- |
| **Image digest** | `sha256:897591be94eaa45c5437a1f7b2b5949ca44bdc11ffae29ef60c48ce69910138a` |
| Image size | 905,557,102 bytes (compressed content, `inspect .Size`) |
| **Base-image digest** | `docker.io/library/python@sha256:392307d22300de8b5986851a12d9176dfc0fc073e65bf6523ebd7dcbeb23564e` — both builder and runtime stages, from the build log |
| Platform | `linux/amd64` |
| `Config.User` | `malguard:malguard` |
| `Config.WorkingDir` | `/srv/app` |
| `Config.Entrypoint` | `["python", "-m", "malguard.api.server_entry"]` |
| Healthcheck | present |

In-build assertions that fired:

- step 14: `thrember wheel verified: 412109e22110a1a5dbf8aeee5f667dc2a2cb3b1326307f3709321609dcaf3265`
- step 21: `patched: oscrypto/_openssl/_libcrypto_cffi.py`, `..._libcrypto_ctypes.py`, `ok (patched)`

### D3. Image hygiene

`/srv/app` contains exactly four entries — `alembic.ini`, `config`, `malguard`,
`pyproject.toml`. Verified absent from the image: `/srv/app/data`, `/srv/app/.env`,
`/srv/app/datasets`, `/srv/app/tests`, `/srv/app/users.json`, `/srv/data/malguard.db`,
`/srv/app/scripts`, `/srv/app/docs`. `/root` is empty.

**Runs unprivileged:** runtime `id -u` = **10001**.

**oscrypto patch, self-checking** (checker mounted, as the `image` job does):

```
ok (patched) oscrypto/_openssl/_libcrypto_cffi.py
ok (patched) oscrypto/_openssl/_libcrypto_ctypes.py
oscrypto OpenSSL 3 compatibility patch verified
```

### D4. Application in the image

| Check | Result |
| --- | --- |
| thrember in image | `/opt/venv/lib/python3.12/site-packages/thrember/__init__.py` |
| thrember integrity | **9/9 files** match the verified wheel's `RECORD` hashes (source, download, features, model, warnings, LICENSE, METADATA, WHEEL, top_level) |
| Application imports | `config.settings`, `malguard.ml.universal_features` import cleanly |
| Required feature keys | 55 |
| **Feature extraction** | **228 feature keys, 0 missing** on a real PE built by the suite's own `conftest._build_minimal_pe()` |

The feature-extraction result is the one that matters. Import checks and digest
checks both pass with the oscrypto version-regex bug still present; only a real
PE producing every required key distinguishes a working extractor from a silent
empty-vector one.

### D5. `docker compose up --build` serves a working dashboard

Run from the clean checkout, with the models directory mounted read-only as
compose intends and a throwaway secret key.

```
docker compose up --build -d     → exit 0
container: healthy
GET /api/v1/health/live → 200 {"status":"alive"}
```

Compose image `malguard:0.11.0`,
`sha256:603b750441bdd22c78a7d180619ad5e6441b1ad876dca059c418d773ca8439e5`.

Startup log, which is the documented empty-database rule in action and not a
migration of anything pre-existing:

```
MalGuard starting: env=production migrate_on_startup=False (forced off)
file exists         : no (will be created)
...
Running stamp_revision  -> f1a7c93be204
```

That database is the container's own, inside the freshly created
`malguard-data` volume. The host's `data/` was never mounted into the container.

**Persistent storage — verified, with one behaviour that looks like a fault and
is not.** A probe written to `/srv/data/uploads/` did not come back, which is
worth explaining rather than glossing over:

| Probe | Survives `restart` and `down`/`up`? |
| --- | --- |
| `/srv/data/probe_A.txt` | **yes** |
| `/srv/data/reports/probe_C.txt` | **yes** |
| `/srv/data/malguard.db`, revision `f1a7c93be204` | **yes** |
| `/srv/data/uploads/probe_B.txt` | no — swept at startup |

`docker volume inspect malguard-data` reported the same `CreatedAt`
(`11:00:42Z`) before and after, so the volume was not recreated; storage
persistence works. The uploads directory is emptied on purpose:
`malguard/api/server.py:51` calls `cleanup_orphaned_uploads` during startup,
whose docstring states that uploaded samples are deleted in the analysis
`finally` block, so any file still present at process start is an orphan. The
probe was, correctly, treated as one.

**Graceful shutdown — verified.** `docker compose stop` sends SIGTERM, which
`docker-init` (PID 1, from compose's `init: true`) forwards to Python:

```
INFO:     Shutting down
INFO:     Waiting for application shutdown.
... analysis worker pool stopped (0 worker(s) reclaimed)
... drain_database: database connections released
INFO:     Application shutdown complete.
INFO:     Finished server process [7]
```

Stop completed in **1.3 s** against a 60 s grace period.
`exit=143, oomkilled=false, error=`. The lifespan handler ran to completion
rather than the process being killed.

**Containerized browser and offline smoke — PASS.** Real Chrome via
`channel="chrome"`, driven against the running container, mirroring the
assertions in `scripts/verify_browser_offline.py` but pointed at the container
rather than at a locally spawned server.

```
login against container : ok (session cookie set)
Chart.js defined        : True
  detectionChart        : instance=True  painted=13640 px
  threatChart           : instance=True  painted=1821 px

pages rendered online   : 6/6   (dashboard, upload, models, reports, history, about)
external (CDN) requests : 0
pages rendered offline  : 6/6   with every non-same-origin request aborted, css=True
context.set_offline(True): 0/6  (expected -- it also blocks the app's own server)
```

Both chart canvases were read back as non-blank bitmaps. That matters because
"Chart is not defined" was a silent failure: the page looked correct, the tables
had data, only the canvases were empty.

### D6. The image corresponds to the tree it was built from — and to the commit only up to git's own line-ending normalisation

The strongest available form of this check: every tracked file under `malguard/`
and `config/` — the only paths the image copies as application source — read out
of each image and compared byte-for-byte, twice: once against the clean checkout
that was the build context, and once against the **committed blob bytes** at
`HEAD`.

```
                                vs clean checkout        vs committed blob
malguard:m11-1     180 files    180 identical           33 identical, 147 EOL-only
malguard:0.11.0    180 files    180 identical           33 identical, 147 EOL-only
missing 0 · differences beyond line endings 0
```

**Against the checkout: 180/180.** This is what distinguishes "the image was
rebuilt from this tree" from "an image exists that was built at some point". Not
one of the 180 differs, in either image.

**Against the committed blobs: not 180/180, and the earlier wording in this
report was wrong.** Re-checking the post-commit `HEAD` properly — hashing
`git cat-file blob` output rather than Windows working-tree files — gives 33
byte-identical and 147 differing **only** in line endings. The cause is
reproducible and is not a defect in the image:

```
> git ls-files --eol   (in the clean checkout)
i/lf   w/crlf   malguard/api/server.py          <- 147 text files
i/none w/none   malguard/__init__.py            <-  31 empty __init__.py files
```

The clone was made with `core.autocrlf=true` and the repository has **no
`.gitattributes`**, so git materialised all 147 text files with CRLF. The 33
that match byte-for-byte are exactly the ones git does not convert: 31 zero-byte
`__init__.py` files and the two binary `inter-latin*.woff2` fonts. Collapsing
CRLF to LF in the image reproduces the committed bytes for all 147, so there is
no content difference of any other kind.

**The finding this exposes:** the byte content of the image depends on the build
machine's git configuration, because the Dockerfile copies the working tree
rather than exporting the tree. `ubuntu-latest` with default settings, or any
clone with `core.autocrlf=false`, yields an image with LF source and a different
digest. Nothing in the repository pins it. The fix is a `.gitattributes` with
`* text=auto eol=lf` plus a build from `git archive`, which would rewrite the
committed bytes of 147 files — a source change, and out of scope for a
verification phase. Recorded as E7 rather than applied.

Re-run after the documentation commit that added this report: still 180/180
against the checkout, because the only delta is Markdown under `docs/audit/`,
which `.dockerignore` excludes and the Dockerfile never copies.

### D7. The image is not bit-reproducible

Worth recording, because two builds of the *same* tree did not produce the same
digest:

```
malguard:m11-1     sha256:897591be...   905,557,102 bytes
malguard:0.11.0    sha256:603b7504...   906,022,748 bytes
```

The two images were diffed file by file. The venv holds 37,094 files, and
**exactly one** differs:

```
lib/python3.12/site-packages/__pycache__/__editable___malguard_0_1_0_finder.cpython-312.pyc
```

Same size (5490 bytes) in both; the embedded source mtime is the build time —
`10:49:28` versus `10:59:14`. Together with the image's `Created` timestamp,
that fully accounts for the digest difference. Both images are functionally
identical and both carry the same source as the checkout they were built from
(§D6); the build is reproducible in content but not in digest. Making it
bit-identical would mean pinning build timestamps, which is a deliberate future
decision and not something to smuggle into a verification phase.

A second, larger reproducibility caveat sits alongside it: the *content* of the
source layer is only reproducible for a builder with the same line-ending
configuration as this machine. See §D6 and E7.

---

## E. Not verified / known deviations

1. **CI runner — the one open blocker.** See §C. No runner has ever executed
   `.github/workflows/ci.yml`.
2. **`ruff format --check .` reports 118 files.** Pre-existing, identical in
   both environments, recorded in `docs/quality/CI_AND_TESTING.md` and carried
   by CI as `continue-on-error`. Not reformatted here: a cosmetic diff across
   118 files would bury the substantive work.
3. **Native Linux lockfile resolution for a bare runner.** The lock resolved
   cleanly on Linux inside the image, but that is a Debian-bookworm image with a
   preinstalled toolchain. The `test` job additionally runs
   `apt-get install build-essential git libmagic1` on `ubuntu-latest` before
   installing; that exact combination is still unexercised.
4. **Graceful shutdown with work in flight.** The drain handler ran and released
   the database, but there were 0 workers to reclaim — no analysis was in
   progress. The 30 s drain path under real load is untested.
5. **Image bytes depend on the builder's git line-ending configuration.** The
   image matches the clean checkout 180/180, but 147 of those files carry CRLF
   inside the image because the clone had `core.autocrlf=true` and the repository
   has no `.gitattributes`. A Linux CI runner would build the same commit into
   LF source and a different digest. See §D6.
6. **Playwright is not a project dependency** and was not added to the lock file.
   It was installed into an isolated temp virtualenv, and the browser driver was
   written to temp rather than committed, so that the committed tree — and
   therefore §D6 — is untouched by its own verification.
7. **SEC-20 is unchanged.** Quarantine is still not enforced by the analysis
   pipeline; `tests/unit/test_quarantine.py` asserts this with an AST scan rather
   than pretending otherwise.
8. **No WCAG conformance is claimed.** `docs/quality/ACCESSIBILITY_AUDIT.md`
   records findings F1–F4 and a measured `text-surface-400` contrast of 2.56:1.
   No remediation was attempted.
9. **The verification created an admin user and a database inside the container's
   own `malguard-data` volume.** Both were removed with the volume afterwards.
   Production was never mounted into any container.

---

## Protected state

Re-verified after every step in this phase, against the values pinned in
`tests/integration/test_database_isolation.py` and the previous M11.1 report.
Read twice: once before the container work, once after it.

| Artefact | SHA-256 | Status |
| --- | --- | --- |
| `data/malguard.db` | `06f2f6cc3b32708549ff9aea9edefcb67fc85db8df6b94633738d0c16d964949` | unchanged |
| `data/analyses.json` | `74dbd433eb08f341f8e1d951d978715f400143fcfcf633ded1db34d38d4401ea` | unchanged |
| `data/users.json` | `cce7320178bd08a59cf2ca38badc85cab7d4c588da50d2f04fcdd230377620b9` | unchanged |
| `models/xgboost_v1.0.joblib` | `a763c06f3bc03798d6916c335422baa17e650c7a3889a110cf706e7fc58c7ab8` | unchanged |
| `models/lightgbm_v1.0.joblib` | `71cea658cb6f875882965f107915a1be33e2d88c6aaeccdb636f75a091ded5fe` | unchanged |
| `models/random_forest_v1.0.joblib` | `9925e613ed71f1e01e8462af0d953597afaf3410d9034e0f0d1cee28e0d19ebd` | unchanged |
| `models/xgboost_v1.0.json` | `28639dddf77f7c0f8c1d779782d6eff5d6f41df46489f508930dcf95e8bf309f` | unchanged |
| `models/lightgbm_v1.0.json` | `d5ca9b9efd45db55ce7ad4dfcaf776c11ce63be399392a8c746aa49d239e98c6` | unchanged |
| `models/random_forest_v1.0.json` | `4ee670e883ebdfccb3171a514a25674aa1de8e5e8738bac0e45b550cbb15baf3` | unchanged |
| `datasets/MANIFEST.json` | `1f951d5fbef16da56e9cd76850c85e2bce205eb739c1ee997ac0bfc66632f093` | unchanged |

**Production database:** revision `8c1d4f2a9b30`, **0** analyses, **0** users.
The revision is one behind head by design; migrating production is a separate,
deliberate act and was not performed.

**No model was trained.** Every file in `models/` and `datasets/` still carries
its August/September mtime, and all six hashes are unchanged. **No migration was
run against production** — every migration command in this report targeted a
disposable file under the temp directory, and the one attempt at the default
target was refused by the guard (A1). **No credential was created, modified or
deleted in production**; the one admin created for the browser smoke test lived
in a Docker volume that has since been removed. The test suites trained tiny
synthetic models into `tmp_path` only.

---

## Commits

| SHA | Subject |
| --- | --- |
| `ece1cf9` | Baseline import of MalGuard AI at M11 |
| `5a2fac4` | tests: skip deployment-state assertions where the deployment is absent |
| `ae9242e` | tests: guard the remaining mixed deployment/production assertions |
| `5240dc2` | ci: set both isolation flags in the test job |
| `1daa820` | docs: M11.1 completion report; G11 remains OPEN |
| *HEAD* | docs: M11.1 second pass — Docker verified; G11 remains OPEN on CI — this report and its two companions under `docs/audit/` |

No commit in this phase changes source. The final commit touches only three
Markdown files under `docs/audit/`; `git status` is clean and the image was
re-verified against it (§D6).

---

## G11 determination

**G11 remains OPEN.**

Two of the three environmental blockers now carry actual evidence: a clean
checkout that installs, boots, and passes, and a Docker image rebuilt from that
checkout whose 180 tracked source files were compared one by one against that
checkout and against the committed blobs — identical to the checkout, and
identical to the commit up to git's line-ending normalisation, with the
difference stated rather than assumed away (§D6).

The third does not, and the reason is not a defect in the repository. The
workflow is authored; nothing has run it. There is no remote, no provider
credential, and no runner — and creating one is explicitly outside what this
task authorises. Recording "CI green" here on the strength of a locally green
suite would be exactly the failure mode this gate exists to prevent: the suite
was green locally at M11 while being unrunnable on any fresh clone, and only a
real runner would have caught it.

**Operator action required, and it is one action:**

1. Create or authorise a GitHub remote for this repository.
2. Push `main`.
3. Run `.github/workflows/ci.yml` (push to `main` triggers it automatically).
4. Record the runner OS, resolved Python version, all seven job results, the test
   count, and the coverage figure.

Expected on a green run, from §B: 1074 passed, 360 skipped, 0 failed, coverage
77.93 %. Anything materially different is a real finding and should be recorded
rather than adjusted away — the 360 skips should remain 360 skips, because they
are the honest answer to "this assertion needs a deployment that is not here".

Then flip G11 to CLOSED, with this report's §C replaced by the runner evidence.

**Do not begin M12 until that run exists.**
