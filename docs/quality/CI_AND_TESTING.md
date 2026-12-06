# CI and Testing

How quality is enforced, what each check actually proves, and the known
deviations. Every command below was run by hand during M11; the results are
recorded here rather than asserted.

---

## 1. The pipeline

`.github/workflows/ci.yml`, with the Core test suite split into four matrix jobs:

| Job | Runner | Proves |
| --- | --- | --- |
| `lint` | ubuntu | `ruff check` clean; `ruff format --check` reported (non-blocking, see §5) |
| `types` | ubuntu | The shipped-code scope is mypy-clean |
| `frontend` | ubuntu | Template classes survive the Tailwind build; security headers, CSP and auth tests pass |
| `alembic` | ubuntu | Revision chain loads; migration matrix passes; no schema drift |
| `test` | ubuntu × 4 | Core test modules run once across four isolated parallel shards |
| `coverage` | ubuntu | Shard coverage is combined; the repository-wide 70% gate is enforced |
| `image` | ubuntu | The container builds, is clean, runs unprivileged, extracts features, and publishes Trivy/CycloneDX reports |
| `gate` | ubuntu | All six above succeeded |

`gate` uses `if: always()` and fails if any dependency's `result` is not
`success`, so a cancelled or skipped job cannot be reported as a green run.

The image job also runs Trivy against the built image for HIGH/CRITICAL
vulnerability findings (unfixed findings are ignored) and uploads both the
JSON report and a CycloneDX SBOM as the `malguard-container-security` artifact
for 30 days. This image scan is report-only while its first baseline is
reviewed; Python and npm dependency audits remain blocking.

### The venv trap

`actions/setup-python` installs into the runner tool cache; it does **not**
create a virtualenv. Every job here installs with
`pip install --require-virtualenv`, so each job has an explicit step:

```yaml
- name: Create venv
  run: |
    python -m venv .venv
    echo "VIRTUAL_ENV=$PWD/.venv" >> "$GITHUB_ENV"
    echo "$PWD/.venv/bin" >> "$GITHUB_PATH"
```

Without it, pip aborts with *"not a virtual environment"* and every job fails.
This was a real defect in the first draft of this workflow, found by reading it
rather than by running it: the local Windows environment has a real `.venv`, so
the same commands succeed here and would have failed on the runner.

---

## 2. Commands and their meaning

### `python -m ruff check .`

Repository-wide, zero findings. No `--fix`: the lint job reports, and fixing is
a deliberate act. `--fix` previously removed the intentional `app` re-export from
`main.py`.

### `python -m ruff format --check .`

See §5 — currently reports 115 files and is non-blocking.

### `python -m mypy malguard config main.py scripts`

> **Scope definition.** "mypy clean" in this project means *the shipped-code
> scope above reports no errors* — `Success: no issues found in 198 source files`.

It does **not** mean the repository is free of type errors. `tests/` is excluded
on purpose: the tests are what verify mypy's own claims, and type errors in
fixtures do not indicate a defect in the product. No `# type: ignore` was added
to reach a clean result, and no error was suppressed to make this pass.

Errors fixed to reach clean, all in shipped code:

| File | Problem |
| --- | --- |
| `malguard/execution/contracts.py` | Stream types were `BinaryIO`; typeshed types `Popen[bytes]` streams as `IO[Any]`, so the framed channel was mistyped. Widened to `IO[bytes]`. |
| `malguard/api/routes/auth.py` | `change_password` was annotated `-> Response` but declared to return something else. |
| `malguard/report/generator.py` | `completed_at` is `datetime \| None`; an in-progress analysis has no completion time. |
| `malguard/analyzers/pe/features.py` | `pefile` returns `bytes` for some names and `str` for others. Added `_as_text`. |
| `malguard/ml/models/lightgbm_model.py` | Bundled-stub typing, and predictions needing `np.asarray` before `.tolist()`. |
| `scripts/ml/make_source_checkpoint.py` | Return type was `Path`, actual is `tuple[Path, dict[str, Any]]`. |
| `scripts/ml/train_universal_safe.py` | Count narrowing. |

### Frontend class checks

```
python scripts/check_risk_level_classes.py
python scripts/check_frontend_classes.py
```

These exist because of a specific, invisible failure. The templates compose
risk colours as `risk-{{ r.risk_level }}`; Tailwind scans templates as text and
strips the Jinja expression, so `risk-critical`, `risk-high`, `risk-medium` and
`risk-low` were tree-shaken out of the build on the first compile. Under the
old Play CDN the classes resolved at runtime, so the bug was invisible until the
CDN was removed. The four rules now sit outside `@layer`, which Tailwind passes
through untouched.

Current result: 279 class tokens referenced, 279 defined, 0 missing.

### `python -m alembic history` and `python -m alembic check`

`check` reports `No new upgrade operations detected` when the ORM metadata and
the migration chain agree. A non-empty result means a model changed without a
migration, which produces a database the code cannot use.

### `python -m pytest tests/ -q --cov=malguard --cov=config --cov-branch`

Coverage configuration lives in `pyproject.toml`:

```toml
[tool.coverage.run]
branch = true
source = ["malguard", "config"]
parallel = true

[tool.coverage.report]
fail_under = 70
```

Measured: **82% statements, 82.22% total** — above the 70% gate.

#### Subprocess coverage

`malguard/execution/worker.py` runs in a real OS process. The parent pytest
process cannot observe the child's lines, so this module reported **0%** even
while its protocol was being exercised — a coverage number that understated the
tests and would have been misleading in a review.

Two settings fix it:

- `parallel = true` in `[tool.coverage.run]`, so each child writes its own data
  file instead of clobbering the parent's;
- `COVERAGE_PROCESS_START` pointing at `pyproject.toml`, set once in
  `tests/conftest.py`. A `.pth` hook in `site-packages` calls
  `coverage.process_startup()` in **any** Python process that finds that
  variable, so workers launched with `python -m malguard.execution.worker`
  measure themselves. pytest-cov performs the combine.

Result: `worker.py` went from 0% to **95%**, and the overall figure from 77.22%
to 82.22%. No `omit`, no `# pragma: no cover`, and no threshold was lowered.

The three remaining uncovered lines are `serve`'s two frame-write error handlers
and the unknown-op reply reachable only when the parent writes to a dead pipe.

---



### Parallel Core test execution

CI runs the Core profile as four independent GitHub Actions matrix shards.
`scripts/quality/run_pytest_shard.py` discovers every `tests/**/test_*.py`
module, estimates its weight from test definitions and source size, then uses
deterministic largest-first balancing to assign each module to exactly one
shard. No test directory or test marker is dropped.

Each shard has its own runner process, session fixtures, disposable SQLite
database, upload directory and worker pool. This avoids introducing
in-process `pytest-xdist` concurrency into tests that intentionally manipulate
process-wide application state.

Coverage is collected independently in every shard and uploaded as a uniquely
named data file. The `coverage` job combines all four datasets and runs the
normal `coverage report` gate against the combined result. Per-shard
`--cov-fail-under=0` only prevents a partial shard from being judged against
the full-suite 70% threshold; it does not change the repository threshold in
`pyproject.toml`.

## 3. Isolation in CI

The `alembic` and `test` jobs set both isolation flags for the whole job:

```yaml
- name: Isolation environment
  run: |
    echo "MALGUARD_REQUIRE_DISPOSABLE_DB=1" >> "$GITHUB_ENV"
    echo "MALGUARD_REQUIRE_DISPOSABLE_STORES=1" >> "$GITHUB_ENV"
    echo "MALGUARD_ENV=development" >> "$GITHUB_ENV"
```

Any code path that would write to the database or to the credential store
raises rather than guessing. These flags are in-process assertions about one
resolved path — see `docs/deployment/SECURITY_LIMITATIONS.md` §10 — which is
precisely why they are set in a job that writes.

`tests/conftest.py` gives each test its own disposable database and upload
directory on top of this, so tests cannot see each other's state even without
the environment.

---

## 4. Local reproduction

Windows, using the project virtualenv (`D:\MalGuard\.venv`):

```powershell
$env:MALGUARD_REQUIRE_DISPOSABLE_DB = "1"
$env:MALGUARD_REQUIRE_DISPOSABLE_STORES = "1"
$env:MALGUARD_ENV = "development"

.\.venv\Scripts\python.exe -m ruff check .
.\.venv\Scripts\python.exe -m mypy malguard config main.py scripts
.\.venv\Scripts\python.exe -m pytest tests\ -q --cov=malguard --cov=config --cov-branch
.\.venv\Scripts\python.exe -m alembic history
.\.venv\Scripts\python.exe -m alembic check
```

Container:

```bash
docker build -t malguard:0.11.0 -f Dockerfile .
```

The pipeline has **not** been executed on a GitHub runner: `D:\MalGuard` is not a
Git repository, so there is no remote to run it against. The commands were run
individually and their results are recorded above.

---

## 5. Known deviations

### 5.1 The tree is not `ruff format` clean

`ruff format --check .` reports **115 files**: 105 `.py`, 8 Markdown files (Python
code blocks) and 2 Colab notebooks.

It was **not** applied, deliberately:

- it would bury the M11 changes under a repository-wide cosmetic diff, making
  the milestone's actual changes unreviewable;
- this codebase uses hand-aligned formatting next to explanatory comments that
  document intent (see `malguard/src.css`, `pool.py`). A reflow detaches those
  comments from the lines they describe and destroys the reasoning.

The CI step is `continue-on-error: true`: the count stays visible and trends
downward, without turning CI permanently red or hiding the check. Remove that
flag when the tree is formatted and it becomes blocking.

`ruff check` (lint) is **not** affected and passes cleanly. Formatting and
linting are separate concerns and only one of them is currently clean.

### 5.2 Coverage is uneven at the module level

82.22% overall, but six modules were at 0% and are now covered by behavioural
tests added in M11:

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

No `omit` directive and no `# pragma: no cover` was added to any of them. The
gains come from exercising real behaviour — save/load round trips that reproduce
the same predictions, 1-D probability reshaping, weight normalisation, and the
quarantine semantics described in `SECURITY_LIMITATIONS.md` §2.

The two wrapper modules still in the high 70s are missing the same handful of
lines: the `X_val is None` branches that skip validation metrics, and a few
save/load error paths. They are reachable and are left as the obvious next
increment rather than papered over.

### 5.3 No hash-verified Windows lockfile

See `docs/deployment/SECURITY_LIMITATIONS.md` §4. Version pins are exact;
artefact digests are not enforced by pip.

### 5.4 Browser smoke tests are not in CI

`scripts/verify_browser_workflows.py` uses Playwright, which is not installed in
the project virtualenv and is not in the `dev` extras. It is therefore run
manually, not by the pipeline. The frontend job covers the class/build
regressions that are checkable without a browser; it does not claim to cover
interactive behaviour.

---

## 6. Results recorded in M11

| Check | Command | Result |
| --- | --- | --- |
| Lint | `ruff check .` | clean |
| Format | `ruff format --check .` | 115 files — deviation §5.1 |
| Types | `mypy malguard config main.py scripts` | 0 errors in 198 files |
| Frontend classes | `check_frontend_classes.py` | 279/279, 0 missing |
| Risk-level classes | `check_risk_level_classes.py` | all four styled |
| Security/CSP/auth | `pytest tests/integration/security …` | 293 passed |
| Quarantine (SEC-20) | `pytest tests/unit/test_quarantine.py` | 16 passed |
| Migrations | `pytest test_migration_matrix …` | 44 passed |
| Worker protocol | `pytest tests/integration/test_worker_protocol.py` | 15 passed |
| ML wrappers + ensemble | `pytest tests/unit/test_ml_wrappers.py` | 23 passed |
| Full suite | `pytest tests -q` | 1431 passed, 1 xfailed |
| Coverage | `coverage report` | 82% stmt / 82.22% total |
| Alembic chain | `alembic history` | 3 revisions, linear |
| Drift | `alembic check` | none detected |
| Image | `docker build` | builds; patch, hygiene, UID, features verified |

---

## 7. Related documents

- `docs/quality/ACCESSIBILITY_AUDIT.md`
- `docs/deployment/DATABASE_OPERATIONS.md`
- `docs/deployment/DOCKER_DEPLOYMENT.md`
- `docs/deployment/SECURITY_LIMITATIONS.md`
- `docs/deployment/ENVIRONMENT_CONFIGURATION.md`

---

## 8. Test profiles (2026-11-24)

The full suite is split into three profiles so a clean checkout can be green
without pretending that optional deployment resources were verified.

| Profile | What it proves | Command | Runs in CI |
|---|---|---|---|
| 1 - Core | Unit, API-contract, security, core integration and presentation tests that depend only on repository content | `python -m pytest tests/ -q -m "not requires_model_artifacts and not requires_external_corpus"` | yes, the `test` job |
| 2 - Model artifacts | Artifact integrity, model loading, feature compatibility, real inference and route-specific model integration | `python -m pytest tests/ -q -m "requires_model_artifacts"` | no; requires the provisioned `models/` deployment |
| 3 - External corpora | Dataset validation, dataset-backed evaluation and benchmarks | `python -m pytest tests/ -q -m "requires_external_corpus"` | no; requires the mounted corpora |

The markers live in `pyproject.toml`. `tests/conftest.py` implements their skip
policy: `requires_model_artifacts` is skipped when `models/route_selections.json`
or every model binary is absent, and `requires_external_corpus("X", ...)` is
skipped when any declared path is absent. A test marked with explicit artifact
paths is skipped when *those* artifacts are missing even if the rest of the
deployment is present.

Profiles 2 and 3 are additive: a green Profile 1 result is never evidence that
they passed. Record their pass/fail/skip counts separately, and never treat a
skip as a pass.

Current CI status is NOT VERIFIED until the workflow is executed on GitHub. The
audit environment has no `gh` CLI and no authenticated remote, so only static
YAML validation and equivalent local commands are evidence.
