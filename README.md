# MalGuard AI

Static malware triage and risk-analysis service. Upload a sample, get a verdict,
a risk score, per-factor contributions and a report. Single Python process, single
SQLite file, no external services required.

**Status: pre-release.** Not production-hardened. The known gaps are listed in
[`docs/audit/RECOVERY_ROADMAP.md`](docs/audit/RECOVERY_ROADMAP.md) and in
[`docs/deployment/SECURITY_LIMITATIONS.md`](docs/deployment/SECURITY_LIMITATIONS.md)
— read both before exposing this to anyone but yourself.

---

## What it does

- Accepts PE/ELF/Mach-O samples (and archives), validates them by content
  sniffing rather than by extension, and analyses them out of process.
- Scores a sample with an ensemble of XGBoost, LightGBM and scikit-learn models
  and explains the score per risk factor.
- Records every analysis in SQLite with a full audit trail.
- Serves an operator dashboard, an OpenAPI surface (off by default), and PDF
  reports.

Analysis of untrusted binaries is the risk that dominates this project. It is
discussed honestly in [`docs/deployment/SECURITY_LIMITATIONS.md`](docs/deployment/SECURITY_LIMITATIONS.md):
**the parsers are in-process in this build**, so a malicious sample can attack
the service, not just the sandboxed helper.

---

## Running it

### Docker (recommended)

```bash
export MALGUARD_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"

docker compose up --build
```

Serves on `127.0.0.1:8000`. The compose file **refuses to render** without
`MALGUARD_SECRET_KEY` rather than starting a service with no authentication.

Create the first user — a separate, explicit step, never automatic:

```bash
read -rs PW && printf '%s\n' "$PW" | \
  docker compose --profile tools run --rm -T admin --username you --role admin
```

There is no `MALGUARD_ADMIN_USERNAME` / `MALGUARD_ADMIN_PASSWORD` environment
variable. It reads like it should work and does not: those are not `Settings`
fields, so pydantic-settings drops them and the service starts healthy with no
account to log in with. Auth is `GET /api/v1/auth/csrf` then `POST
/api/v1/auth/login`, which returns a session cookie — not HTTP basic auth.

The container never migrates its own database. See below.

Full instructions: [`docs/deployment/DOCKER_DEPLOYMENT.md`](docs/deployment/DOCKER_DEPLOYMENT.md).

### Local

```bash
python -m venv .venv && . .venv/Scripts/activate    # or bin/activate
pip install -r requirements-toolchain.txt           # pin the installer FIRST
pip install -r requirements.lock.txt                # run from the repo root
pip install -e .
python -m malguard.api.server_entry --check-only    # see what it would open
python -m malguard.api.server_entry
```

The `--check-only` step exists because of the 2026-09-29 incident in which a
process silently opened, and migrated, the production database while the
environment variable that was supposed to redirect it looked correctly set. The
resolved target and what decided it are printed before the process serves
anything.

### Migrations

Never on startup. As an explicit, verified, reversible operation:

```bash
python -m malguard.db.migrate_verified --show
python -m malguard.db.migrate_verified --upgrade --expect-path ./data/malguard.db
```

It prints the target, refuses if `--expect-path` disagrees, refuses the protected
production database unless you give both `--allow-production` **and**
`MALGUARD_ALLOW_PRODUCTION_DB=1`, takes a backup through SQLite's own backup API
(which folds in the WAL — a file copy silently loses committed transactions),
verifies the backup's integrity and revision, and restores it if the migration
fails. Rollback is by file restore, not `alembic downgrade`, because SQLite's DDL
is not transactional.

See [`docs/deployment/DATABASE_OPERATIONS.md`](docs/deployment/DATABASE_OPERATIONS.md).

---

## Configuration

Every setting is an environment variable prefixed `MALGUARD_`. The names are the
`Settings` field names in `config/settings.py` with that prefix — a name that does
not match a field is **silently ignored**, which is the same failure mode as the
database incident, so the names matter.

| Variable | Default | Notes |
| --- | --- | --- |
| `MALGUARD_SECRET_KEY` | *(empty)* | **Set this.** Empty means sessions do not survive a restart. |
| `MALGUARD_DATA_DIR` | *(platform default)* | Database and credential stores live here. On Windows the default is `%LOCALAPPDATA%\MalGuard\database`, used by `run_gui.bat`, direct module startup and the packaged desktop app alike; on Linux and macOS it is `<repo>/data`. Relative values resolve against the repository root, not the working directory. |
| `MALGUARD_DATASET_DIR` | `./datasets` | **Relative by default.** In the container it is `/srv/datasets`; left relative it resolves under a read-only working directory and dataset registration fails at import. |
| `MALGUARD_DATABASE_URL` | *(empty)* | Stronger than `DATA_DIR` and overrides it. Resolved by `config.database.resolve_database()`. |
| `MALGUARD_MIGRATE_ON_STARTUP` | `true` | The entrypoint **forces this off**. Do not rely on it. |
| `MALGUARD_ALLOW_PRODUCTION_DB` | *(unset)* | Second signal required to write to the protected database. |
| `MALGUARD_REQUIRE_DISPOSABLE_DB` | `false` | Fail closed unless the target is disposable. |
| `MALGUARD_CORS_ALLOWED_ORIGINS` | *(empty in the container)* | Empty means no cross-origin browser calls at all. |
| `MALGUARD_ENABLE_OPENAPI` | `true` | Set false in production; `/docs` documents the API. |
| `MALGUARD_MODEL_DIR` | `./models` | Mounted read-only in the container. |

Full list with defaults and rationale:
[`docs/deployment/ENVIRONMENT_CONFIGURATION.md`](docs/deployment/ENVIRONMENT_CONFIGURATION.md).

Every normal Windows startup — `run_gui.bat`, `python -m
malguard.api.server_entry`, and the packaged desktop app — resolves the same
durable default: `%LOCALAPPDATA%\MalGuard\database\malguard.db`. The rule lives
in one place (`config/database.py`) and does not depend on the working
directory. An explicit `MALGUARD_DATA_DIR` or `MALGUARD_DATABASE_URL` still
wins, which is how tests and deployments isolate a run. On Linux and macOS the
default stays `<repo>/data`.

---

## Development

```bash
pip install -e ".[dev]"
python -m pytest                      # full suite
python -m pytest tests/unit -q        # fast subset
python -m ruff check .
python -m mypy .
```

Tests must run against a disposable database and disposable credential stores.
The suite sets both for you; a bare `pytest` pointed at the real `data/`
directory is exactly the situation the guards exist to catch.

See [`docs/quality/CI_AND_TESTING.md`](docs/quality/CI_AND_TESTING.md).

### Protected data

`data/malguard.db`, `data/analyses.json`, `data/users.json` and everything in
`models/` are protected artefacts with pinned SHA-256 digests in
`tests/integration/test_database_isolation.py::PROTECTED_BASELINE`. If one changes,
the suite fails. That is deliberate: it is how a silent overwrite gets noticed
instead of discovered later.

To take a record of the current state — digests only, never a copy:

```bash
python scripts/m11_checkpoint.py --out /some/scratch/dir
python scripts/m11_checkpoint.py --out /some/scratch/dir --verify   # did it move?
```

The corpora under `datasets/` total 10 GB and the model binaries 1.4 GB. They
are hashed in place and never copied; duplicating them is how the M9-LEAK-001
incident happened.

---

## Repository layout

| Path | Purpose |
| --- | --- |
| `malguard/` | Application package: API, analysis, execution, database, dashboard, ML and security |
| `config/` | Runtime settings and database-target resolution |
| `desktop/` / `frontend/` | Desktop shell and React frontend |
| `scripts/` | Maintainer, audit, quality, dataset, evaluation and training utilities |
| `scripts/training/legacy/` | Historical training scripts retained for reference |
| `notebooks/training/` | Historical Colab/Jupyter training notebooks; not production entrypoints |
| `tests/` | Unit, integration and regression suites |
| `docs/` | Project documentation, runbooks, audits and evidence (start at [docs/README.md](docs/README.md)) |
| `packaging/` | Desktop and application packaging resources |
| `artifacts/` | Pinned vendored assets and build inputs; preserve the Docker-required thrember wheel |
| `experiments/` / `evaluation_results/` | Registered experiment evidence and evaluation outputs |
| `patches/` | Runtime compatibility patches used by the container build |
| `demo/` / `tools/` / `src/` | Demonstrations, supporting tools and compatibility/source modules |

The root also retains the documented application entrypoints (`main.py`,
`run.py`, and `run_gui.bat`) and toolchain-required configuration files.malguard/
  api/          FastAPI app, routers, health, container entrypoint
  analysis/     feature extraction and scoring
  execution/    out-of-process worker pool and its lifecycle
  db/           SQLAlchemy models, Alembic bootstrap, migration guard
  dashboard/    server-rendered operator UI
  ml/           model registry and verification
  security/     authentication, authorization, CSP
config/         settings and database-target resolution
malguard/db/migrations/   Alembic history
tests/          unit and integration suites
docs/           audit, deployment, quality, security, ml
```

---

## License

The `pyproject.toml` metadata declares **MIT**. `README.md` previously said
"Proprietary" while `pyproject.toml` said MIT; the metadata is the authoritative
statement and is what a downstream `pip install` sees, so these two must be
brought into agreement by the project owner rather than quietly reconciled here.

The vendored `thrember` wheel is Apache-2.0; its licence and attribution travel
inside the wheel and at `artifacts/m9_2/thrember_dist/LICENSE.thrember`.
