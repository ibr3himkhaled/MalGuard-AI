# Database Operations

How MalGuard chooses a database, how it refuses to touch the wrong one, and how
a schema change is applied.

Everything here describes behaviour that exists in the code and was executed
during M11 verification. Where a capability does not exist, this document says so
rather than describing what an operator might assume happens.

---

## 1. Target resolution

The resolved target is decided by `config/database.py:resolve_database()`.
Resolution order:

1. `MALGUARD_DATABASE_URL` (the Settings field is `database_url`, and the
   `env_prefix` is `MALGUARD_`).
2. Otherwise `MALGUARD_DATA_DIR` + the fixed filename `malguard.db`.

The deployment and migration runbooks are verified against SQLite. The
SQLAlchemy engine layer can accept non-SQLite DSNs (and the dependency set
includes a PostgreSQL driver), but this repository's production Compose,
migration/backup/restore procedure and CI matrix do not certify PostgreSQL as a
supported deployment backend. Treat PostgreSQL and other remote backends as
**unverified** until a dedicated end-to-end migration, persistence, backup and
restore matrix passes. A URL being parseable or an engine being constructible is
not production-support evidence.

The application prints the resolution **at startup, before serving**, because a
process that silently opens the wrong database is worse than one that refuses.
The startup banner is produced by `malguard/api/server_entry.py:_log_startup`:

```
MalGuard starting: env=production migrate_on_startup=False (forced off) -> /srv/data/malguard.db
resolved database url : sqlite:////srv/data/malguard.db
  decided by          : MALGUARD_DATABASE_URL (process environment)
  canonical path      : /srv/data/malguard.db
  file exists         : yes
  production default  : no
  protected + existing: no
```

`decided by` is the field to read. If it says something other than what you
configured, stop.

To inspect the target without starting a server or writing anything:

```
python -m malguard.db.migrate_verified --show
```

`--show` is read-only. It prints the resolved target, the current revision and
the intended target, and exits.

---

## 2. Isolation safeguards

Two environment variables gate writes. They are read directly from the process
environment by `config/database.py` and are deliberately **not** Settings fields,
so they cannot be given a default that quietly means "safe".

| Variable | Effect |
| --- | --- |
| `MALGUARD_REQUIRE_DISPOSABLE_DB` | When truthy, any operation that would write to the database refuses unless the target is provably not production. |
| `MALGUARD_REQUIRE_DISPOSABLE_STORES` | The same, for the credential store (`users.json`) and other stores. |
| `MALGUARD_ALLOW_PRODUCTION_DB` | The one signal that can re-permit production. It is required *in addition to* `--allow-production`; neither alone is enough. |

### Engine guard for test processes

The pytest session also guards SQLAlchemy engine creation before connecting.
SQLite files are checked against canonical protected paths, and in-memory
SQLite is allowed. A remote/non-SQLite DSN is refused by default because its
identity cannot be checked against local protected-file paths.

A test job may set `MALGUARD_TEST_ALLOW_NON_SQLITE_DB=1` only when it has
provisioned a dedicated disposable external database. This is an explicit
operator assertion, not an identity check; never set it for a shared or
production DSN. The separate `MALGUARD_ALLOW_PRODUCTION_DB` override remains
the deliberate operator escape hatch described below.

`require_disposable()` refuses exactly two cases:

- the target is the protected production database **and** it already exists;
- `MALGUARD_REQUIRE_DISPOSABLE_DB` is set at all, unless
  `MALGUARD_ALLOW_PRODUCTION_DB=1` is also set.

The second form is the useful one for test harnesses: set
`MALGUARD_REQUIRE_DISPOSABLE_DB=1` and every code path that writes will raise
rather than guess. This is what the test suite uses.

> **The flags are not a sandbox.** They are in-process assertions about one
> resolved path. They do not confine anything, and a process that ignores them
> is unaffected by them. See `SECURITY_LIMITATIONS.md`.

---

## 3. The startup rule: an empty database is created, an existing one is not migrated

This is the behaviour most likely to be misunderstood, so it is stated exactly.

`malguard/db/bootstrap.py:upgrade_schema()` runs from the application lifespan
(`malguard/api/server.py`). It has five outcomes:

| State of the database file | What happens |
| --- | --- |
| **Empty / absent** | The schema is **created** from the ORM metadata and **stamped at the current Alembic head** (`r14s2s3t4u5v6w7x8y9z0`, verified by CI on 2026-12-06). Returned as `"created"`. |
| **Populated, stamped, at head** | Nothing. Returned as `None`. |
| **Populated, stamped, behind head, `migrate_on_startup=false`** | **Nothing is applied.** The service starts deliberately serving the old schema, logs a warning, and reports `schema_current: false` on the health endpoint. Returned as `"<current>-><head> (not applied)"`. |
| **Populated, stamped, behind head, `migrate_on_startup=true`** | Runs `alembic upgrade head`. |
| **Populated, no `alembic_version` row** | Refuses to start (`SchemaTooOld`). It will not stamp a populated database, because stamping would mark a schema as current that may not be. |

So "the container does not migrate on startup" is accurate for any database that
already holds data. It is **not** accurate for an empty volume, and it is not
meant to be: creating a fresh database at head is what makes a new deployment
work at all. A first container start against an empty volume legitimately ends
at the current Alembic head (`r14s2s3t4u5v6w7x8y9z0` at the revision verified by CI on 2026-12-06) without any migration having been *applied* to existing data.

The container entrypoint forces `migrate_on_startup = False` regardless of the
environment, and this is an override rather than a default. It is asserted in
`tests/unit/test_server_entry.py::TestMigrationRefusal`.

**There is no automated production migration.** A schema change reaches
production only through the manual procedure below.

---

## 4. Migration procedure

### Report first, always

```
python -m malguard.db.migrate_verified --show
```

### On a disposable database

```
export MALGUARD_REQUIRE_DISPOSABLE_DB=1
export MALGUARD_REQUIRE_DISPOSABLE_STORES=1
python -m malguard.db.migrate_verified --upgrade --expect-path /path/to/db
```

### On the production database

Two independent signals are required, so that neither a stray environment
variable nor a muscle-memory `--allow-production` can migrate production by
accident:

```
export MALGUARD_ALLOW_PRODUCTION_DB=1
python -m malguard.db.migrate_verified \
    --upgrade \
    --allow-production \
    --expect-path /srv/data/malguard.db
```

`--expect-path` fails unless the resolved target is byte-for-byte the path you
named. It is the check against pointing `--upgrade` at the wrong file.

The script is never interactive; `--yes` is accepted only so that scripted
invocations do not need to special-case it.

### Current migration head

The Alembic history contains **15 linear revisions**. The current head verified by the GitHub Actions Alembic job on 2026-12-06 is `r14s2s3t4u5v6w7x8y9z0`.

The repository does not contain the live production database: `data/` is excluded from Git. Therefore this document does not assert a current production revision or database digest. A previous M11 verification recorded a production snapshot at `8c1d4f2a9b30` with SHA-256 beginning `06f2f6cc`; that is historical evidence only, not a claim about the database currently deployed. Always inspect the actual target with `python -m malguard.db.migrate_verified --show` before planning an upgrade.

### Revision chain

The verified linear chain is:

```
1ec6034b4791  m7 initial normalized persistence schema
8c1d4f2a9b30  m8 dataset validation state, integrity and manifest binding
f1a7c93be204  m10 risk-finding evidence vocabulary aligned with the risk engine
b2d84c1af307  PE subtype on analysis
d5a1e7c3b9f2  durable security-intelligence evidence
e7f3a9c1d2b4  investigation cases
i9j0k1l2m3n4  IOC observation index
s3m1l4r1t7y0  sample fingerprints
y4r4r1n6g7h8  YARA rule management
m6w4t6c4l6i5s7t8  watchlist and alerting
m7f33d6b7a8c9d0e  analyst feedback
p11a1t2t3r4i5b6u7  attribution persistence
p12r3s4c5a6n7h8u9n0t  retro-hunt, rescan, retention and scheduling
q13o1b2s3e4r5v6a7  analysis observability
r14s2s3t4u5v6w7x8y9z0  evidence-based system outcome  <- head
```

Revision files are tracked source code. The exact predecessor chain is verified by `python -m alembic history`; do not infer the live database revision from filenames or from the historical M11 snapshot.

The revision files live in `malguard/db/migrations/versions/` and **are tracked
in version control**. They are source code, not generated artifacts; a rule that
ignored them was removed in M11 and
`tests/unit/test_migration_tracking.py` now fails if one returns.

### What `alembic check` means

```
python -m alembic check
```

Reports `No new upgrade operations detected` when the ORM metadata and the
migration chain agree. This was run during M11 against a freshly upgraded
disposable database and passed, so the migrations describe the schema the code
expects. A non-empty result means a model changed without a migration being
written, which is the failure that produces a database the code cannot use.

---

## 5. Backup and restore

`migrate_verified --upgrade` takes a backup **before** it writes, using the
SQLite online backup API rather than a file copy. That matters: copying a live
database file under WAL can capture a torn state, while the backup API takes a
consistent snapshot.

The backup is named `<database>.pre-migrate.<UTC timestamp>.db` beside the
database, and its SHA-256 is printed:

```
=== backup ===
  backup  : /srv/data/malguard.db.pre-migrate.20261001T122924Z.db
  sha256  : b7827af65287ae425e70648113cafdd58b8f0c3e087d77b382a8cc2f26ada9ba
  restore : python -m malguard.db.migrate_verified --restore /srv/data/malguard.db.pre-migrate.20261001T122924Z.db
```

Restore:

```
python -m malguard.db.migrate_verified --restore <backup-path>
```

The restored file is verified before it replaces the live one, and the restore is
itself guarded.

Observed behaviour on failure: `upgrade_schema()` and `migrate_verified` restore
the backup rather than leaving a half-migrated database.
`tests/integration/test_migrate_verified.py` covers the WAL, rollback,
idempotency and refusal paths.

**Backups are not version-controlled and not offloaded.** They sit next to the
database. An operator who needs disaster recovery must copy them somewhere else;
nothing in this project does that for you.

---

## 6. Verification recorded by CI on 2026-12-06

| Check | Result |
| --- | --- |
| `alembic history` | 15 revisions, single linear chain; head `r14s2s3t4u5v6w7x8y9z0` |
| Fresh disposable database `alembic upgrade head` | Reached `r14s2s3t4u5v6w7x8y9z0 (head)` |
| `alembic check` on the freshly upgraded disposable database | Passed with no schema drift detected |
| Migration matrix, verified migration/restore paths, stale-schema startup and migration tracking tests | Passed in CI |
| Live production database revision | Not inspected by CI; no claim is made about its current revision or digest |

**Known warning:** during `alembic check`, SQLAlchemy emitted an `SAWarning` that metadata tables `rescan_jobs` and `rescan_schedules` have mutually dependent foreign-key cycles, so those constraints are not considered for table sorting. The check still passed, but this warning must be reviewed before relying on autogenerated DDL or upgrading SQLAlchemy to a version that treats it as an error.

CI ran the migration checks against disposable databases. It did not migrate or inspect the live production database, and no production backup was written by that run.

---

## 7. Related documents

- `docs/deployment/DOCKER_DEPLOYMENT.md` — how the container resolves and holds
  this database
- `docs/deployment/SECURITY_LIMITATIONS.md` — what the isolation flags do not do
- `docs/deployment/ENVIRONMENT_CONFIGURATION.md` — every `MALGUARD_*` variable
- `docs/quality/CI_AND_TESTING.md` — how these checks run automatically
