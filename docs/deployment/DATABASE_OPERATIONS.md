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

If the URL is not a SQLite file URL the resolution fails loudly. PostgreSQL is
not supported: the application is SQLite-only, and no PostgreSQL driver is
imported anywhere in the request path.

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
(`malguard/api/server.py`). It has three outcomes:

| State of the database file | What happens |
| --- | --- |
| **Empty / absent** | The schema is **created** from the ORM metadata and **stamped at head** (`f1a7c93be204`). Returned as `"created"`. |
| **Populated, stamped, at head** | Nothing. Returned as `None`. |
| **Populated, stamped, behind head, `migrate_on_startup=false`** | **Nothing is applied.** The service starts deliberately serving the old schema, logs a warning, and reports `schema_current: false` on the health endpoint. Returned as `"<current>-><head> (not applied)"`. |
| **Populated, stamped, behind head, `migrate_on_startup=true`** | Runs `alembic upgrade head`. |
| **Populated, no `alembic_version` row** | Refuses to start (`SchemaTooOld`). It will not stamp a populated database, because stamping would mark a schema as current that may not be. |

So "the container does not migrate on startup" is accurate for any database that
already holds data. It is **not** accurate for an empty volume, and it is not
meant to be: creating a fresh database at head is what makes a new deployment
work at all. A first container start against an empty volume legitimately ends
at `f1a7c93be204` without any migration having been *applied* to existing data.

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

### Current revision state

| Database | Revision |
| --- | --- |
| Production (`data/malguard.db`) | `8c1d4f2a9b30` |
| Target (head) | `f1a7c93be204` |

Production is **intentionally behind head**. That is the expected state, not
drift to be corrected casually.

### Revision chain

```
1ec6034b4791  m7 initial normalized persistence schema
8c1d4f2a9b30  m8 dataset validation state, integrity and manifest binding   <- production
f1a7c93be204  m10 risk-finding evidence vocabulary aligned with the risk engine  <- head
```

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

## 6. Verification performed in M11

| Check | Result |
| --- | --- |
| `alembic history` | Three revisions, single linear chain |
| Fresh database `alembic upgrade head` | Reaches `f1a7c93be204 (head)` |
| `alembic check` on the fresh database | `No new upgrade operations detected` |
| Populated copy (at `8c1d4f2a9b30`) `--upgrade` | Backup taken, migrated to `f1a7c93be204` |
| Production database after all of the above | Unchanged: still `8c1d4f2a9b30`, SHA-256 `06f2f6cc…64949` |

The populated-database test was run against a **copy**. The production database
was not migrated, and no `pre-migrate` backup was written into `data/`.

---

## 7. Related documents

- `docs/deployment/DOCKER_DEPLOYMENT.md` — how the container resolves and holds
  this database
- `docs/deployment/SECURITY_LIMITATIONS.md` — what the isolation flags do not do
- `docs/deployment/ENVIRONMENT_CONFIGURATION.md` — every `MALGUARD_*` variable
- `docs/quality/CI_AND_TESTING.md` — how these checks run automatically
