# Recovery and Backup — MalGuard AI

**For:** operators who need to back up, restore, or recover a MalGuard
installation.
**Read this before your first migration.** The failure modes here are mostly
subtle ones: a backup that is not a backup, a stamp that hides damage, and a
lock that looks like corruption.

---

## 1. What there is to protect

| Asset | What it is | How it is lost |
| --- | --- | --- |
| `data/malguard.db` | The analysis database (SQLite) | Deletion, a failed migration, disk failure |
| `data/analyses.json` | The pre-M7 legacy history | Only if you delete it. M7 never writes it. |
| `uploads/` | Uploaded samples, until retention removes them | A retention sweep, or deletion |
| `reports/` | Generated reports, unless `report_records` is the only index | A directory clear |
| `models/` | Trained model artifacts | Overwritten training runs |
| `.env` | Secrets | Carelessness |
| PostgreSQL data dir, if configured | The same data, server-side | Same as any database |

M7 adds no new *kind* of data. It makes the existing history durable and
queryable, which changes how you back it up: instead of copying one JSON file
you now have a real database, and database backups have their own rules.

---

## 2. Backing up

### 2.1 SQLite

**Stop the application first, and copy the file.** This is the whole rule.

```bash
# Stop every uvicorn and worker process, then:
cp data/malguard.db /safe/malguard-$(date -u +%Y%m%dT%H%M%SZ).db
sha256sum /safe/malguard-*.db
```

Why stopping matters: SQLite in WAL mode (`data/malguard.db-wal`,
`data/malguard.db-shm`) can commit a transaction into the `-wal` file without
writing it into the main database. Copying only `malguard.db` while the
application runs can capture a database that is missing its most recent
committed transactions — a backup that is silently stale, which is worse than no
backup because it looks fine.

If you cannot stop the application, use SQLite's own backup API, which is safe
against a live writer:

```bash
sqlite3 data/malguard.db ".backup '/safe/malguard-live.db'"
```

A plain `cp` of a live SQLite file in WAL mode is not equivalent to this.

On Windows, a file that "cannot be accessed because it is being used by another
process" means a process still holds it. Find the holder rather than forcing the
delete. M7's shutdown path releases pooled connections on the way out
(`drain_database()`) specifically so the file is not left held after a normal
shutdown.

### 2.2 PostgreSQL

```bash
pg_dump "$MALGUARD_DATABASE_URL" -Fc -f /safe/malguard-$(date -u +%Y%m%dT%H%M%SZ).dump
pg_dumpall --globals > /safe/pg-globals.sql
```

`-Fc` is the custom format: compressed, and restorable with `pg_restore`. A
plain-text dump is restorable too, but slower and larger. Keep the globals —
without the role definitions a restore has no owner to map onto.

### 2.3 What actually matters

A backup you have never restored is a hypothesis. Once per quarter, or after any
schema change:

```bash
# SQLite
cp /safe/malguard-latest.db /tmp/restore-test.db
export MALGUARD_DATABASE_URL="sqlite:////tmp/restore-test.db"
alembic current              # -> 1ec6034b4791 (head)
python -m malguard.db.migrate_legacy list

# PostgreSQL
createdb malguard_restore_test
pg_restore -d malguard_restore_test /safe/malguard-latest.dump
```

---

## 3. Restoring

### 3.1 SQLite

```bash
# Application stopped.
cp data/malguard.db /safe/malguard.before-restore.db    # keep the current state
cp /safe/malguard-latest.db data/malguard.db
rm -f data/malguard.db-wal data/malguard.db-shm         # stale sidecars confuse SQLite
```

The `-wal` and `-shm` files must go with the swap. A leftover `-wal` from the
database you just replaced will be applied on top of the restored one.

Then confirm before starting the application:

```bash
export MALGUARD_DATABASE_URL="sqlite:///data/malguard.db"
alembic current          # -> 1ec6034b4791 (head)
alembic check            # -> No new upgrade operations detected.
python -m malguard.db.migrate_legacy list
```

### 3.2 Restoring a pre-M7 installation

If you are going back to the JSON file store, the file is still exactly where it
was — M7 never wrote to it. Stop the application, put the file back, and deploy
the pre-M7 version. The database can stay on disk; the old code does not read it.

### 3.3 Restoring the legacy history into a fresh database

```bash
export MALGUARD_DATABASE_URL="sqlite:///data/malguard.db"
alembic upgrade head
python -m malguard.db.migrate_legacy import
python -m malguard.db.migrate_legacy verify
```

---

## 4. Recovery from a failed or interrupted migration

SQLite cannot roll back DDL. Alembic says so on every run —
`Will assume non-transactional DDL` — and it means a migration interrupted
partway can leave a half-created schema that the version table does not fully
describe.

### 4.1 The three states you will actually meet

**A. The database does not exist.**
Nothing to recover. `alembic upgrade head` creates it.

**B. The database exists and `alembic current` shows a revision.**
The migration completed. If `alembic check` reports drift, the models have moved
past the migrations and you need a new migration, not a restore.

**C. The database exists, is populated, and has no `alembic_version`.**
This is the dangerous one. It means either a foreign database was pointed at, or
a migration was interrupted before stamping.

M7 **refuses** to stamp state C and raises `SchemaTooOld`. That refusal is
deliberate: writing a fresh revision row onto a database full of unrecognised
tables produces a migration that believes it has already run, and every later
`upgrade` will skip straight past whatever is actually missing.

What to do instead:

```bash
# 1. Find out what is really there.
export MALGUARD_DATABASE_URL="sqlite:///data/malguard.db"
alembic current                                  # no revision / "Target database is not up to date"
sqlite3 data/malguard.db ".tables"              # or: psql -c '\dt'
sqlite3 data/malguard.db "SELECT count(*) FROM analyses;"

# 2a. It is an empty or pre-M7 database  ->  the file is not wanted.
#     Move it aside and let the application create a fresh one.
mv data/malguard.db /safe/malguard.orphan-$(date -u +%Y%m%dT%H%M%SZ).db
alembic upgrade head

# 2b. It holds real history              ->  restore the pre-migration copy
#     from §2.1 and re-run the migration.
cp /safe/malguard.before-migration.db data/malguard.db
alembic upgrade head
```

**Never** resolve state C with `alembic stamp head`. That is how you turn a
recoverable situation into a schema that looks migrated and is not.

### 4.2 A migration that failed partway

Do not re-run it blindly. First establish what exists:

```bash
alembic current
alembic history
alembic check          # against a database already at head
# then compare the actual table list against docs/database/SCHEMA.md
```

Then choose: restore the pre-migration copy (safest, always available if you
followed §2.1) or complete the remaining steps by hand and record what you did
in `notes` on the relevant `legacy_imports` row. Whichever you choose, write
down why — an undocumented hand-repaired schema is the thing that fails
silently six months later.

---

## 5. Crash recovery at runtime

### 5.1 Analyses left in flight

On startup, `recover_interrupted()` closes out every analysis still `queued` or
`processing`:

- status → `failed`
- verdict → `failed` (never `benign`)
- `is_malicious` → `NULL`
- `interrupted` → `true`
- `error` → a specific "interrupted" message
- `completed_at` → the recovery time

It runs once per startup and is idempotent: a second pass finds nothing to do.
The `interrupted` flag is what lets you distinguish "the process died" from "the
analysis failed", which a status alone cannot.

A restart really does discard in-flight work — the relay threads and worker
processes that owned those jobs died with the previous process. That is why the
state is recorded honestly as `failed` rather than left reading `processing`
forever.

### 5.2 Shutdown ordering

M7 fixed an ordering bug here. On shutdown the server now:

1. Waits for running analyses to finish, bounded by a 30 s timeout
   (`AnalysisExecutor.wait_idle`).
2. Stops the worker pool.
3. Drains and releases database connections (`drain_database()`).

Doing it in that order is what keeps Windows from leaving a held handle on
`malguard.db` and its WAL companions, which previously made the file impossible
to remove or replace and produced an intermittent teardown failure in the test
suite.

### 5.3 A row is stuck in a terminal state you cannot change

Terminal states are final by design: `completed`, `failed`, and the
inconclusive/unknown verdicts cannot be moved, and `set_status` refuses an
illegal transition. This is what stops two workers from both claiming the same
terminal transition.

If a row genuinely needs correcting, do it with an explicit SQL `UPDATE` and
record what you did. There is deliberately no supported API for rewriting
history, and that is the correct amount of ceremony for a field that determines
whether a file was called malicious.

---

## 6. Retention and what recovery will not bring back

- **Uploads.** A retention sweep deletes samples. Analyses referencing a deleted
  sample cascade away with it. Recovering an analysis does not recover a file
  you deleted; `upload_path` is `NULL` once it is gone.
- **Reports.** `report_records` indexes what was generated; it is not a backup
  of the report files themselves. Back up `reports/`, or regenerate — the
  analysis row is what you need to regenerate from.
- **Feature vectors.** Bounded by count and age. A pruned vector is gone; the
  analysis and its detection result remain.
- **Audit events.** Not pruned by M7.

Anything with a `NOT NULL` column and no default cannot be reconstructed from
what is left. That is the intended design: `started_at` is required, and a
fabricated timestamp is worse than a refused write.

---

## 7. Verifying a recovery

Work through this before declaring the incident closed.

```bash
# 1. The database is at head and the models match it.
alembic current
alembic check                      # -> No new upgrade operations detected.

# 2. The import ledger is coherent.
python -m malguard.db.migrate_legacy list

# 3. If legacy history was involved, it is still faithful.
python -m malguard.db.migrate_legacy verify      # -> 0 mismatches, exit 0

# 4. The source file was not touched.
sha256sum data/analyses.json       # compare with the value recorded at migration

# 5. The application comes up and says so.
uvicorn malguard.api.server:app
curl -s localhost:8000/api/v1/health | python -m json.tool
#  -> checks.database.status == "ok", and no DSN or filesystem path in the payload

# 6. History count is what you expect, and nothing is stuck.
python -c "from malguard.api.analysis_store import analysis_store as s; \
print('completed:', s.count(), 'pending:', s.pending_count())"
```

Pending should be `0` shortly after a clean start. A non-zero value means work
was still in flight when the process died; those rows will now read `failed`
with `interrupted = true`.

---

## 8. A note on what "recovered" means

Recovery restores *state*. It does not restore the analysis that was in flight
when the process died — that work is gone, and the database says so rather than
pretending otherwise. If that distinction matters for your incident timeline,
`interrupted = true` and the `error` string are the evidence.

Do not paper over it. A history that claims a file was analysed when it was not
is worse than one that admits the analysis was lost, and M7's verdict contract
exists for exactly that reason.
