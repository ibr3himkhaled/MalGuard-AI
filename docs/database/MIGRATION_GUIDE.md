# Migration Guide — JSON history to the SQL store (M7)

**For:** operators moving an existing MalGuard installation from the JSON file
store to the normalized database.
**Scope:** one-time migration of `data/analyses.json` into the database, plus the
first-run schema creation that accompanies it.

The short version: **the JSON file is never modified or deleted.** You copy it,
you import the copy, you verify, and you keep the original until you have
verified the result and taken a real backup.

---

## 1. What changed, in one paragraph

Before M7, analysis history lived in a single JSON file rewritten in full on
every write. M7 replaces that with a transactional schema in SQLite or
PostgreSQL, and `data/analyses.json` is no longer read or written by the
application. A restart loses nothing that was committed; a crash cannot leave a
half-written history file. Existing history is moved across by a separate,
one-shot tool that can be rehearsed, verified, and undone.

---

## 2. Before you start

### 2.1 Requirements

- The application stopped. Not "quiet" — stopped. A running instance writing
  history while you import will produce a count that does not match.
- Python able to import `malguard` (the project's own virtualenv).
- Free disk space for the database plus a copy of the JSON file.
- For PostgreSQL, a reachable database and credentials.

### 2.2 Take a real backup

```bash
# SQLite: the file itself. Copy it while the application is stopped.
cp data/analyses.json /safe/analyses.json.$(date -u +%Y%m%dT%H%M%SZ)
cp data/malguard.db    /safe/malguard.db.$(date -u +%Y%m%dT%H%M%SZ) 2>/dev/null || true

# PostgreSQL
pg_dump "$MALGUARD_DATABASE_URL" -Fc -f /safe/malguard-$(date -u +%Y%m%dT%H%M%SZ).dump
```

Do not rely on a logical dump alone for SQLite; see
`docs/database/RECOVERY_AND_BACKUP.md` §2 for why.

### 2.3 Record the source hash

```bash
sha256sum data/analyses.json
```

Keep this value. `verify` re-derives it, and it is how you prove later that the
file you imported is the file you think it is.

### 2.4 Find out what you are dealing with

```bash
python -m malguard.db.migrate_legacy validate
```

`validate` opens the file, checks it is well-formed, and reports the record
count and the per-status breakdown. **It touches no database and writes
nothing.** It is safe to run as often as you like, and it is the command to run
if you are unsure whether the file is readable at all.

---

## 3. Rehearse on a scratch database first

Do the whole migration against a throwaway database before you do it for real.
This is the step people skip, and it is the step that turns a bad afternoon into
a five-minute check.

```bash
export MALGUARD_DATABASE_URL="sqlite:////tmp/rehearsal.db"
rm -f /tmp/rehearsal.db

python -m malguard.db.migrate_legacy import --dry-run
python -m malguard.db.migrate_legacy import
python -m malguard.db.migrate_legacy verify
python -m malguard.db.migrate_legacy list
```

Walk the output and confirm:

1. `import --dry-run` reports the same record count as `validate`, and **creates
   no rows**. A dry run that writes is a bug; stop and report it.
2. `import` reports the same count again, and names the backup it wrote.
3. The named backup exists and its own hash matches what the tool printed.
4. `verify` reports zero mismatches.
5. `list` shows one import row with the right record count and no
   `rolled back` timestamp.

If the rehearsal is clean, the real run is the same commands with a different
`MALGUARD_DATABASE_URL`.

---

## 4. The real migration

### 4.1 Create the schema

Any command that touches the database creates the schema first, so a separate
`alembic upgrade head` is optional. Doing it explicitly is still useful because
it separates "did the schema apply" from "did the import work":

```bash
alembic upgrade head      # -> Running upgrade  -> 1ec6034b4791
alembic current           # -> 1ec6034b4791 (head)
alembic check             # -> No new upgrade operations detected.
```

`alembic check` only means anything against a database already at head. Against
an empty or unmigrated file it reports `Target database is not up to date`, which
is a fact about the target rather than about model drift.

### 4.2 Dry run

```bash
python -m malguard.db.migrate_legacy import --dry-run
```

Writes nothing. Prints what it would import, including anything it would skip
because the analysis is already present.

### 4.3 Import

```bash
python -m malguard.db.migrate_legacy import
```

What it does, in order:

1. Re-reads and validates the source file, and refuses if it is malformed.
2. Writes a timestamped backup **next to the source** and verifies it
   byte-for-byte before going further. If the backup cannot be verified, the
   import stops.
3. Inserts every record in a single transaction. Either all of it lands or none
   of it does.
4. Records a row in `legacy_imports` with the source path, source hash, counts,
   and **the exact list of ids it wrote**.

The original `data/analyses.json` is left byte-identical.

### 4.4 Verify

```bash
python -m malguard.db.migrate_legacy verify
```

Re-reads the source and compares it against what the database now holds, field
by field, reporting any mismatch by analysis id. Exit code `0` means faithful;
`1` means it found a discrepancy. This is the command to put in a deployment
pipeline.

### 4.5 Start the application

```bash
uvicorn malguard.api.server:app
```

On startup the application ensures the schema is current and then closes out any
analysis left `queued` or `processing` by the previous process, marking them
`failed` with `interrupted = true`. A restart genuinely discards in-flight work
— the worker threads that owned it are gone — and the flag is there so an
operator can tell that apart from a genuine analysis failure.

Check the health endpoint reports the database as healthy, and confirm the
history count matches:

```bash
python -m malguard.db.migrate_legacy list
```

---

## 5. What the importer does with awkward legacy data

The legacy file was written by several versions of the application, so it
contains records that no longer match the current shape. The importer's rule is
that **missing data is recorded as missing, never invented.**

| Situation | What happens |
| --- | --- |
| A record has no ML result | Imported as static-only: no `detection_results` row. It is counted and reported separately. |
| No ML model id | `model_id` is `NULL` in `model_metadata`, never a placeholder string. |
| No feature schema id | `schema_id` is `NULL`. It means "provenance unknown", which is different from "matched". |
| A risk level the current code does not recognise | Normalised to `inconclusive` and noted, so nothing is silently reclassified. |
| An already-present analysis | Skipped, counted in `skipped_count`, not duplicated. |
| Malformed record | The import fails. It does not skip-and-continue. |
| A file that is not a JSON object of records | Refused. |

A record with no ML result is a normal outcome, not an error: the file predates
the ML pipeline. Re-running the import is always safe — it skips what is already
there.

---

## 6. Undoing the migration

```bash
python -m malguard.db.migrate_legacy list                  # what was imported
python -m malguard.db.migrate_legacy rollback --source data/analyses.json
python -m malguard.db.migrate_legacy rollback --source data/analyses.json --yes
```

Without `--yes` the command describes exactly what it is about to do and exits
`2` without touching anything.

Rollback deletes **only the ids recorded in that import's `imported_ids`**. A row
created by normal operation after the import is not touched, because rollback
works from the recorded id list, not from a time window. The JSON file is not
touched either. The `legacy_imports` row survives with `rolled_back_at` set, so
you can always tell a rolled-back import from one that never happened.

To start over, roll back and re-import; the source is still there.

---

## 7. Command reference

| Command | What it does | Touches the DB |
| --- | --- | --- |
| `validate` | Parse and describe the source file | No |
| `import --dry-run` | Report what an import would do | Schema only |
| `import` | Back up, then import in one transaction | Yes |
| `verify` | Compare the database against the source | Yes |
| `list` | Show the import ledger | Yes |
| `rollback` | Delete exactly the rows an import wrote | Yes |

`--source PATH` overrides the source file; the default is
`<data_dir>/analyses.json`. `rollback --yes` skips the confirmation prompt.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success, or nothing to do |
| `1` | The source and the database disagree (`verify`), or an unexpected error |
| `2` | Refused: no such file, nothing imported, already rolled back, or a missing `--yes` |

A non-zero exit is always accompanied by a message on stderr explaining what to
do next.

---

## 8. Verification checklist

Do not delete `data/analyses.json` until every line holds.

- [ ] `validate` reports a record count
- [ ] `import --dry-run` reports the same count and writes nothing
- [ ] `import` reports `imported N of N`, with `N - already present` in `skipped_count`
- [ ] The backup named in the import output exists and its hash matches
- [ ] `verify` reports zero mismatches, exit `0`
- [ ] `list` shows one row, no `rolled back` timestamp
- [ ] `sha256sum data/analyses.json` is unchanged from §2.3
- [ ] The application starts, health reports the database OK
- [ ] The history page shows the same number of analyses as `validate` reported
- [ ] A new upload appears in history and survives a restart
- [ ] You have a verified backup of the **database**, not only of the JSON file

The JSON file may be archived once all of the above hold. It is not deleted by
any command in this guide.

---

## 9. Troubleshooting

**`Target database is not up to date` from `alembic check`**
`alembic check` needs a database already at head. Run `alembic upgrade head`
first, or point it at a scratch database and upgrade that.

**`database exists but does not look like this application`**
A populated database has no `alembic_version` row. M7 refuses rather than
stamping it, because stamping a schema nobody verified produces a migration that
believes it has already run. Inspect the file, and either point at the right
database or start with a new one. Details in
`docs/database/RECOVERY_AND_BACKUP.md` §4.

**`database file is locked` on Windows**
A previous process still holds the file. Stop every `uvicorn` and worker process,
then retry. This is the same class of problem the shutdown ordering in
`malguard/api/server.py` fixes at runtime: connections are released on the way
out so the file is not left held.

**`schema is behind the application`**
The database is at an older revision. `alembic upgrade head`, or start the
application once and let `bootstrap_database()` do it.

**Import says "already present" for everything**
The history is already in this database. That is a successful no-op, not a
failure. Use `verify` to confirm fidelity, or `list` to see the ledger.

**`verify` reports a mismatch**
Do not re-import to "fix" it; the import is idempotent and will skip everything,
leaving the mismatch in place. Find out what changed — a row edited directly, a
restore from an older backup, a schema that was stamped rather than migrated —
and repair the row or restore the backup. This is precisely the situation
`verify` exists to make loud.
