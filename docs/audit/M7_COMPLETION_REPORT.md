# M7 - Persistence Decision: Completion Report

**Milestone:** M7 (Persistence Decision)
**Gate:** G7
**Date:** 2026-09-26
**Decision taken:** option (a) — **commit to SQL**. The JSON file store is gone
from normal execution; `malguard/db/**` is live and migrated, not deleted.

---

## 1. Verdict

**G7 PASS (2/2).**

| Criterion | Result |
| --- | --- |
| Exactly one persistence path exists and is tested | **PASS** — one SQL path; the JSON path survives only inside the one-shot importer, and a test asserts `analysis_store` cannot reach it |
| `docker-compose.yml` contains no unused service | **PASS, after a fix** — the `redis` service was unused and has been removed; see §5 |

Evidence: 667 tests pass, 76 % coverage, the M5 security suite (238) and the M4
isolation + security set (241) stay green, M7-scope lint and types are clean,
`alembic check` reports no drift, and the production legacy file is
byte-identical after the full suite.

---

## 2. What was actually wrong

The audit's H6/D3 finding was that two persistence systems existed and neither
was real:

- `data/analyses.json` was the **only** store in use. The entire `malguard/db/`
  tree, `alembic.ini`, and the migrations directory were **dead code** — 15 models
  and a migration chain that nothing executed.
- The JSON store rewrote the whole file on every write. A crash mid-write lost
  accepted-but-unfinished work, and two writers could interleave.
- Nothing was durable across a restart that was not also in that one file, so
  queue state, ownership, and verdict all had to be reconstructed from a
  JSON blob on every request.
- `analyses.json` was not a schema. It was a list of dicts whose keys varied by
  which version of the application wrote them.
- Features could not be persisted at all (M19), and there was no retention
  policy of any kind (M22).

---

## 3. What was built

### 3.1 One persistence path

`analysis_store` keeps its entire public surface — `create`, `set_status`,
`save`, `get`, `get_status`, `list`, `list_results`, `list_all`, `count`,
`pending_count` — and still returns `AnalysisResult`. The routes, the dashboard
and the M4 executor were not rewritten. What changed is underneath: a dict
became a transactional schema.

The production source no longer appears in normal execution. A test walks the
AST of `analysis_store` and fails if a JSON import ever reappears.

### 3.2 A durable row from the moment work is accepted

The JSON store held everything in memory, so a crash lost accepted jobs. Now a
row exists at `queued` and moves forward.

### 3.3 Transitions are validated *and* conditional

`set_status` refuses an illegal transition, and implements legal ones as
`UPDATE … WHERE status = <expected>`. The `rowcount` decides the winner, so two
workers cannot both claim the same terminal transition — the loser is told the
state moved under it rather than silently overwriting it.

### 3.4 Three decisions the schema makes explicit

Each of these was a place where the JSON store had to guess, and where guessing
is how the system ends up lying:

| Column | What it records |
| --- | --- |
| `is_malicious` nullable | A failed or inconclusive analysis has **no** boolean. `NULL` stops `WHERE is_malicious = 0` from counting failures as clean. |
| `risk_assessments.scored` | An unscored analysis has `score = NULL`, not `0.0`. M6 established that averaging a crashed file's `0.0` into a fleet risk average is exactly the dishonesty to avoid. |
| `analyses.interrupted` | A crash is not a failure. The flag is the only way to tell them apart after the fact. |

### 3.5 Ownership is a column

`owner_id` with `ON DELETE SET NULL`, plus `owner_username` mirrored onto the
row so history outlives an account. Ownership is now a query, not a convention
that depends on a dict key being present.

### 3.6 `original_file_name` and content de-duplication

`file_samples` is unique on SHA-256, so two uploads of the same bytes share one
row — but each analysis keeps the name its uploader actually typed. Without
that column the second upload of a renamed file would report the first file's
name.

### 3.7 The M3 schema contract, stored rather than merely enforced

`detection_results` keeps **both** `feature_schema_id` (what the model expects)
and `schema_id` (what the extractor produced). A disagreement stays queryable
after the fact instead of only refusing at runtime. A legacy record that
predates schema tracking gets `schema_id = NULL` — *missing provenance*, which is
deliberately not the same as *matching provenance*, and is not filled with a
placeholder.

### 3.8 One-shot legacy migration, with a ledger

`malguard/db/legacy_migration.py` plus the `malguard.db.migrate_legacy` CLI:
`validate`, `import [--dry-run]`, `verify`, `list`, `rollback`.

- The source file is **never** modified, renamed, or deleted.
- A timestamped backup is written and **verified** before the import proceeds.
- The whole import is one transaction.
- `legacy_imports` records the source path, its SHA-256, the counts, and **the
  exact ids written**.
- Rollback deletes those ids and nothing else, so a row created by normal
  operation after the import survives. The ledger row is kept with
  `rolled_back_at` set, so "rolled back" is distinguishable from "never
  imported".
- Missing data is recorded as missing. No placeholder ids, no `continue` past a
  malformed record.

### 3.9 Refusing rather than stamping

A populated database with no `alembic_version` row raises `SchemaTooOld` instead
of being stamped. Stamping it would record a revision that never fully ran, and
every later `upgrade` would skip past whatever is actually missing.

### 3.10 Optional feature storage (M19), off by default

Three tables (`feature_schemas`, `feature_vectors`,
`shap_background_datasets`) and 36 tests. Vectors are addressed by a digest of
the schema's **ordered** names, stored as a name→value mapping, verified on read,
and bounded by age and count. A digest or ordering mismatch is refused, never
coerced. A background dataset requires a validated status and a written
selection rationale, and is never usable for explanations automatically — the
storage of production vectors is not a licence to explain against them.

### 3.11 A database check in health

`/api/v1/health` now reports the database, distinguishing "reachable" from
"schema is current", so a stale schema degrades visibly instead of failing at
the first query. The database sub-check carries no DSN and no filesystem path.

---

## 4. Verification

### 4.1 Automated

```
667 passed, 907 warnings in 137.39s      # -p no:randomly
667 passed, 907 warnings in 137.09s      # default (randomised) order
```

| Suite | Result |
| --- | --- |
| M7 integration (`test_m7_persistence.py`) | 52 passed |
| M7 features (`test_db/test_features.py`) | 36 passed |
| M7 + features | 88 passed |
| M5 security (`tests/integration/security`) | 238 passed |
| M4 isolation + security | 241 passed |
| Total coverage | **76 %** |

M7-scope coverage: `features.py` 96 %, `bootstrap.py` 92 %, `legacy_migration.py`
90 %, `migrate_legacy.py` 86 %, `analysis_store.py` 85 %, `executor.py` 93 %,
`routes/health.py` 84 %.

The 907 warnings are pre-existing (mostly `datetime.utcnow` deprecations in
untouched modules), not new from M7.

### 4.2 Lint and types

```
ruff check    -> All checks passed!   (18 M7-scope files)
ruff format   -> 18 files already formatted
mypy          -> Success: no issues found in 7 source files
```

`mypy` was not installed in the project virtualenv despite being a declared dev
dependency; it was installed and the M7 modules are clean under it. 15 genuine
typing errors were found and fixed rather than suppressed — see §5.

### 4.3 Schema

```
alembic current  -> 1ec6034b4791 (head)
alembic check    -> No new upgrade operations detected.
16 application tables + alembic_version
```

Validated against a scratch database that was upgraded first — `alembic check`
against an absent or unmigrated file reports `Target database is not up to date`,
which is a statement about the target, not about drift.

### 4.4 Migration, end to end, against a copy of production data

| Step | Result |
| --- | --- |
| `validate` | 152 records, no database touched |
| `import --dry-run` | 152 records, **0 rows written** |
| `import` | 152 imported, 140 ML-backed, 12 static-only, 0 already present |
| backup | written and hash-verified |
| `verify` | 152 matched, 0 mismatches, exit 0 |
| `import` again | 0 imported, 152 already present — idempotent |
| `rollback --yes` | exactly 152 deleted, source byte-identical |
| `import` again | 152 restored |

### 4.5 Production state, after the full suite

| Check | Result |
| --- | --- |
| `data/analyses.json` SHA-256 | `74DBD43…01EA` — **unchanged** |
| `data/analyses.json` size | 285782 — unchanged |
| `data/malguard.db` | **does not exist** — tests never touch production |
| `uploads/` | empty |

---

## 5. Defects found and fixed during M7

Not everything below was in the original scope. Each was found by a test or a
verification step, and each is now covered.

**A detached-instance crash waiting to happen.** `get_feature_vector()` and
`list_feature_vectors()` returned vectors whose `schema` relationship was not
eager-loaded, so reading it raised `DetachedInstanceError`. Found by the
feature round-trip test; fixed with `selectinload`.

**Shutdown ordering left the database file locked.** Connections were released
while analyses were still running, so a worker could re-acquire one after the
pool was disposed. On Windows this left a held handle on `malguard.db` and its
WAL companions, and produced an intermittent teardown failure. Fixed by adding
`AnalysisExecutor.wait_idle(timeout=30)` and ordering shutdown as wait → stop
pool → drain database.

**A test asserted a score the model cannot produce.** An atomicity test used
`RiskResult(score=500, level="critical")`; unknown levels are normalised, so the
test was asserting against a value that could never be stored.

**Legacy tests reimplemented the importer.** Three M6 tests hand-rolled
deserialisation to build history. They now go through `import_legacy_history`, so
they test the real path instead of a copy of it.

**A test leaked a connection that broke its own teardown.** The
`test_the_expected_tables_exist` inspector opened a *second* engine and never
closed it, which locked the per-test database and made the fixture's cleanup
fail with `WinError 32`. It now inspects through the session's own engine.

**A test could not create the corruption it was testing for.** The
`verify`-detects-mismatch test tried to move a completed analysis back to
`queued`, which the store correctly refuses. The corruption is now injected with
a direct `UPDATE` — the store is right, and the test has to be able to produce
the bad state it is checking for.

**The CLI answered "success" when it should have refused.** `rollback --source
x.json` returned exit 0 in an empty database, which reads as "that file was
rolled back" when the truth is "that file was never imported here". It now
distinguishes *no such file*, *never imported* (listing what is there), and
*already rolled back* — each exit 2 with its own message.

**15 typing errors in M7 code**, found by actually installing `mypy`:
`Result.rowcount` (a `Result` has no `rowcount`; a `CursorResult` does, and a
`cast` with a comment is the honest fix), a method named `list` shadowing the
`list` builtin in its own class annotations (fixed with `Sequence`, which states
the real contract), a `started_at` that is `NOT NULL` being read as optional, a
`severity` string reaching a `Severity` enum, and `settings.data_dir` (a `str`)
passed where a `Path` was declared.

**G7's second criterion was not met, and the check was nearly skipped.** Verifying
"no unused service" properly meant grepping for actual use rather than assuming
M7's wiring had made PostgreSQL legitimate. It had — but `redis` was still an
unused service, backed by an unused `redis_url` setting, an unused `redis`
dependency, and a `MALGUARD_REDIS_URL` line in `.env` and `.env.example` whose own
comment admitted it was "declared, not used". Removed: the compose service and its
`depends_on` entry, the setting, the dependency, and both env lines. `api` and
`db` remain, and `db` is now genuinely wired.

**A dependency that should not have existed.** The obvious fix for the `severity`
error was to import the coercion from `legacy_migration` — which would have
coupled the live store to the one-shot migrator, undoing the separation M7
exists to establish. A local `_severity_from` follows the existing `_KNOWN_LEVELS`
pattern instead.

### Refuted suspicions

- **"Rollback over-deletes."** A failing test suggested rollback removed rows it
  had not imported. It had not: the test used `count()`, which is the count of
  *terminal* analyses, where it was reading a total. Raw SQL confirmed the row
  created after the import survived. The test was wrong, and `count_all()` is
  now used where a total is meant.
- **"The migration is missing tables."** `alembic check` failed — but because it
  had been pointed at a production path where no database existed, and it created
  a 12 KB empty file doing it. The 12 KB file was deleted and the check re-run
  against an upgraded scratch database. No drift.
- **"Feature retention is off by default."** The doc draft said so; the code
  defaults to 90 days and 10 000 vectors. The code was right and the
  documentation was corrected.

---

## 6. Limitations and deliberate deferrals

- **`SEC-20` (quarantine) remains open**, as at M5 and M6. `QuarantineManager` is
  intact and `file_samples.quarantined` now has somewhere to record the answer,
  but the trigger policy is undecided, and every plausible trigger silently
  changes which files get analysed.
- **The M7 migration file reports 7 % coverage.** It is executed by Alembic
  through its own import machinery rather than as an importable module, so
  coverage cannot see it. The schema it produces *is* verified — 52 integration
  tests run against it.
- **Report generation still writes files; `report_records` is an index.** M7
  records what was generated and where so retrieval need not scan a directory.
  It is not a backup of the report content.
- **Dataset and benchmark tables are schema, not data.** `dataset_versions` and
  `benchmark_results` exist and are empty. Filling them honestly is M8 and M9;
  M7 did not invent rows to make them look populated.
- **SQLite DDL is not transactional.** A migration interrupted mid-flight can
  leave a partial schema. Documented in `docs/database/RECOVERY_AND_BACKUP.md`
  §4 with the recovery procedure, and the reason `SchemaTooOld` refuses rather
  than stamps. It is not fixable at this layer.
- **One writer, one database file.** Concurrent access works, but the SQLite
  write path is serialised. A deployment that needs concurrent writers wants
  PostgreSQL, which is a supported target.
- **`analysis_store` is a process-wide singleton** whose construction performs no
  I/O, so it is safe to import in a worker subprocess or in Alembic's `env.py`.
- **Nothing now prevents an unused service reappearing in `docker-compose.yml`.**
  G7's second criterion was verified by hand and then satisfied by deleting
  `redis`; there is no test asserting that every declared service is referenced.
  Wiring that check into CI belongs to M11, which owns the deployment gates.
- **`celery`, `aiofiles` and `python-magic` are still declared and unused**
  (audit M28). `redis` was removed only because G7's gate names compose services
  specifically; the remaining three are dependency hygiene and stay with M11.

---

## 7. Reproducing this

```bash
# Full suite
python -m pytest -q -p no:randomly
python -m pytest -q

# M7 focused
python -m pytest tests/integration/test_m7_persistence.py tests/unit/test_db/test_features.py -q

# M5 security must stay green
python -m pytest tests/integration/security -q

# Coverage
python -m pytest -q --cov=malguard --cov-report=term

# Lint and types
python -m ruff check malguard tests
python -m ruff format --check malguard tests
python -m mypy malguard/db malguard/api/analysis_store.py malguard/api/routes/health.py

# Schema, against a scratch database (never the production path)
export MALGUARD_DATABASE_URL="sqlite:////tmp/rehearsal.db"
python -m alembic upgrade head
python -m alembic check
python -m alembic current

# Migration rehearsal, end to end
python -m malguard.db.migrate_legacy validate
python -m malguard.db.migrate_legacy import --dry-run
python -m malguard.db.migrate_legacy import
python -m malguard.db.migrate_legacy verify
python -m malguard.db.migrate_legacy list

# Production state
sha256sum data/analyses.json     # 74DBD433EB08F341F8E1D951D978715F400143FCFCF633DED1DB34D38D4401EA
ls data/malguard.db             # must not exist
ls uploads/                     # must be empty
```

---

## 8. Files added or changed

**Added**

| File | Purpose |
| --- | --- |
| `malguard/db/legacy_migration.py` | Validate / import / verify / rollback |
| `malguard/db/migrate_legacy.py` | The operator CLI |
| `malguard/db/features.py` | Optional feature-vector storage |
| `malguard/db/migrations/env.py` | Alembic environment, settings-driven |
| `malguard/db/migrations/versions/20260926_1301-1ec6034b4791_…py` | Initial M7 schema |
| `tests/integration/test_m7_persistence.py` | 52 tests |
| `tests/unit/test_db/test_features.py` | 36 tests |
| `docs/database/SCHEMA.md` | Schema reference, read back from a live database |
| `docs/database/MIGRATION_GUIDE.md` | Operator migration guide |
| `docs/database/RECOVERY_AND_BACKUP.md` | Backup and recovery |
| `docs/ml/FEATURE_STORAGE.md` | Feature storage contract |

**Changed**

`malguard/api/analysis_store.py` (JSON → SQL, same API), `malguard/db/base.py`,
`malguard/db/session.py`, `malguard/db/models/*` (15 models, `original_file_name`
added), `malguard/db/bootstrap.py`, `malguard/api/routes/health.py`,
`malguard/execution/executor.py` (`wait_idle`), `malguard/api/server.py` (startup
and ordered shutdown), `alembic.ini`, `config/settings.py` (dropped the unused
`redis_url`), `pyproject.toml` (dropped the unused `redis` dependency),
`docker-compose.yml` (removed the unused `redis` service), `.env` and
`.env.example` (removed `MALGUARD_REDIS_URL`), `tests/conftest.py`
(per-test database isolation), and the M1–M6 tests that reached into the JSON
store.

---

## 9. Recommendation

**Accept M7 and proceed to M8.**

The central question of M7 was whether to commit to SQL or delete the database
layer. Committing was the right call, and the reason is not that the schema is
nice: it is that the honest answers M2 and M6 established — `inconclusive`
instead of a fabricated score, `NULL` instead of `0.0`, "never imported"
instead of a silent success — were all *unrepresentable* in a list of dicts.
They are now columns.

What M7 does not do is make the system production-ready. Two release blockers
from the audit are untouched here, and the report should not be read as saying
otherwise: **`SEC-20` quarantine is undecided**, and **M8's dataset recovery is
where the 96 % accuracy claim on the about page either becomes supportable or
gets removed.**

For the migration itself, the one instruction that matters: **do not delete
`data/analyses.json` until `verify` has reported zero mismatches against a
restored copy of the database.** It is the only copy of the pre-M7 history, and
no command in the tool will delete it for you.
