# Incident report -- production database written by a seed script

- **Date:** 2026-09-29
- **Severity:** high -- production data was modified; no data was lost
- **Status:** contained and evidence-preserved; recovery proposed but not applied
- **Affected artifact:** `data/malguard.db`
- **Recoverable:** yes, semantically. Byte-identical restoration is impossible.

## Summary

While setting up a disposable environment for M10.1 verification, an agent set
`MALGUARD_DATA_DIR` to a temporary directory and ran `alembic upgrade head`
followed by a seed script, expecting both to operate on the temporary
directory. Both operated on the production database instead.

`MALGUARD_DATA_DIR` was set correctly and was read correctly. It was ignored,
silently, by every component that opens a database connection. Nothing printed
the target file, so the run looked like it had done what it was asked to do.

The production database was migrated one revision forward and populated with 61
analyses, 60 file samples, 60 risk assessments, 414 risk findings, 54 detection
results and 2 users, all synthetic browser-verification fixtures.

## Timeline

| Time (UTC) | Event |
|------------|-------|
| ~10:10 | `alembic upgrade head` runs with `MALGUARD_DATA_DIR` set to a temp directory. Writes to production. Revision `8c1d4f2a9b30` -> `f1a7c93be204`. |
| ~10:11 | First seed attempt. Uses the unused `EVIDENCE_FEATURE_CONTRIBUTION` value, is rejected by `ck_risk_findings_evidence_is_known`, and aborts -- **after** `analysis_store.create` committed one `queued` analysis. |
| ~10:12 | Second seed attempt, 60 analyses, succeeds. |
| 10:15:04 | Process survey: no application, worker or scheduled-task process running. |
| 10:15:13 | Live database state captured. |
| 10:15:24 | Backup taken with SQLite's Online Backup API, from a read-only connection, to a path outside `data/`. |
| -- | No further writes to production. |

## Root cause

Three defects compounded. The second is the one that did the damage.

**1. `--x` the actual cause: a silent preference.** `Settings.sqlalchemy_url`
preferred `database_url` over `data_dir`:

```python
if self.database_url:
    return self.database_url
if self.data_dir:
    return f"sqlite:///{self.data_dir / 'malguard.db'}"
```

**2. `.env` pinned the URL to production.** The repository shipped
`MALGUARD_DATABASE_URL=sqlite:///./data/malguard.db`. That outranked any data
directory, so `MALGUARD_DATA_DIR` was read, validated, displayed -- and ignored
by the code that mattered. The environment *said* the database had moved. The
code *used* the other value.

**3. No target was ever printed.** Neither Alembic nor the seed script
announced the file it was about to open, so there was no point at which the
discrepancy could have been noticed.

**4. Contributing: a seed script with no required target.**
`scripts/seed_browser_env.py` derived its own destination from settings, so
running it with no arguments was a valid, and dangerous, invocation.

The mismatch was not a subtle coincidence -- it was a latent disagreement
between what the environment reported and what the code used, and it had no
mechanism to surface itself.

## What was written

| Table | Rows | Nature |
|-------|------|--------|
| `analyses` | 61 | 60 completed + 1 `queued` orphan from the aborted run |
| `risk_findings` | 414 | children of the above |
| `risk_assessments` | 60 | children of the above |
| `detection_results` | 54 | children of the above |
| `file_samples` | 60 | 61 analyses sharing one SHA-256 |
| `users` | 2 | `browser-admin`, `browser-analyst` |
| `alembic_version` | 1 | `8c1d4f2a9b30` -> `f1a7c93be204` |

All other tables were and remain empty. All rows are attributable to the seed
script; see [the recovery proposal](DATABASE_RECOVERY_PROPOSAL.md) for the
evidence and for the one thing that cannot be proved.

## State hashes

| Artifact | SHA-256 |
|----------|---------|
| Pre-incident baseline (expected) | `8f00cad919e2f3aefdc4125b401e570d3d1674b0a6bd81e50a8fac8a98be6d61` |
| Current live production | `4bcf2bb152e6ec7eeba81794b3921dd5d7a4d0c8810601b4dcbe41a4468ba783` |
| Preserved backup | `3f996ee5f16da288857f7172398bfcc78f69d336d30b4ca965b868821c6935b0` |

The backup hash differs from the live file because SQLite's backup API
rebuilds the header and page map; the two are logically identical, and the
integrity check and full row-count comparison confirm it.

The original baseline hash cannot be reproduced even after a correct recovery,
because SQLite file layout depends on insertion and free-page history. Recovery
must be validated semantically, not by hash equality.

## Evidence retained

Outside the repository, in
`C:\Users\Ibrahim\AppData\Local\Temp\opencode\m10_1_incident\`:

- `00_INCIDENT_EVIDENCE.md` -- chronology, commands, reasoning
- `01_process_survey.txt` -- process and scheduled-task state
- `02_db_state.json` -- full table inventory, counts, PRAGMA state
- `03_backup_verification.json` -- backup hash and integrity
- `04_row_classification.json` -- which rows are attributable to the seed
- `preserved/malguard.db.INCIDENT-PRESERVED.20260929T1015Z.sqlite3` -- the only
  copy of the pre-recovery state

An older file at
`...\opencode\alembic_gen\malguard.db` (307200 bytes, dated 2026-09-26) exists
in the environment. It is **not** a pre-incident backup, its revision is unknown,
and it is explicitly not being treated as a restoration source.

## Containment

* No application, worker or scheduled-task process was running at survey time,
  and none was found holding the database open.
* The database was left at revision `f1a7c93be204` with the synthetic rows in
  place rather than cleaned up on the spot. Deleting the evidence before a
  recovery had been rehearsed on a copy would have removed the only
  demonstration that the recovery is safe.
* `data/analyses.json` and the six model artifacts were hash-verified unchanged
  and were never opened by the incident. Those seven artifacts are asserted
  unchanged in `tests/integration/test_database_isolation.py`, so any future
  drift fails the suite.

## Remediation

1. `config/database.py` -- one resolver, one precedence order, correct SQLite
   URL parsing, and a target announcement printed before any write.
2. `.env` -- `MALGUARD_DATABASE_URL` emptied; the data directory is the default
   again.
3. Destructive entry points refuse by default. `scripts/seed_browser_env.py` and
   `scripts/recover_production_db.py` require an explicit `--database` and
   verify it against the resolved configuration; a mismatch is a refusal.
4. `tests/integration/test_database_isolation.py` -- 27 tests pinning the six
   properties, including a mis-parse of the shipped relative URL that
   silently disabled the guard in the first draft of the fix.
5. Recovery rehearsed end to end on a copy: rows removed, downgraded to
   `8c1d4f2a9b30`, integrity and foreign keys clean.

Details in [the isolation fix](DATABASE_ISOLATION_FIX.md); the recovery plan
and its verification are in [the recovery proposal](DATABASE_RECOVERY_PROPOSAL.md).

## Resolution -- applied 2026-09-29

The recovery was authorised, rehearsed on copies, and applied. The database was
never modified in place: the contaminated file was moved aside to
`data/../.incident/20260929/moved.original.sqlite3`, and the replacement was
installed by a same-volume rename of a verified copy.

| Artifact | SHA-256 |
|----------|---------|
| Recovered production (`data/malguard.db`, 606208 bytes) | `06f2f6cc3b32708549ff9aea9edefcb67fc85db8df6b94633738d0c16d964949` |
| Pre-recovery backup, verified | `3f996ee5f16da288857f7172398bfcc78f69d336d30b4ca965b868821c6935b0` |
| Contaminated file, preserved | `4bcf2bb152e6ec7eeba81794b3921dd5d7a4d0c8810601b4dcbe41a4468ba783` |

Recovered state: revision `8c1d4f2a9b30`, `integrity_check` `ok`,
`foreign_key_check` clean, and every application table empty --
`analyses`, `users`, `file_samples`, `risk_findings` and all others at zero
rows, with `alembic_version` the only populated table. `test_database_isolation.py`
now pins the recovered hash rather than the contaminated one, so any future
drift fails the suite.

**Production remains at M8.** The M10 head `f1a7c93be204` was deliberately not
applied; `MALGUARD_MIGRATE_ON_STARTUP=false` is the shipped default, and
migrating production is a separate authorisation.

### A second incident, caused by the recovery tooling

Rehearsing the recovery surfaced a second problem that the original incident
report could not have anticipated.

Authentication in this deployment is backed by `data/users.json`, not by SQLite.
`scripts/benchmark_history.py` was pointed at a **disposable database** via
`--database`, but the seed step it invokes still resolved its credential store
from `MALGUARD_DATA_DIR` -- the production `data` directory. It therefore wrote
`browser-admin` and `browser-analyst` into production's `users.json`, and
because the auth service consults that file rather than the database, the
application would have accepted those two accounts **and skipped first-run
initialisation**, on a database whose `users` table was empty and correct.

Redirecting `MALGUARD_DATABASE_URL` alone does not prevent this. Every write
path that can create or read credentials now calls
`require_disposable_stores()`, which refuses to proceed when the data directory
resolves to the production one. Both `scripts/seed_browser_env.py` and
`scripts/benchmark_history.py` set `MALGUARD_REQUIRE_DISPOSABLE_STORES=1` and
pass through the check. It is documented in `.env.example`.

At the user's direction both accounts were deleted and `data/users.json` was
emptied, so `users` is `[]` and first-run state is genuine. The seeded file is
retained as evidence at
`.incident/20260929/users.json.SEEDED-ACCOUNTS.20260929T1019Z`, SHA-256
`b072a8572e116bb02adc07570ef2a88108a7c254cef4fbfd7ed5e09e26151bea`.

### The seed manifest credential leak

`scripts/seed_browser_env.py` wrote `docs/frontend/_seed_manifest.json`
containing seeded account passwords, into the repository. That file was deleted.
The seed script now writes its manifest to
`<MALGUARD_DATA_DIR>/_seed_manifest.json` -- outside the repository, next to the
disposable data it describes -- and no longer writes passwords into it at all.
Nothing under `docs/frontend/_seed_manifest.json` exists.

### Migration defect found while verifying the fix

Rehearsing the M10 upgrade on a *populated* copy revealed that
`f1a7c93be204` rewrote `model_output` to `model_signal` **before** widening the
CHECK constraint that permits those values, so the upgrade could not have
succeeded on any database with existing evidence rows. Because the recovery
leaves no rows, the defect would not have surfaced in production -- it would have
surfaced at the first genuine migration.

The migration now widens the constraint, rewrites, then narrows. The downgrade
does the same in reverse. `tests/integration/test_migration_matrix.py` (12
tests) covers fresh install, populated upgrade, downgrade, round-trip, and
constraint enforcement, and asserts that the effective target reported by the
migration environment matches the target actually applied.

## Follow-ups still open

* `EVIDENCE_FEATURE_CONTRIBUTION` remains defined in
  `malguard/common/constants.py` and unused, with no producer or consumer. The
  CHECK constraint correctly does not permit it. The constant should be
  deleted rather than the constraint widened.
* Production is at M8 and will need `f1a7c93be204` applied under a separate
  authorisation. Until then, the fixed migration is verified only on disposable
  databases.
* Authenticated production routes stay unavailable until a legitimate first-run
  administrator is created. That write is still intentionally unperformed.
* Browser verification initially covered only rendering and external-network
  independence. `scripts/verify_browser_workflows.py` later closed the populated
  history (10,000 rows) and terminal-upload-state gaps. Accessibility is still
  unverified in a browser. See `docs/frontend/BROWSER_VERIFICATION.md`.
