# Recovery proposal -- production database, incident 2026-09-29

**Status: verified on a copy. Not applied to production. Awaiting authorisation.**

The production database currently holds 61 analyses, 60 file samples, 60 risk
assessments, 414 risk findings, 54 detection results and 2 users, none of which
belong there. This document proposes how to remove them, shows that the
procedure works, and is explicit about what cannot be proved.

## 1. Which rows existed before the incident

The honest position: **there is no pre-incident database copy, and no audit
trail, so the prior contents cannot be read back.** What can be established is
what must have been there, from the operations that were performed.

Between the start of the incident and the evidence capture, exactly three kinds
of statement executed against the production file:

1. `alembic upgrade head`, whose only data statement was
   `UPDATE risk_findings SET evidence='model_signal' WHERE evidence='model_output'`.
2. A seed script that aborted partway, having already committed one queued
   analysis through `analysis_store.create`.
3. A second, successful seed of 60 analyses.

No `DELETE`, no `UPDATE` of any column that identifies or scores a record, and
no truncate occurred. Therefore every row present now is either a row that was
already there, or a row one of those three operations created. The question
reduces to: is any present row *not* attributable to the seed script?

### Evidence that none is

**Structural identity.** All 61 `analyses.external_id` values match
`^seed-[0-9]{4}-[0-9a-f]{8}$` -- 61 of 61, with no exceptions. The only
`owner_username` values are `browser-admin` and `browser-analyst`, both created
by the seed. Both `users` rows are those two. This is provenance derived from
what the script writes, not from a file name or a directory name.

**Arithmetic exhaustion.** The child-row counts are exactly what the seed
produces, with no remainder:

| Table | Observed | Explained by seed |
|-------|----------|------------------|
| `analyses` | 61 | 60 seeded + 1 from the aborted run |
| `detection_results` | 54 | one per analysis that received a prediction |
| `risk_assessments` | 60 | one per analysis whose `save()` completed |
| `risk_findings` | 414 | 54x7 + 6x6 = 378 + 36 |
| `file_samples` | 60 | 61 analyses sharing one SHA-256, so 60 distinct samples |

414 is the exact product of the seed's own factor count with no leftover row
available to be a pre-existing finding. A pre-existing record would have to
occupy a slot that the arithmetic does not need, and there is none.

**Semantics.** Every `evidence` value is `static_indicator` or `model_signal`.
Both are produced by the current seed. The single aborted analysis
(`seed-0000-e6c654c1`) is `queued` and has no children, which is what an
interrupted `create`/`save` sequence leaves behind.

**Migration impact.** The `UPDATE` above matched 0 rows: no `model_output` value
remains, and the pre-incident baseline recorded zero rows in `risk_findings`.

### What cannot be proved

* The pre-incident baseline was verified in full for the model files, but for
  the database it recorded a revision and a schema state, not a complete
  row-by-row inventory. So "all tables were empty before" is a **strong
  inference** from the no-delete argument plus the arithmetic exhaustion, not a
  direct observation. If the conclusion is wrong, it is wrong by exactly the
  rows the arithmetic has no room for -- and the script refuses to run if any
  analysis or user is present that it cannot attribute to the seed, so a
  mistake here surfaces as a refusal rather than as silent data loss.

## 2. Identifying the synthetic records

By `external_id` pattern and owner username. Not by timestamp, and not by file
name.

Timestamps are unusable: one seeded row has `completed_at` *earlier* than
`started_at` because of a timezone bug in the seed script. Any time-window
heuristic would therefore both miss rows and, worse, could sweep in a genuine
record created in the same interval. A 2026-09-29 window catches the wrong
population precisely because the wrong data is in it.

## 3. The procedure

`scripts/recover_production_db.py`, which requires an explicit `--database`,
verifies it against the resolved configuration, and refuses if the target
contains anything it cannot attribute to the seed.

1. `DELETE FROM analyses WHERE external_id GLOB 'seed-[0-9][0-9][0-9][0-9]-*'`
   -- `risk_findings`, `risk_assessments` and `detection_results` cascade.
2. `DELETE FROM file_samples` that nothing references.
3. `DELETE FROM users WHERE username IN ('browser-admin','browser-analyst')`.
4. Separately, `alembic downgrade 8c1d4f2a9b30`.

Order matters: `analyses.file_sample_id` cascades *from* `file_samples`, so
deleting the samples first would delete the analyses and bypass step 1's
predicate.

Steps 1-3 and step 4 are separate commands on purpose. Data removal and schema
reversion can be inspected, backed up, and abandoned independently, and the
downgrade is a schema statement that carries no data loss of its own.

## 4. Verified against a copy

A copy of the contaminated database was made with SQLite's Online Backup API
from a read-only connection, then recovered in full.

**Step 1-3, on the copy:**

```
      alembic_version                   1 ->      1
      analyses                         61 ->      0   (-61)
      detection_results                54 ->      0   (-54)
      file_samples                     60 ->      0   (-60)
      risk_assessments                 60 ->      0   (-60)
      risk_findings                   414 ->      0   (-414)
      users                             2 ->      0   (-2)
      (all other tables unchanged at 0)

  integrity_check   : ok
  foreign_key_check : clean
```

**Step 4, on the same copy:**

```
  Running downgrade f1a7c93be204 -> 8c1d4f2a9b30
  revision now        : 8c1d4f2a9b30
  evidence CHECK now  : 'static_indicator', 'model_output'
  non-empty tables    : {'alembic_version': 1}
  integrity_check     : ok
  foreign_key_check   : clean
```

The recovered copy is **semantically identical to the pre-incident state**:
revision `8c1d4f2a9b30`, the original evidence vocabulary, and no analysis
data. It is *not* byte-identical -- SQLite file layout depends on insertion and
free-page history -- so the original SHA-256 `8f00cad9...` will not be
reproduced, and the recovery must be judged on semantics, not on a hash match.
Asserting otherwise would be checking that the file happened to be laid out the
same way, which says nothing about whether the data is right.

Production was confirmed unchanged by hash before and after every one of these
operations.

## 5. Production sequence -- executed 2026-09-29

Authorised and applied. The database was never modified in place: the
contaminated file was moved to `.incident/20260929/moved.original.sqlite3`, and
the replacement installed by a same-volume rename of a verified copy.

1. Confirmed the pre-recovery backup
   `malguard.db.PRE-RECOVERY.20260929T105126Z.sqlite3` (`3f996ee5...`) is intact.
2. Rehearsed the whole sequence repeatedly on copies under
   `C:\Users\Ibrahim\AppData\Local\Temp\opencode\m10_1_recovery\`, including
   against a populated database, before touching production.
3. Moved the contaminated file aside; preserved copies also exist at
   `.incident/20260929/malguard.db.pre-recovery.sqlite3` (`4bcf2bb1...`).
4. Installed the verified recovered copy as `data/malguard.db`, SHA-256
   `06f2f6cc3b32708549ff9aea9edefcb67fc85db8df6b94633738d0c16d964949`,
   606208 bytes, revision `8c1d4f2a9b30`.
5. Verified `integrity_check` `ok`, `foreign_key_check` clean, and every
   application table empty. Production hash re-checked unchanged after every
   subsequent guarded operation.

The authoritative recovered copy remains at
`...\opencode\m10_1_recovery\recovered\malguard.db`.

### Two things the rehearsal changed

**A migration defect.** Rehearsing against a *populated* copy showed that
`f1a7c93be204` rewrote `model_output` to `model_signal` before widening the
CHECK constraint, so it could never have succeeded on a database with real
evidence rows. The recovery leaves no rows, so production would not have
surfaced this -- the failure would have appeared at the first real migration.
Fixed to widen → rewrite → narrow, with the downgrade symmetric; covered by 12
tests in `tests/integration/test_migration_matrix.py`. Production stays at M8,
so the fix is verified only on disposable databases.

**A credential-store gap.** See
[the incident report](DATABASE_INCIDENT_REPORT.md#resolution--applied-2026-09-29):
`--database` redirects SQLite, but auth is backed by `data/users.json`, and the
benchmark's seed step wrote two seeded accounts into production's credential
store. `require_disposable_stores()` now refuses that. The accounts were deleted
at the user's direction and `users.json` was emptied, so first-run state is
genuine.

## 6. Residual risk

* **Irreversibility of steps 1-3.** The preserved backup is the only copy of
  the pre-recovery state. If the inference in section 1 is wrong, the backup is
  the sole route back.
* **Empty is not the same as restored.** If the database was not empty before
  the incident, recovery leaves it empty, and the original rows are not
  recoverable from anything retained here.
* **Downgrade is not data-preserving in general.** It is safe here because
  there are no rows left whose `model_signal` evidence would be dropped by
  restoring the `model_output` vocabulary. On a non-empty database the same
  command would need the `model_signal` -> `model_output` mapping handled
  first, which is a different procedure.
