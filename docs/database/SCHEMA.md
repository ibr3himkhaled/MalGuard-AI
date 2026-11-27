# Database Schema — MalGuard AI

**Milestone:** M7 (Persistence Decision)
**Alembic revision:** `1ec6034b4791` — `m7 initial normalized persistence schema`
**Status:** applied; `alembic check` reports no drift.

This document describes the schema as it actually exists, read back from a live
database rather than from the migration source. Column order below is the
physical order; `NOT NULL`, `UNIQUE` and `PK` markers are the real constraints.

---

## 1. Two supported backends

| | SQLite (default) | PostgreSQL |
| --- | --- | --- |
| DSN | `sqlite:///data/malguard.db` | `postgresql+psycopg://…` |
| Selected by | `MALGUARD_DATABASE_URL` unset | `MALGUARD_DATABASE_URL` set |
| Foreign keys | `PRAGMA foreign_keys=ON` (off by default in SQLite) | Always enforced |
| Journal | WAL | Server default |
| Busy timeout | 5 s | n/a |

`malguard/db/session.py` builds the engine. The SQLite pragmas are not cosmetic:
SQLite does **not** enforce foreign keys unless asked, so without
`foreign_keys=ON` every `ON DELETE CASCADE` in this document would silently do
nothing and deleting a file sample would orphan its analyses.

The schema uses no SQLite-specific type. JSON columns are `JSON` (portable;
PostgreSQL gets native `json`/`jsonb` behaviour), timestamps are
`DateTime(timezone=True)`, and primary keys are 32-character hex strings
generated in Python, so no database-side sequence or UUID extension is required.

---

## 2. Table inventory

18 application tables, plus Alembic's own `alembic_version`.

### M7's persistence core

| Table | Purpose |
| --- | --- |
| `analyses` | One row per analysis, from acceptance to terminal state |
| `file_samples` | Content-addressed file metadata, de-duplicated by SHA-256 |
| `detection_results` | What the ML model said, and on which schema |
| `risk_assessments` | The risk header: level, score, and whether it was scored at all |
| `risk_findings` | Per-factor contributions behind that header |
| `feature_schemas` | Registered feature schemas, addressed by `schema_id` + digest |
| `feature_vectors` | Optional per-analysis feature vectors (M19) |
| `shap_background_datasets` | Registered background datasets for SHAP (not auto-populated) |
| `legacy_imports` | The migration ledger: what was imported, when, and what was rolled back |
| `report_records` | Generated reports, so a report can be found without scanning a directory |
| `audit_events` | Who did what, with outcome |
| `users` | Ownership targets |
| `model_metadata` | Model registry rows referenced by detections and vectors |
| `dataset_versions` | Dataset registry rows (M8 will fill these honestly) |
| `feature_importances` | Stored per-model feature importances |
| `benchmark_results` | Stored benchmark metrics |
| `security_intelligence_runs` | The exact Security Intelligence payload for one analysis, plus its projection status |
| `security_intelligence_evidence` | One normalized observation per row, for bounded and filtered retrieval |

---

## 3. `analyses` — the spine

```
external_id         VARCHAR(64)    NOT NULL    the id the API returns
id                  CHAR(32)       NOT NULL PK
file_sample_id      CHAR(32)       NOT NULL    FK -> file_samples.id ON DELETE CASCADE
original_file_name  VARCHAR(512)                the name as uploaded
owner_id            CHAR(32)                    FK -> users.id ON DELETE SET NULL
owner_username      VARCHAR(64)                 mirrored, survives user deletion
file_type           VARCHAR(32)     NOT NULL
status              VARCHAR(32)     NOT NULL    queued|processing|completed|failed
verdict             VARCHAR(32)     NOT NULL    malicious|benign|unknown|failed
is_malicious        BOOLEAN                     NULL when the verdict is not known
explanation         TEXT
error               TEXT
ml_error            TEXT
started_at          DATETIME        NOT NULL
completed_at        DATETIME
duration_ms         BIGINT
interrupted         BOOLEAN         NOT NULL    closed by crash recovery, not a real failure
created_at          DATETIME        NOT NULL
updated_at          DATETIME        NOT NULL
```

Five indexes: `external_id` (unique), `status+created_at`, `owner_id+created_at`,
`created_at`, and the primary key.

### `original_file_name` is not redundant

`file_samples` is de-duplicated by content, so two uploads of the same bytes
share one row and one `file_name`. But each analysis must show the name the
uploader actually typed. `original_file_name` holds it; `file_name` on the
sample is the *first* name seen. Reads prefer `original_file_name` and fall back
to the sample's name.

### `owner_username` is not redundant either

`owner_id` is `ON DELETE SET NULL`. When a user is deleted the foreign key
clears, but the analysis must still be attributable in an audit trail, so the
username is mirrored onto the row.

### `is_malicious` is nullable on purpose

A `failed` or `inconclusive` analysis has no boolean answer. The column being
NULL is what stops a later `WHERE is_malicious = 0` from quietly counting
failures as clean files. M6's contract — `failed`/`inconclusive` never become an
implicit `benign` — depends on this being representable.

### `interrupted` distinguishes a crash from a failure

`recover_interrupted()` marks jobs left `queued`/`processing` by a dead process
as `failed` with `interrupted = true` and a specific error string. The status
alone cannot tell an operator whether the analysis failed or the process died.

### Terminal states are final

`set_status` refuses an illegal transition, and implements legal ones as
`UPDATE … WHERE status = <expected>`, so two workers cannot both win the same
terminal transition — the loser sees `rowcount == 0` and is told the state moved
under it.

---

## 4. `file_samples` — content addressing

```
id             CHAR(32)       NOT NULL PK
sha256         VARCHAR(64)    NOT NULL    unique
md5            VARCHAR(32)
file_name      VARCHAR(512)   NOT NULL    first name seen for these bytes
file_size      BIGINT         NOT NULL
mime_type      VARCHAR(128)
detected_type  VARCHAR(32)    NOT NULL
upload_path    VARCHAR(1024)                 local path; NULL once the file is gone
quarantined    BOOLEAN        NOT NULL
created_at / updated_at       DATETIME NOT NULL
```

`detected_type` is the magic-byte result, not the extension. The extension is
validated separately as untrusted input.

---

## 5. `detection_results` — what the model said

```
id                          CHAR(32)       NOT NULL PK
analysis_id                 CHAR(32)       NOT NULL  FK -> analyses.id ON DELETE CASCADE
model_id                    CHAR(32)                 FK -> model_metadata.id (nullable)
model_name                  VARCHAR(128)   NOT NULL
model_version               VARCHAR(32)    NOT NULL
prediction                  BIGINT         NOT NULL
confidence                  FLOAT
feature_schema_id           VARCHAR(128)             the schema the model expected
schema_id                   VARCHAR(64)              the schema the vector was built from
feature_importance          JSON
feature_importance_kind     VARCHAR(32)    NOT NULL
feature_importance_scope    VARCHAR(16)    NOT NULL
local_explanation           JSON
predicted_at                DATETIME       NOT NULL
created_at / updated_at     DATETIME       NOT NULL
```

### `feature_schema_id` versus `schema_id` is the M3 contract, stored

`feature_schema_id` is what the **model** was trained against. `schema_id` is
what the **extractor** actually produced. When they disagree, the analysis is
out of schema and the result is not trustworthy. Keeping both makes the
disagreement queryable after the fact instead of merely refusing at runtime — and
an imported legacy record that predates schema tracking has `schema_id IS NULL`,
which is *missing provenance*, not *matching provenance*. M7 does not invent a
placeholder to fill it.

---

## 6. `risk_assessments` and `risk_findings`

```
risk_assessments
  id                CHAR(32)      NOT NULL PK
  analysis_id       CHAR(32)      NOT NULL  FK -> analyses.id ON DELETE CASCADE
  level             VARCHAR(16)   NOT NULL
  score             FLOAT
  scored            BOOLEAN       NOT NULL   see below
  score_basis       TEXT
  model_confidence  FLOAT
  model_name        VARCHAR(128)
  model_version     VARCHAR(32)
```

`scored` is the load-bearing column. A failed analysis still has a risk *level*
(`inconclusive`, `low`) because the API contract promises one, but it has **no
score** — `scored = false` and `score = NULL`. A score of `0.0` would be a claim,
and M6 established that averaging a `0.0` from a crashed file into a fleet risk
average is exactly the dishonesty this schema exists to prevent.

```
risk_findings
  id            CHAR(32)       NOT NULL PK
  analysis_id   CHAR(32)       NOT NULL  FK -> analyses.id ON DELETE CASCADE
  factor_name   VARCHAR(128)  NOT NULL
  contribution  FLOAT         NOT NULL    signed
  description   TEXT
  severity      VARCHAR(16)   NOT NULL
  category      VARCHAR(64)   NOT NULL
  evidence      VARCHAR(32)   NOT NULL    static|model|attribution
```

`contribution` is signed, and `evidence` records what *kind* of claim the factor
is making, so the UI can present a static indicator, a model opinion, and a
per-prediction attribution differently instead of lumping them together.

`risk_findings` hangs off `analyses` rather than `risk_assessments`: findings
describe the sample, and they must survive an absent risk header.

---

## 7. Features (M19, off by default)

### `feature_schemas`

```
id                 CHAR(32)       NOT NULL PK
schema_id          VARCHAR(128)   NOT NULL   the schema's logical name
extractor_version  VARCHAR(64)    NOT NULL
feature_count      INTEGER        NOT NULL
feature_names      JSON           NOT NULL   the exact ORDERED list
names_digest       VARCHAR(64)    NOT NULL   sha256 of the ordered names
status             VARCHAR(32)    NOT NULL
description        TEXT
```

`names_digest` is what makes an exact match checkable. Two schemas with the same
`schema_id` and the same digest are the same schema; a different digest means
the extractor changed and stored vectors can no longer be compared.

### `feature_vectors`

```
id                 CHAR(32)       NOT NULL PK
analysis_id        CHAR(32)       NOT NULL  FK -> analyses.id ON DELETE CASCADE
feature_schema_id  CHAR(32)       NOT NULL  FK -> feature_schemas.id
model_name         VARCHAR(128)   NOT NULL
model_version      VARCHAR(32)    NOT NULL
extractor_version  VARCHAR(64)    NOT NULL
feature_count      INTEGER        NOT NULL
values             JSON           NOT NULL   keyed by name, no file content
extracted_at       DATETIME       NOT NULL
values_digest      VARCHAR(64)    NOT NULL
```

`values` is a name→value mapping, never a bare positional array, so a row stays
readable if the order is ever questioned. `values_digest` detects tampering on
read. See `docs/ml/FEATURE_STORAGE.md`.

### `shap_background_datasets`

```
id                        CHAR(32)       NOT NULL PK
name / version            VARCHAR(128/32) NOT NULL
feature_schema_id         CHAR(32)       NOT NULL  FK -> feature_schemas.id
model_id                  CHAR(32)                 FK -> model_metadata.id
sample_count              INTEGER        NOT NULL
source_description        TEXT
selection_rationale       TEXT
known_biases              TEXT
status                    VARCHAR(32)    NOT NULL
validated_at              DATETIME
validated_by              VARCHAR(64)
usable_for_explanations   BOOLEAN        NOT NULL
```

The three provenance text columns are the point of the table. A background
dataset that cannot say how it was chosen, and what it is known to be biased
toward, is not usable for explanations — hence `usable_for_explanations`, which
defaults false and is never set true by the application automatically.

---

## 8. Migration, audit, report, and ownership tables

### `legacy_imports` — the migration ledger

```
source_path       VARCHAR(1024)  NOT NULL
source_sha256     VARCHAR(64)    NOT NULL
record_count      INTEGER        NOT NULL   records seen in the file
imported_count    INTEGER        NOT NULL   rows actually written
skipped_count     INTEGER        NOT NULL   already present, not duplicated
imported_ids      JSON                     exactly which ids this run wrote
rolled_back_at    DATETIME
rolled_back_count BIGINT
imported_at       DATETIME       NOT NULL
tool_version      VARCHAR(16)    NOT NULL
notes             TEXT
```

`imported_ids` is the mechanism that makes rollback exact: rollback deletes
those ids and nothing else, so a row created by normal operation after the
import survives. The ledger row is kept after a rollback, with `rolled_back_at`
set, so "we rolled this back" is distinguishable from "we never imported it".

### `report_records`

```
analysis_id   CHAR(32)       FK -> analyses.id ON DELETE CASCADE
owner_id      CHAR(32)       FK -> users.id ON DELETE SET NULL
kind          VARCHAR(16)    NOT NULL   json|pdf
storage_path  VARCHAR(1024)  NOT NULL
size_bytes    BIGINT         NOT NULL
content_sha256 VARCHAR(64)
generated_at  DATETIME       NOT NULL
generated_by  VARCHAR(64)
```

Records what was generated and where, so report retrieval does not have to scan
a directory. `content_sha256` allows a report to be checked against what it is
claimed to contain.

### `audit_events`

```
occurred_at       DATETIME       NOT NULL
action            VARCHAR(64)    NOT NULL
outcome           VARCHAR(16)    NOT NULL   success|failure|denied
actor_id          CHAR(32)                 FK -> users.id ON DELETE SET NULL
actor_username    VARCHAR(64)
subject_type      VARCHAR(64)
subject_id        VARCHAR(128)
detail            TEXT
request_id        VARCHAR(64)
```

`outcome` is not a boolean: `denied` is not `failure`, and collapsing them would
lose the fact that an authorisation check worked.

### `users`

```
external_id  VARCHAR(64)  NOT NULL  unique
username     VARCHAR(64)  NOT NULL  unique
role         VARCHAR(16)  NOT NULL
disabled     BOOLEAN      NOT NULL
```

Users are referenced but not created by the persistence layer; identity is M5's
concern. Analyses and reports both reference users with `ON DELETE SET NULL`, so
history outlives an account.

---

## 9. Constraints, cascades, and what deleting a row really does

| Delete | Effect |
| --- | --- |
| `file_samples` | Cascades to `analyses`, and from there to `detection_results`, `risk_findings`, `feature_vectors`, `report_records` |
| `analyses` | Cascades to its detections, findings, vectors, Security Intelligence evidence and report records |
| `users` | Sets `NULL` on `analyses.owner_id`, `report_records.owner_id`, `audit_events.actor_id` |
| `model_metadata` | Restricted — referenced by detections, vectors, background datasets, importances, benchmarks |
| `feature_schemas` | Restricted — referenced by vectors and background datasets |

Two delete paths behave very differently on purpose. Removing a *user* must never
remove *evidence of their work*, so it nulls. Removing a *file sample* removes the
analysis of those bytes entirely, which is the intended meaning of a retention
sweep on a file the operator has deleted.

---

## 10. SQLite DDL is not transactional

Alembic logs `Will assume non-transactional DDL` on every SQLite run, and it is
not a formality. SQLite cannot roll back a `CREATE TABLE` that is partway through
an `ALTER`, so a migration interrupted midway can leave a half-created schema
that Alembic's own version table may not reflect.

The consequences for operators:

- **Take a file copy before migrating**, not just a logical dump.
- If a migration fails, do not re-run it blindly. Check what actually exists
  (`alembic current`, then the table list) and decide whether to restore the copy
  or complete the step by hand.
- `alembic stamp` is not a repair tool. Stamping a partially-created schema
  records a revision that never fully ran.

M7's `SchemaTooOld` exists for the neighbouring case: a populated database with
no `alembic_version` row is **refused** rather than stamped, because a fresh
version row on a database full of unrecognised tables produces a migration that
believes it has already run. See `docs/database/RECOVERY_AND_BACKUP.md`.

---

## 11. Inspecting the live schema

```bash
# What the models say should exist, vs what Alembic would generate:
alembic check                      # -> "No new upgrade operations detected."

# What is actually there:
alembic current                    # -> 1ec6034b4791 (head)
alembic history

# Point the CLI at a scratch database to inspect or rehearse:
export MALGUARD_DATABASE_URL="sqlite:////tmp/rehearsal.db"
alembic upgrade head
alembic check
```

`alembic check` requires a database already **at head**. Run against an
unmigrated or absent database and it reports `Target database is not up to date`,
which is a statement about the target, not about model drift. Validate against a
scratch database that has been upgraded first.

---

## 12. Security Intelligence evidence and sample lifetime

Three different things are often called "the evidence". They have different
lifetimes and only the first lives in these tables.

| Stored where | What it is | Lifetime |
| --- | --- | --- |
| `security_intelligence_runs.payload` | The exact serialized `security_intelligence` dictionary the API served for one analysis | Follows the analysis row; deleted when the analysis is deleted |
| `security_intelligence_evidence` | A normalized projection of that payload: engine, component, finding type, severity, confidence, indicator, ATT&CK id, provenance reference, related evidence ids, and the full observation JSON | Same row lifetime as its run; can be rebuilt from the payload |
| `file_samples` / `analyses` | Metadata: hash, names, size, verdict, risk, and the association between them | Follows the sample/analysis rows |
| Original upload on disk | The actual bytes that were analyzed | **Deleted after analysis by default** (`cleanup_upload`); never stored in these tables |
| Quarantine directory | An optional **copy** made when the operator opts in | Independent of the analysis/evidence rows and not removed by deleting them |

`security_intelligence_runs` is one row per analysis and holds the payload
without duplicating it, so detail, explain, STIX and report paths keep the
existing `analysis_evidence["security_intelligence"]` shape. The evidence table
is written in the same transaction but in its own savepoint; if its projection
fails, the run keeps the full payload and records `persistence_error`. The full
payload is the source of truth, and the normalized rows must never be treated as
more complete than it.

Security Intelligence is best-effort. An optional engine being unavailable
produces a run with the limitations the pipeline already records, not a failed
core analysis. After a successful save the database wins over the in-memory
overlay; the overlay remains only for legacy rows and for the other
observability fields it already carried.

Deleting an analysis removes its run, its normalized evidence rows, and its
other metadata through the foreign keys. It does **not** delete an original
sample (already gone by then) and does **not** delete a quarantine copy. There is
no automatic quarantine expiry or retention reaper in this phase.
