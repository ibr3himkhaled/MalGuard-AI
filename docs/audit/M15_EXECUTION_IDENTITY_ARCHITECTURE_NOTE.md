# M15 Architecture Note — Execution-Scoped Evidence Identity

**Milestone:** M15 — Execution-Scoped Evidence Identity & Persistence Integrity
**Date:** 2026-10-23
**Companion report:** `docs/audit/M15_COMPLETION_REPORT.md`

---

## 1. The problem the milestone was built for

An analysis produces several evidence records — a decision trace, an
evidence envelope, feature provenance, structural validation, risk
breakdown, consistency findings — that all describe *one* run. Since M11
each record was internally consistent (bounded, versioned, honest about
absence), but nothing tied them to the *execution* that produced them.
Two records could disagree about which execution they belonged to and
nothing would notice. Cross-execution contamination of evidence was
possible in shape: a record reused or rewritten could pass every
per-record check while describing somebody else's run.

M15 binds every record to the execution that produced it, without
changing detection behavior, without a schema migration, and without
touching any protected artifact.

## 2. The identity, and why the durable id *is* it

The durable `analysis_id` — a `str(uuid4)` minted once at submission in
`malguard/api/routes/analyze.py` (`_accept_upload`), stored as
`Analysis.external_id` (`String(64)`, unique) — is the per-attempt
execution identity by architecture:

* it is minted per attempt and written by the submission path the operator
  sees;
* terminal rows are immutable (`recover_interrupted` closes unfinished
  rows as failed; a duplicate create is refused), so one row means one
  attempt;
* a retry is a *new row* with a *new* id, by design — retry identity is
  not inherited, or two executions would pool under one id and evidence
  could not tell them apart.

The original invariant M15 had to defend: **every string that enters the
system as an identity is a value validated against one rule-set, and one
record's identity cannot be confusingly similar to another's.** The
implementing module is `malguard/evidence/identity.py`:

* `MAX_EXECUTION_ID_LENGTH = 64` — anything longer is refused at a
  deserialization boundary and *reported* as invalid inside a record
  (never truncated into a plausible-looking id);
* `execution_identity_state(value)` classifies a raw value into the
  states `VALID`, `INVALID`, `MISSING` or `LEGACY_UNAVAILABLE` — the
  latter two are *shape* statements on a record (no field / empty-value
  legacy shape), and they are computed by one classifier used identically
  by the worker protocol and the evidence readers;
* details are bounded (`MAX_DETAIL` on the consumer side) and never echo
  the offending value back: a diagnostic can say "oversized (length N)"
  but not leak N bytes of hostile content into a log or report.

## 3. Identity propagation: the worker echo (WS-B)

Every job-bound frame the worker sends — stage frames and result frames,
success or failure — echoes the `analysis_id` of the job it was
dispatched under (`malguard/execution/worker.py`). The parent validates
the echo (`malguard/execution/pool.py`, `_frame_identity_failure`):

| echo observed | parent behavior |
| --- | --- |
| absent | pre-M15 legacy frame — **accepted**, `identity_mismatch` NOT fired |
| equal to the dispatched id | proceed normally |
| different | worker **terminated**; the outcome is classified `identity_mismatch` |

Three deliberate properties:

1. **The mismatch is about identity, not blame.** `crash`, `timeout` and
   `identity_mismatch` are distinct classifications so an operator can
   tell a process failure from a protocol contradiction.
2. **The foreign id never enters the record.** The logged warning names
   both ids (operator log; exactly one warning per dispatch), while the
   `WorkerOutcome` error text says what happened ("Worker reported a
   frame for a different analysis; terminated") without echoing the other
   execution's identifier. A record that would carry a foreign id is
   already contaminated by shape.
3. **The wire contract did not move.** `PROTOCOL_VERSION` stays `1` in
   `malguard/execution/contracts.py`: an extra dict key consumed only by a
   parent that tolerates its absence keeps old workers boot-compatible.
   The *integration* assertion that pinned the exact stage-frame dict was
   updated to require the echo (commit `8fcf60e`) — the frame *shape* is
   now a documented, tested property of the protocol.

## 4. Identity binding inside the records (WS-C/E)

The serialized decision trace (M11) and the evidence envelope (M11) now
carry `analysis_id`; the builders already had the id on site, so this
changed what an *existing* record records, not the record shapes.

`malguard/evidence/consistency.py` gained `_identity_findings`, run by the
existing read-only checker on every analysis. The finding family:

| code | severity | meaning |
| --- | --- | --- |
| `missing_required_execution_identity` | violation | a record that *declares its contract version* but carries no `analysis_id` — no honest producer has ever emitted this shape |
| `legacy_identity_unavailable` | warning | a record with neither version nor identity: pre-versioning data, absence documented as legacy, **not** evidence of tampering |
| `invalid_execution_identity` | violation | something present but not a well-formed identifier (wrong type, empty, oversized, control characters) — never normalized away |
| `execution_identity_mismatch` | violation | trace and envelope both carry well-formed ids but name *different executions* — independent of whether either matches the caller's reference |
| `stale_trace` / `stale_evidence` | violation | (pre-existing M13 checks) a record bound to a different id than the analysis under which it was read |

Two composition rules matter:

* the sibling check (trace vs envelope) needs **no reference id** — it
  fires from the record set alone, so it also works wherever the caller
  has no id (consultation paths that read a stored record);
* coexistence is legitimate: when the envelope names a foreign execution
  *and* the trace names a *different* foreign one, `stale_evidence` and
  `execution_identity_mismatch` fire together — two statements about one
  corrupted record set, not one finding dressed up as two.

The report carries `checked_at_stage_state` keys
`trace_identity_state` / `envelope_identity_state` — the *states*, never
values, so an operator can see what the records looked like to the
identity contract.

## 5. Serializers refuse instead of coercing (WS-G)

Three deserializers were hardened to refuse rather than normalize:

* `DecisionTrace.from_dict` and `AnalysisEvidence.from_dict` — a
  non-string, empty or oversized `analysis_id` makes the record
  unreadable; the reader reports it honestly (`trace_unreadable` /
  `evidence_unreadable` warnings) instead of fabricating a record that
  claims a different execution;
* `AnalysisJob.from_payload` — the dispatch frame's identity must
  deserialize exactly; a corrupted payload raises, and the process-level
  failure that follows carries the *dispatched* identity from the pool,
  which is the attribution that can be trusted.

Version-gate semantics are preserved: a trace that declares no version
but carries a well-formed id still reads (M14's gate decides), and a
versionless record without an id degrades to the legacy warning —
compatibility was not paid for with mutation.

## 6. Persistence decision — Path 2: no migration (WS-D/I)

Evidence identity binds through the row's own key; the schema gets no new
column. Pinned by `tests/unit/test_execution/test_execution_persistence_binding.py`:

* one row per attempt; terminal immutability both directions (a later
  failed attempt cannot rewrite a completed record — its payload honestly
  reports failure while the store keeps the completed execution);
* retry = new row, keys never rewritten;
* the observability overlay is keyed by external id, so retrieval is
  key-scoped and a wrong key finds nothing rather than a neighbor;
* readback stays honest: absent observability reads back absent — nothing
  is fabricated into a clean shape;
* the schema column set is pinned, so any accidental column would be a
  test failure, not a silent addition.

**Consequence for tests:** identity must not require a schema change to be
enforceable. The adversarial matrix pins the alembic head at
`b2d84c1af307` (M15 introduced no revision) and pin-verified
`create_schema_if_absent()` idempotency. The pre-existing migration
machinery keeps its own suites (`test_migrate_verified.py`,
`test_migration_matrix.py`) — a "failed migration rollback" scenario is
N/A for M15 *by decision*, and the matrix says so explicitly rather than
claiming coverage.

## 7. Bounds and observability (WS-J/K)

Identity validation is O(len(id)) and bounded by the 64-character cap;
the checker's details are capped by `MAX_DETAIL`. Measured (unit
benchmarks, generous CI-safe bounds in the tests, numbers for the
report): 20,000 identity validations — valid and oversized — in 0.036 s;
the consistency checker over a record carrying a 50,000-event trace in
under a millisecond.

Observeability rules:

* an identity mismatch is logged **once per dispatch** (not per frame) by
  `execution.pool`, naming both ids;
* an executor failure logs its own analysis id;
* an optional diagnostics crash is never logged — nor recorded — as an
  analysis failure;
* no log line carries a feature vector or an evidence envelope.

The repo's own logging convention mattered here: asserting on captured
text is unreliable because the project installs its own handlers
(`malguard.`-prefixed loggers), so observability tests assert on the
logger *call* (`patch.object(module.logger, ...)`) — the same convention
the stale-schema startup suite documents.

## 8. What was intentionally not done

* **No schema migration, no new tables.** Evidence identity is enforced
  without one (Path 2, §6).
* **No protocol version bump.** The echo is an additive frame key, and
  old frames are accepted for compatibility (§3).
* **No verdict or inference changes.** WS-M proves contract digests,
  extraction determinism, risk/verdict output and the model call surface
  are byte-identical under different durable identities
  (`tests/unit/test_ml/test_m15_identity_neutrality.py`).
* **No re-baselining of protected digests.** See the accompanying
  completion report for the one-time database byte drift observed during
  this milestone and why it was left as an honest witness.
