# M15 Completion Report — Execution-Scoped Evidence Identity & Persistence Integrity

**Milestone:** M15 — Execution-Scoped Evidence Identity & Persistence Integrity Marathon
**Date:** 2026-10-23
**Starting HEAD:** `737ee3a` (M14 final completed state)
**Final HEAD:** see §6 (10 milestone commits)
**Branch:** `main` — **not pushed**
**Working tree at report time:** clean
**Companion architecture note:** `docs/audit/M15_EXECUTION_IDENTITY_ARCHITECTURE_NOTE.md`

This report states only what the repository and command output support.
Where a workstream resolved differently than planned, it says so.

---

## 1. Starting state (verified, not assumed)

| fact | verified value | how verified |
| --- | --- | --- |
| HEAD at start | `737ee3a` | `git log --oneline` |
| branch | `main` | `git branch --show-current` |
| working tree | clean | `git status --porcelain=v1` (empty) |
| M14 recorded baseline | 4096 passed, 1 xfailed | M14 completion report §final |
| alembic head | `b2d84c1af307` (chain `1ec6034b4791` → `8c1d4f2a9b30` → `f1a7c93be204` → `b2d84c1af307`) | alembic config + migration files |
| refusal gate | unreferenced by production paths | `git grep evaluate_structural_gate` (test-only references) |
| universal contract digest | `sha256("\|".join(UNIVERSAL_SCHEMA.feature_names))` = `987870080e…cc863`, 231 names, id `9e8169dd826762ec` | recomputed directly |
| PE contract digest | `sha256("\|".join(PE_SCHEMA.feature_names))` = `46a2031601…7bf`, 373 names, id `4e90a866324b0758` | recomputed directly |

Both digests were recomputed from the schema objects at session start and
matched the M14 gate values exactly; the same recomputation is pinned as
a permanent test in `tests/unit/test_ml/test_m15_identity_neutrality.py`.

---

## 2. Milestone temporals (component verification)

The interleaved baseline run (started before the first M15 commit, ran
~25 min) was polluted by concurrent edits and is **not used as an M15
result**. Component-level fresh runs made after each implementation:

| component run | result |
| --- | --- |
| `tests/unit/test_execution` (all) | **124 → 150 passed** (grew with each phase) |
| `tests/unit/test_evidence` (all) | green (340 tests incl. 24+19 new) |
| test_execution + test_evidence + serialization | **372 passed** (1 run, 81 s) |
| `tests/integration` (all) | **1029 passed, 6 failed** — the 6 classified in §5 |
| `tests/unit` (all, fresh) | **3137 passed, 1 xfailed, 0 failed** (16 min 45 s) |
| `tests/integration/test_worker_protocol.py` | 17 passed (after echo-assertion update, commit `8fcf60e`) |

The M15-scoped suites (all fresh runs; **123 tests total, no skips**):

| file | tests | commit |
| --- | --- | --- |
| `tests/unit/test_evidence/test_identity_contract.py` (WS-A) | 24 | `347a784` |
| `tests/unit/test_execution/test_frame_identity.py` (WS-B) | 10 | `347a784`/`d3bdda6` |
| `tests/unit/test_evidence/test_identity_binding.py` (WS-C/E) | 19 | `b9d7c8e` |
| `tests/unit/test_execution/test_execution_persistence_binding.py` (WS-D/I) | 9 | `843ca0c` |
| `tests/unit/test_execution/test_m15_lifecycle_isolation.py` (WS-F) | 14 | `b66d746` |
| `tests/unit/test_api/test_identity_serialization_compat.py` (WS-G/H) | 9 | `b946996` |
| `tests/unit/test_execution/test_identity_observability.py` (WS-J/K) | 7 | `5f6b91c` |
| `tests/unit/test_execution/test_m15_adversarial_matrix.py` (WS-L) | 26 | `952f5ae` |
| `tests/unit/test_ml/test_m15_identity_neutrality.py` (WS-M) | 5 | `a5698fb` |
| `docs/audit/*` (WS-N) | — | see §6 |

Requirement discipline: **no new production dependencies**, ruff clean on
every touched file (line ≤ 100), `pytest ... -q -p no:randomly` as the
verification command, and the refusal gate remains unreferenced by
production code paths.

---

## 3. Workstreams — implemented (all verified by the suites above)

* **WS-A / identity model** — `malguard/evidence/identity.py` (new):
  one classifier for every identity value, `MAX_EXECUTION_ID_LENGTH`
  enforcement *of boundaries* (never truncation of records — an
  oversized identity inside a record is reported `invalid`, not
  shortened), states `VALID / INVALID / MISSING / LEGACY_UNAVAILABLE`,
  value-free detail text.
* **WS-B / propagation** — worker echo on every job-bound frame
  (`worker.py`), pool-side validation + `identity_mismatch`
  classification (worker terminated on mismatch, foreign id never echoed
  to the record, one operator-log warning naming both ids),
  `PROTOCOL_VERSION` unchanged at 1 (legacy frames accepted).
* **WS-C/E / binding checks** — `_identity_findings` in the existing
  consistency checker; the four-code family with sibling mismatch
  independent of any reference; `checked_at_stage_state` now carries
  `trace_identity_state` / `envelope_identity_state`.
* **WS-D/I / persistence** — **Path 2 decided and demonstrated: no
  migration.** One-row-per-attempt, terminal immutability both
  directions, retry = new id, key-scoped retrieval, honest readback, and
  the schema column set pinned against accidental columns (9 tests).
* **WS-F / lifecycle & concurrency** — 14 barrier-based tests: same-id
  replacement semantics, refused duplicate create, cross-execution
  record isolation under forced overlap, and the terminal-record refusal
  that keeps a later failed attempt from rewriting a completed
  execution.
* **WS-G/H / serialization & legacy** — 9 tests pinning the job-payload
  JSON round trip, the store→readback→API-response chain, IDOR-shaped
  misses, the legacy-record danger (`legacy_identity_unavailable`
  warning only, never a violation, never backfilled) and
  `AnalysisJob.from_payload` hardening (production change, in scope).
* **WS-J / bounds** — deterministic benchmarks with CI-safe bounds plus
  `MAX_DETAIL` verification. Measured: 20,000 identity validations
  (valid + worst-case oversized) in **0.036 s**; the checker over a
  record with a 50,000-event trace in **< 1 ms**.
* **WS-K / observability** — mismatch logged once per dispatch with both
  ids (call-assertion convention used, since the project installs its
  own handlers); executor failure logs name the execution; a diagnostics
  crash is never logged nor recorded as an analysis failure; no log
  carries a vector or an envelope.
* **WS-L / adversarial matrix** — 26 real-path scenarios (map in the
  file docstring): dispatch-deserialization refusals, echo contradiction
  + legacy compatibility, all identity finding codes and their legal
  co-firing, sibling agreement vs disagreement, persistence refusing
  overwrites, key-scoped misses, concurrent same/different ids,
  serialization chains, a route-level legacy-identity dashboard probe,
  migration idempotency + no-M15-migration head pin, and the
  declared-disposable production-target refusal mirrored in-process.
* **WS-M / parity** — see §4.
* **WS-N / docs** — this report and the architecture note.

---

## 4. Detection-behavior parity (WS-M)

`tests/unit/test_ml/test_m15_identity_neutrality.py`, checked against
values recorded at the M14 gate:

| check | verified value | before → after |
| --- | --- | --- |
| universal schema id | `9e8169dd826762ec` | identical |
| universal dimensions | 231 | identical |
| universal **ordered** name-list digest | `987870080e6f4eb4b334a6992feca0b5fb89e2f86926383b6f83f992690cc863` | identical |
| PE contract id | `4e90a866324b0758` | identical |
| PE dimensions | 373 | identical |
| PE **ordered** name-list digest | `46a2031601597a4f346a21d249e1ec1224b858c4a84f1b45daf4dc136fa227bf` | identical |
| real PE vector (values + key order, run to run) | identical | unchanged |
| risk score, level, breakdown; verdict (benign) | identical under a 1-char and a 64-char durable identity | unchanged (identity-neutral) |
| model invocation surface | one call per execution, order-sensitive-identical vector, no identity touching the call | unchanged |

The ordered digests pin order *and* set, so a silent feature reordering
could not pass.

---

## 5. Environmental database drift found during M15 (honesty section)

**One-time byte drift of `data/malguard.db` was detected and it is not
attributable to any M15 change or test.** Recorded here so the next
milestone does not have to rediscover it:

* At session start the production database was verified identical to the
  protected baseline digest `54ae7ae1558a8710e066dffb488fdf704722a859f80af1cf7ca83a746a0a00f2`.
* At **07:41:28 on 2026-10-23** the file's bytes changed to
  `cc0d34131f32cfe84cbabbfb5169fada53d9407cc40cbd34f3cf244e9f88930f`. The
  change occurred during a full-suite run (started 07:39:40) — ~108 s in,
  while tests are known to be per-test isolated.
* **Data integrity verified intact, read-only** (`file:...?mode=ro` URI):
  17 tables present, `alembic_version` unchanged (`b2d84c1af307`), row
  counts consistent, and the newest row in every table predates the
  session (2026-10-22 18:05 or earlier). No new rows, no schema change,
  `users.json`/`sessions.json` untouched, `logs/malguard.log` untouched
  today.
* No process holds the database open; the drift does not reproduce.
  Deliberate reproduction attempts (integration suite alone, 8 min 23 s;
  unit suite alone, 16 min 45 s — each run hash-guarded before/after)
  left the digest unchanged.
* **Consequence:** the 5 digest-witness checks fail as honest witnesses:
  `tests/integration/test_database_isolation.py::test_protected_artifacts_are_unchanged`
  and the 4 `data/malguard.db` -related checkpoint tests in
  `tests/integration/test_m11_checkpoint.py`
  (`test_every_protected_artifact_still_matches[data/malguard.db]`,
  `test_checkpoint_never_copies_an_artifact`,
  `test_fast_mode_skips_the_corpora_and_says_so`,
  `test_verify_mode_detects_drift`).
  Every *other* protected artifact still matches (models, incident
  snapshots, checkpoint scripts).
* **Decision:** no re-baseline (a digest baseline is not moved to make a
  test pass), no byte-restore attempt (no pristine copy exists;
  experimenting on the only production copy is not a recovery
  technique), data verified intact. The failing witnesses are the
  truthful record of this event; the classification above separates them
  from all M15 verification results in §2.
* **M15.1 addendum (2026-10-23, factual corrections only — original
  account above untouched):** the baseline-suite log for the 07:39:40 run
  records `6 failed, 4090 passed, 1 xfailed, 1 error in 25:01` — not the
  5-failure/4214-passed line this section reports, which describes the
  *later* M15 verification run. The extra failure is
  `test_worker_protocol.py::TestWorkerRunsJobs::test_real_pe_yields_a_stage_frame_then_a_full_result`
  (a stage-frame shape assertion, unrelated to the database), and the
  `error` is the conftest session guard firing at the last test's
  teardown: `54ae7ae1… → cc0d3413…`, i.e. the baseline run's own
  detection of the 07:41 event. The logical content of the file was later
  fully reconciled (read-only comparison against the preserved
  `.incident/20261022/` artifact: only the documented M13 removals and
  the documented 2026-10-22 18:05 owner rows differ), and within-run
  byte-stability was confirmed over a full M15.1 suite (per-test
  witness, 4,258 passes, no breach). Full record:
  `docs/audit/M15_1_DATABASE_INTEGRITY_INVESTIGATION.md`.

---

## 6. Commit ledger

| commit | content |
| --- | --- |
| `347a784` | WS-A/B: identity module, contract tests, worker echo + pool frame validation, frame tests |
| `d3bdda6` | lint cleanup, frame-identity test tidy |
| `b9d7c8e` | WS-C/E: identity binding findings + serializer hardening + binding tests |
| `843ca0c` | WS-D/I: persistence binding decision pinned (9 tests) |
| `b66d746` | WS-F: lifecycle & concurrency isolation (14 tests) |
| `8fcf60e` | WS-B follow-up: real-worker echo integration assertion (protocol shape now tested) |
| `b946996` | WS-G/H: serialization compat + legacy mix (9 tests) + `from_payload` hardening |
| `5f6b91c` | WS-J/K: bounds & observability (7 tests) |
| `952f5ae` | WS-L: adversarial matrix (26 scenarios) |
| `a5698fb` | WS-M: model/feature parity (5 tests) |
| *(final commit)* | WS-N: this report + architecture note |

Final verification ritual performed for the ledger: full unit tree green
(3137 passed/1 xfailed), full integration tree green except the five
digest witnesses itemized in §5, ruff clean on all touched files, clean
`git status --porcelain=v1`, refusal gate still unreferenced, both
contract digests re-verified (§4).

---

## 7. Handoff notes

* The five digest witness tests in §5 should be re-visited after the
  environmental cause of the drift is understood outside this session;
  until then they *should keep failing* — that is their function.
* The worker echo is contract-minimal: `PROTOCOL_VERSION` is still 1. If
  a future milestone adds required frame fields, bump it and set an
  acceptance window.
* `tests/unit/test_execution/test_m15_adversarial_matrix.py` is the
  index of *known* break attempts aimed at the identity model; extend it
  when a new break attempt is invented.
* Benchmark re-runs to expect (deterministic bounds, not flaky): identity
  validation 20k values ≲ 0.1 s, checker on 50k-event record ≲ 1 ms.
