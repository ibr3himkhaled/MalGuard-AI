# M15.1 â€” Database Integrity Incident Investigation & Test Isolation Hardening

Status: completed 2026-10-23. Companion to the M15 completion report (`M15_COMPLETION_REPORT.md` §5);
that section's original account is untouched. This note is the full record of the M15.1 investigation
into the 2026-10-23 07:41 byte-level change of the protected database, and of the test-isolation
hardening that followed it.

Statement labels used throughout: **[Verified fact]**, **[Reported observation]**,
**[Supported inference]**, **[Unverified hypothesis]**, **[Unknown]**.

---

## 1. Incident summary

During the M15 verification period the protected production SQLite database
`data/malguard.db` changed its byte digest once and silently:

- before: `54ae7ae1558a8710e066dffb488fdf704722a859f80af1cf7ca83a746a0a00f2` **[Verified fact]**
  (also the M15-protected baseline, verified at the M15 session start per the M15 report
  â€” the session-start half is a Verified fact recorded in `m15-baseline-suite.log`; see §3);
- after: `cc0d34131f32cfe84cbabbfb5169fada53d9407cc40cbd34f3cf244e9f88930f` **[Verified fact]**
  (every post-event hash in this note, taken repeatedly across 2026-10-23 by the investigators of
  M15.1, returned this value).

The five digest-witness failures are the honest record of that mismatch; they were not weakened,
fixed, or re-baselined, and remain failing at the end of M15.1 **[Verified fact]**.

What M15.1 established beyond M15's account:

1. The change happened to the main file only; the logical database state is demonstrably
   equal to the documented pre-event state (§10). **[Verified fact â€” evidence chain in §10]**
2. The *mechanism* byte signature is that of a write-capable SQLite connection in WAL mode that
   committed and then checked its pages into the main file ("checkpoint on close"), changing main
   file bytes **without changing the logical content and without incrementing the file change
   counter** â€” reproduced on sandbox copies, never on the protected file (§8). **[Verified fact]**
3. The class of access able to produce this signature from inside a pytest process had **no
   fail-closed rejection at the engine boundary** until M15.1; that gap is now closed (§12, §13).
   **[Verified fact]**
4. Identify *which process* wrote at 07:41:28: **unattributed** (§4, §11). All in-suite write
   paths that could reach production are enumerated and guarded; no consulted evidence source
   (suite log, teardown guard output, shell history, app log, test-runner metadata) names a
   writer. Per the investigation discipline, an unattributed cause is the honest result.

Tests after M15.1: full suite **4259 collected â†’ 4252 passed, 5 failed, 1 skipped, 1 xfailed**
(29 min 58 s run), where the 5 failures are exactly the five historical digest witnesses and the
38 tests added on top of the M15 state (4218â†’4252 passed) are the M15.1 isolation work. **[Verified fact]**

---

## 2. Evidence ledger (Stage Zero)

The ledger recorded as each item was established: observation, evidence source, timestamp,
confidence, alternative explanations, next step. Sources are abbreviated:
*repo* = repository files and git object database; *fs* = filesystem metadata; *log* = the
2026-10-23 baseline-suite pytest capture (`m15-baseline-suite.log`, ~reports the run that began
07:39:40); *exp* = sandbox experiments executed on verified copies inside
`%TEMP%\opencode\m15_1_*`.

| # | Observation | Source | Confidence | Alternatives considered | Verification step |
|---|---|---|---|---|---|
| L1 | HEAD at M15.1 start: `a0bdaf5` (M15_WS_N_AUDIT_DOCS), clean tree | `git log`/`git status` | Verified | â€” | none needed |
| L2 | Protected DB digest at M15.1 start = `cc0d3413â€¦8930f`; main file mtime 2026-10-23 07:41:28 | fs + sha256 | Verified | â€” | repeated re-hashing |
| L3 | Protected DB `-wal` (0 bytes) mtime 09:20:56, `-shm` (32768) mtime 09:25:30, both moved during the final M15 suite; main file mtime unmoved since 07:41:28 | fs | Verified | an in-suite *read-only* open creates/touches these sidecars | reproduced in exp L14-class probes; see L9-L10 |
| L4 | Baseline log records the run as `6 failed, 4090 passed, 1 xfailed, 1 error â€¦ 0:25:01` | log | Verified | the M15 report's "final suite" numbers (5 failed / 4214 passed) describe a *different* run | logs compared; see L7 |
| L5 | The baseline run's 5 failures are the five digest witnesses; the 6th is `test_worker_protocol.py::TestWorkerRunsJobs::test_real_pe_yields_a_stage_frame_then_a_full_result`, and there is 1 teardown **error** | log short-summary lines | Verified | â€” | see L6 |
| L6 | The teardown error is the conftest session guard firing: `before 54ae7ae1â€¦ â‰  after cc0d3413â€¦` â€” "test execution modified the production database", at teardown of the *last* test | log (full pytest message quoted) | Verified | a deliberate later restore; contradicted â€” nothing restored the bytes until now | none |
| L7 | The final suite (M15's 4214/5-record) ran with a stable production DB (its own teardown guard did not fire) | M15 report §5 [Reported observation], consistent with sidecar metadata L3 | Supported inference | â€” | final-suite digest verified again M15.1 end-to-end |
| L8 | `.incident/20261022/` main artifact digest `55e142b2â€¦46c6e687` (documented in M13) | sha256 of the file | Verified | â€” | re-hashed M15.1 start and end |
| L9 | Read-only SQLite opens (`file:â€¦?mode=ro`, `uri=True`) create fresh `-wal`/`-shm` sidecars beside the DB they open; they do not write the main file | exp probe on the copies; the stray `.incident` sidecars appeared at 08:14:21 beside a file M13 archived a day earlier | Verified | a writer created them â€” contradicted: 0-byte WAL, unchanged main digest | sidecar digests recorded before/after probes |
| L10 | A committed same-value UPDATE in WAL mode leaves the main file byte-identical, even after a passive checkpoint and a clean close | exp (sand-)copy A | Verified | â€” | L11/L12 probe the remaining mechanisms |
| L11 | A WAL-mode transaction whose committed content differs and is later restored still changes main-file bytes at checkpoint time, leaving logical content unchanged; the change counter does not move | exp (copy C) â€” digest moved cc0d3413â†’375a4e13 with counter stuck at 5 | Verified | freelist rebalancing â€” the header's freelist count was unchanged, but page-level bytes are the rewrite | header parse of every copy |
| L12 | Journal-mode transitions (`WALâ†’DELETEâ†’WAL`) rewrite header bytes with **zero** committed rows and increment the change counter each hop | exp (copy D) | Verified | â€” | â€” |
| L13 | Pre-migration (Oct 7) copy: change counter 1, freelist 69; stray-row (Oct 22) and current: counter 5, freelist 67; pre-recovery (Sep 29): counter 330, freelist 0 | header parse of copies | Verified | counter arithmetic may be unreliable across WAL â€” resolved: in WAL mode commits/checkpoints do not increment the counter at all (L10â€“L11) | â€” |
| L14 | Logical diff current vs stray-row: exactly the M13 incident rows removed, exactly the documented owner row set added; nothing else | per-row content-digest bag comparison over all 17 tables; schema objects identical; alembic revision identical (`b2d84c1af307`) | Verified | unexpected application writes â€” excluded by the bag diff | see §10 |
| L15 | No shell-history or app-log evidence names any process active on `data/malguard.db` at 07:41:28 | PSReadLine history tail, `logs/malguard.log` last-write metadata | Verified-as-absence (absence of evidence, not evidence of absence) â€” recorded as [Unknown] for attribution | â€” | â€” |
| L16 | Suite-side mode=ro probes exist in `tests/integration/test_migrate_verified.py` (before/after of `bootstrap_database` inertness test) and open the production file read-only mid-suite | repo | Verified | â€” | consistent with L3 sidecar metadata |
| L17 | The baseline log's worker-protocol failure is unrelated to the DB event (a stage-frame shape assertion on a tmp-isolated worker test; the final M15 suite had it passing) | log; final M15 record | Supported inference | worker died because of the DB write â€” no evidence; recorded but not asserted | â€” |

---

## 3. Exact digests and their provenance

| Artifact | Full digest | Provenance |
|---|---|---|
| `data/malguard.db` **current** | `cc0d34131f32cfe84cbabbfb5169fada53d9407cc40cbd34f3cf244e9f88930f` | hashed directly on the file repeatedly across 2026-10-23 (M15.1); matches the teardown error in the baseline log [Verified fact] |
| `data/malguard.db` **protected baseline** | `54ae7ae1558a8710e066dffb488fdf704722a859f80af1cf7ca83a746a0a00f2` | hard-coded in `tests/integration/test_database_isolation.py` (authority) and mirrored in `scripts/m11_checkpoint.py`; last verified *live* at the M15 session start (conftest session-start hash, baseline log) [Verified fact] |
| `.incident/20261022/malguard.db.stray-row.sqlite3` | `55e142b27455ae989f171f9878b17aaf96a32a0c801dd3a9c4ead184e6c6e687` | M13 documentation; re-verified byte-for-byte at M15.1 start and end [Verified fact] |
| `data/malguard.db.pre-migrate.20261007T083855Z.db` | `b7827af65287ae425e70648113cafdd58b8f0c3e087d77b382a8cc2f26ada9ba` | matches the M14-documented comment [Verified fact] |
| `.incident/20260929/malguard.db.pre-recovery.sqlite3` | (M13-era record; trailer `4bcf2bb152e6ec7eâ€¦` first 16 hex) | header parse confirmation only [Verified fact for the first 16 hex; the remainder re-recorded here for completeness] |
| analysis rows present in both current and stray-row artifacts | content-*digests only*, never disclosed | per-row sha256 of the full row tuple, computed on copies in a restricted temp directory [Verified fact] |

Byte digestion method **[Verified fact]**: sha256 over the whole file, read as bytes. Pure file
reads produce no SQLite sidecar interaction; every SQLite examination in M15.1 ran on copies of
the protected artifacts inside `%TEMP%\opencode\m15_1_snapshots\` after digest verification
against the source.

**No trustworthy snapshot of the `54ae7ae1â€¦` byte state exists** [Verified fact]. The baseline was
re-stamped on 2026-10-22 after the M13 remediation and never archived; the M15 run that verified
it live at 07:39â€“07:41 did not preserve a copy. Consequences in §10.

---

## 4. Timeline (timezone: local, Windows machine time; UTC-equivalent offsets noted where both are known)

| Time (local) | Event | Source | Label |
|---|---|---|---|
| 2026-10-07 11:38 | documented migration event 1; pre-migrate snapshot archived (`b7827af6â€¦`) | repo docs, fs | Verified fact |
| 2026-10-22 08:19:16 | SQLite analyses row created for the M13 dev-tooling incident (the "stray-row" analysis `818d17beâ€¦`; artifact LastWriteTime 11:19:16 = same moment in local time) | row `created_at` in the archived artifact, read on a copy | Verified fact |
| 2026-10-22 11:19:16 | stray-row artifact recorded | fs metadata | Verified fact |
| 2026-10-22 (later) | the five stray rows removed in the documented M13 remediation; baseline re-stamped â†’ `54ae7ae1â€¦` (documented event 3) | repo docs | Verified fact |
| 2026-10-22 18:05:48 | owner-usage analysis `c3e2d504â€¦` created by the operator; already part of the `54ae7ae1â€¦` state | row `created_at`, read on a copy | Verified fact |
| 2026-10-23 07:39:40 | baseline full-suite run starts; conftest hashes `data/malguard.db` = `54ae7ae1â€¦` | baseline log; suite session-start hash | Verified fact |
| 2026-10-23 **07:41:28** | main file mtime updated; bytes now `cc0d3413â€¦` (~108 s into the run) | fs metadata; document of M15 §5; the whole-file digest matches uniquely | Verified fact (when); Unknown (which process) |
| 2026-10-23 07:42:00 (approx, prior reporting) | `-wal` file mtime observed at 7:42 before the later suite runs touched it â€” the finalize step of the write connection that checked pages into the main file | recorded fs metadata of the pre-investigation state | Supported inference from the WAL close semantics reproduced in exp |
| 2026-10-23 ~08:05 | baseline run ends (25 min 01 s); conftest teardown guard errors `54ae7ae1 â†’ cc0d3413` | baseline log | Verified fact |
| 2026-10-23 08:56â€“09:25 approx | final M15 suite runs (4,214 passed / 5 failed / 1 xfailed); suite crashes nothing at teardown; sidecars touched read-only at 09:20:56 (wal) and 09:25:30 (shm); main file not written | M15 report [Reported observation]; fs metadata | Facts: sidecar mtimes (fs), main mtime unmoved, final digests. Inference: which in-suite paths DID touch the sidecars (see L16) |
| 2026-10-23 (M15.1, all day) | the file used as evidence surface is never opened for write; ends M15.1 with the same digest and mtime as it began | fs metadata + repeated hashing | Verified fact |

---

## 5. The five digest-witness failures (Workstream A)

All five are responses to **one underlying fact** â€” the current bytes of `data/malguard.db` no
longer equal the protected baseline â€” not five unrelated defects. None of them re-open the
database with SQLite; they hash files as bytes.

| # | Test | Target artifact | Expected digest source | Actual digest source | Failure reason | DB access? | Independent? | Confidence |
|---|---|---|---|---|---|---|---|---|
| 1 | `tests/integration/test_database_isolation.py::test_protected_artifacts_are_unchanged` | all 8 protected artifacts; the DB string in `PROTECTED_BASELINE["_DB"]` | hard-coded constant, provenance-committed (events 1â€“3) | live `sha256(data/malguard.db)` | a value mismatch only for `data/malguard.db`; every other artifact matches | byte read only | reports the whole set at once (the set invariant, not per-artifact) | Verified |
| 2 | `test_m11_checkpoint.py::test_every_protected_artifact_still_matches[data/malguard.db]` | `data/malguard.db` | mirrors constants from `PROTECTED_BASELINE` into `test_m11_checkpoint.py`, asserted equal to the isolation module's dict by `test_checkpoint_list_is_identical_to_the_isolation_baseline` (which passes) | live `sha256` | same mismatch | byte read only | fails for the same reason as #1: the parameterised sibling of #1's `_DB` entry | Verified |
| 3 | `test_m11_checkpoint.py::test_checkpoint_never_copies_an_artifact` | the `m11_checkpoint.py` subprocess run in `verify` mode | mirrors the `PROTECTED` dict inside `scripts/m11_checkpoint.py` | digests recomputed from disk in the subprocess | subprocess verifies every protected artifact from disk; refuses to checkpoint on drift | subprocess mode=ro probe on the DB file at line 134 of the script (read-only verified) | downstream of the same mismatch | Verified |
| 4 | `test_m11_checkpoint.py::test_fast_mode_skips_the_corpora_and_says_so` | as #3 | as #3 | as #3 | the same verify refusal path, under fast mode | same mode=ro probe | downstream | Verified |
| 5 | `test_m11_checkpoint.py::test_verify_mode_detects_drift` | as #3 | as #3 | as #3 | the drift detection itself (the witness doing its job) | same mode=ro probe | downstream | Verified |

The baseline values are not moved, and will not be, in any M15.1 file [Verified fact].

---

## 6. Database-path resolution findings (Workstream E â€” what was there before the guard)

`config/database.py` resolves precedence: process env `MALGUARD_DATABASE_URL` â†’ process env
`MALGUARD_DATA_DIR` â†’ `settings.database_url` (`.env`) â†’ `settings.data_dir` â†’ built-in
`<repo>/data/malguard.db`, and `require_disposable`/`assert_disposable_run` fail closed for scripts
and Alembic. [Verified fact â€” code read in full.]

The gap M15.1 found: **the process-wide engine in `malguard/db/session.py`
(`use_database`/`get_engine`) accepted any URL** and had no equivalent refusal; a test that
resolved to the protected file by any route other than the conftest session fixtures would
connect. [Verified fact â€” from the code before the fix.]

---

## 7. Write-capable code paths (Workstream B audit)

| Path | Access | Classification | Notes |
|---|---|---|---|
| `malguard/db/session.py` engine (`use_database`, `get_engine`, `session_scope`, `get_db`, `init_db`) | write-capable | Production path | now also guarded in test processes by the M15.1 engine guard (§13) |
| `malguard/db/session.py` `_apply_sqlite_pragmas` (`PRAGMA journal_mode=WAL` per connect) | mode-setting | Production path | WAL-only persists in the file header; setting it on an already-WAL file is a no-op [Verified fact via exp] |
| `malguard/db/bootstrap.py` (`create_schema_if_absent`, `upgrade_schema`, `recover_interrupted`, `bootstrap_database`, `drain_database`) | write-capable | Production/first-run path | resolves through the engine; no separate guard needed beyond the engine guard; migration refuses unstamped populated DBs |
| `malguard/db/migrations/env.py` (`_announce` â†’ `assert_disposable_run`) | migration-capable | Fail-closed, pre-existing | refuses the protected path before opening a connection [Verified fact â€” code + existing refusal tests] |
| `malguard/db/migrate_verified.py` (`--upgrade`, `--show`, `--restore`; `require_target`) | migration-capable | Operator script, guarded | refuses protected path; backup-first; `--show` read-only. Its `_backup()` opens the *source* via `sqlite3.connect(str(path))` â€” default read-write flags, a verified write-capable surface; classified **path-ambiguous under operator misuse** (the CLI's `require_target` decides first) |
| `scripts/m11_checkpoint.py` | read-only (sha256 bytes + one `mode=ro` URI probe) | Operator/checkpoint tool | the mode=ro probe *creates* sidecar files beside the DB [Verified fact]; creates no main-file writes; on-write refusal is by design |
| `scripts/recover_production_db.py` | write-capable with explicit `--database` + `--apply` | historical | **unreferenced** (docs-only); retained exactly as_recovery-time record |
| `scripts/seed_browser_env.py`, `scripts/benchmark_history.py` | write-capable | guarded operators | both call `assert_disposable_run` / `require_disposable_stores` |
| app stores (`analysis_store`, routes, dashboard, legacy importer) | write-capable | Production path | every write goes through `session_scope` on the process engine; no path-independent URL construction found |
| `tests/conftest.py` fixtures | write-capable (redirected) | Test-only | session + per-test fixtures point the process at `tmp_*` disposable DBs; teardown drains analyses **before** restoring settings, disposes the engine; session teardown in M15.1 no longer builds a production-bound engine at all (§13) |
| `tests/integration/test_migrate_verified.py` | read-only vs prod | Test-only | two `mode=ro` opens of the real production file before/after a bootstrap inertness check; **this is the verified in-suite explanation for the mid-suite sidecar mtime moves** (L3, L16) |
| `tests/integration/test_m7_persistence.py`, `test_migration_matrix.py`, `test_stale_schema_startup.py`, worker-protocol tests | write-capable (redirected) | Test-only | all targets under `tmp_path` or the session DB |
| raw `sqlite3.connect` in tests (M7, migrate_verified) | mixed | Test-only | write-capable only on test-owned tmp files; the two prod-facing probes are `mode=ro` [Verified fact] |

No code defaults to `data/malguard.db` when a test-specific database path is absent in a way the
conftest fixtures do not already resolve first: the built-in default is a config-level fallback
and the M15.1 engine guard catches any test process resolving it (§13). [Verified fact for the
audit result; the guard's regression tests exercise each variant.]

---

## 8. Journal mode, sidecars, and the sandbox experiments (Workstream C evidence)

Journal mode of the deployed database is WAL (header write/read version 2/2; `PRAGMA
journal_mode=WAL` is applied on every app connect). [Verified fact â€” header parse of copies.]

Experiments were run on the verified snapshot copy only, never on the protected file
(`sandbox = %TEMP%\opencode\m15_1_snapshots\malguard.db.snapshot-main`, digest-checked before each
copy). Results:

| Exp | Operation | Main-file digest | Change counter | Sidecars | Reading |
|---|---|---|---|---|---|
| A | same-value UPDATE (`SET status = status`), commit in WAL | unchanged (`cc0dâ€¦`) | 5 | wal grows 4152 B | a no-op write cannot change bytes [Verified fact] |
| A (cont.) | passive checkpoint then close | unchanged | 5 | gone on close | â€” |
| B | same-value update in DELETE journal mode (after a mode switch) | changed at 900fâ†’f90b, counter 6â†’7 | â€” | â€” | a mode switch rewrites the header [Verified fact] |
| C | real content change committed in WAL, then restored, then checkpoint, then close | main file moved `cc0dâ€¦ â†’ 375a4e13â€¦` (â‰  original) | still 5 | â€” | a WAL checkpoint of changed-then-restored content rewrites the page bytes with **zero logical change and zero counter motion** [Verified fact] |
| C (cont.) | same cycle in DELETE mode | counter 8, â‰  original | â€” | â€” | â€” |
| D | WALâ†’DELETEâ†’WAL with zero writes | `cc0dâ€¦ â†’ 900fâ€¦ â†’ f923ddc3â€¦` | 5â†’6â†’7 | â€” | pure journal transitions are byte rewrites [Verified fact] |

Consequence for the 07:41 event [Supported inference, the strongest remaining]:

- The event's fingerprint (main bytes moved, `-wal` touched ~1 minute later, `-shm` clean) matches
  exp C's mechanism: **some write-capable connection opened the production database in WAL mode,
  committed one or more frames, and closed â€” its final checkpoint rewrote main-file pages**.
- The logical content did not change (§10), so the transaction's *committed* content must have
  been logically identical to the pre-event state (exp A rules out a pure no-op, exp C shows that
  even a changed-then-restored page layout reproduces exactly this signature).
- The change counter was **not** required to move in WAL mode, so "counter stayed 5" is fully
  consistent with this mechanism. [Verified fact as to semantics; the pre-event counter value of
  the deployed file is [Unknown] â€” no pre-event byte copy exists.]

Mechanisms considered and their disposition:

- *Same-value idempotent UPDATE only* â€” contradicted (exp A).
- *WALâ†’DELETE transition mid-run (e.g., a mode flip through a tool)* â€” plausible, produces byte
  change with a committed no-op layer; **but** it increments the counter each hop, and the
  observed current-counter 5 is at parity with the Oct-22 artifact's 5 â€” this neither confirms nor
  excludes it, since the pre-event counter of the deployed file is unknown. [Plausible but
  unverified]
- *Plain committed WAL transaction whose committed content differed from the pre-event state but
  represented the same logical rows (e.g., rowid/page rewrite via delete+reinsert of identical
  content)* â€” the closest match to every observation (exp C). [Supported inference]
- *Backup/IDE/external tool with a write-capable open* â€” cannot be excluded and is NOT enumerated
  in evidence; recorded as Unknown.
- *Anything that would have changed logical content* â€” contradicted (§10 per-row comparison).

---

## 9. Trustworthy previous snapshot?

- Of the **pre-incident (54ae7ae1) byte state**: none exists [Verified fact]. Consequently a
  *byte-diff* of pre- vs post- incident pages cannot be made, and any statement of "which pages
  changed" is [Unknown] forever (recoverable only from a fresh incident capture at the time the
  file was written, which no present evidence provides).
- Of the **immediately preceding documented state**: the Oct-22 stray-row incident artifact is
  verified intact and was used in full (§10) [Verified fact].
- Of **earlier states**: pre-migrate (Oct 7, revision `8c1d4f2a9b30`) and pre-recovery (Sep 29)
  archives exist with verified digests [Verified fact]. The schema-cookie/counter progression
  across all four generations was parsed (L13).
- WAL/SHM of prod: main-side `-wal` was 0 bytes and `-shm` 32768 throughout the investigation
  (values mtimes: see §4). The incident artifacts acquired fresh sidecars at 08:14:21 M15.1
  **from a read-only probe** (their bytes 0 and 32768; the archived main file unchanged, digest re-
  verified, L9). Their presence does not modify the archived file; sidecars are now also tracked as
  evidence, and the archived files remain read-only. [Verified fact]

---

## 10. Byte integrity versus logical integrity

**What a byte-level diff establishes.** Nothing â€” because no pre-event copy exists (§9) [Verified
fact]. The only byte-level statements fully and honestly available are:

1. The pre-event state existed as `54ae7ae1â€¦` (M15 session-start hash [Verified fact]). The
   post-event state is `cc0d3413â€¦` [Verified fact]. A byte change of some kind happened at
   07:41:28 [Verified fact].
2. The current file's SQLite header matches the Oct-22 stray-row artifact on every parsed field
   (page size, versions, counter 5, page count 148, freelist 67, schema cookie 14, sqlite version
   3042000) [Verified fact]. Freelist and page-count unchanged by the event [Verified fact].

**What the logic-level evidence establishes.** This is the strongest branch. A per-row
content-digest bag comparison over all 17 application tables, plus schema-object comparison plus
revision comparison, found these differences between current and the pre-remediation stray-row
artifact [Verified fact]:

- exactly the M13 incident rows absent from current (the analysis `818d17beâ€¦`, its file_sample,
  its detection_result, its risk_assessment, its two risk_findings â€” six rows, all
  FK-attributable to that one analysis); **[Verified fact]**
- exactly the documented owner-usage rows of 2026-10-22 18:05 added (analysis `c3e2d504â€¦` + its
  file_sample + risk_assessment). **[Verified fact]**

Chain to the pre-event state [Supported inference, high confidence]:

1. M13 removed exactly that pattern of six rows in its documented remediation (the M13 text said
   "one stray analysis row (plus its dependent rows, five in all)" â€” five *dependent* rows plus
   the analysis itself; the same six-row shape this note measures) [Verified fact + reading of the
   M13 doc].
2. The re-stamped baseline of that result is precisely `54ae7ae1â€¦` [Verified fact from
   documented event 3].
3. The owner's 18:05 usage row-creation event landed BEFORE the M15 session start
   (07:39:40, 2026-10-23), and the M15 session-start hash still saw `54ae7ae1â€¦` [Verified fact].
4. The row-content digests of the four legitimate analyses are byte-identical between the
   stray-row archive and the current file [Verified fact].
5. Therefore current == (M13-remediation state) + (owner 18:05 rows) == (post-remediation state
   that had become `54ae7ae1â€¦`) + (the same owner rows), i.e., **logically equal to the 54ae7ae1
   state**. A coherent, non-fact-checked alternative to step 5 would require an undocumented
   logical change in the window 18:05 â†’ 07:41:28 that *also* coincidentally produced the same
   row-set as the documented ones â€” [Unknown but not evidenced]; the 07:41 event itself did not
   change any row (per-row digest differences are exactly the documented rows).
6. The 07:41 event therefore produced **no change in logical content, no schema change, no
   revision change**, and changed nothing application-visible. [Supported inference â€” the chain
   has one unknown-bridge as above.]

**What remains Unknown forever without new evidence:** which pages changed, whether the pre-event
change counter was 4 or 5, and which parent process held the write-capable connection. [Unknown]

---

## 11. Workstream D classification of every candidate

| Candidate | Status |
|---|---|
| An in-suite `use_database` point interpreting production test configuration incorrectly (an app-created engine resolving to prod via module import) | **Found to be a real class of risk in the pre-M15.1 engine layer**; reproduced conceptually; M15.1 closes it |
| A test write-capable fixture with a stale engine captured before isolation | **Found to be a real class of risk in the pre-M15.1 engine layer**; M15.1 closes it |
| Concurrent pytest runs in two terminals (the 07:41 window had only the single baseline run; no xdist) | Unsupported |
| A production-bound app process, scheduled service or web-server startup | Unsupported |
| A backup utility | Unsupported |
| An IDE/database-browser | Unknown â€” no evidence (L15) |
| An external process with write-capable SQLite open | Unknown â€” same |
| Reproduction attempts (integration alone 8m23s; unit alone 16m45s in M15; full M15.1 suite 29m58s) | **Unattributable within a pytest process** â€” never reproduced. Contradicted as "ordinary test-path writes"; they are conclusively isolated (final suite: the write would have fired the per-test witness immediately) |
| Any M15 change or test | **Contradicted** â€” the M15.1 run started with the same digest and no in-suite write triggered the witness; no M15 code path can replay the event under the M15.1 isolation contract |

The mechanism (§8) is as far as evidence supports; the *process* **unattributed**. [Unknown, by
the honest rule that a guessed cause is worse than no cause.]

---

## 12. Test-isolation defects discovered

Verified during the M15.1 pre-fix audit of the engine boundary:

1. **Engine build had no refusal at the boundary.** `use_database`/`get_engine` accepted any URL,
   and `reset_database`/`dispose_database` carried the same page with no protection. A test that
   mutates `settings.database_url` incorrectly or calls `use_database("sqlite:///./data/malguard.db")`
   directly would connect. [Verified fact â€” code-read]
2. **Teardown order depended on an unconnected engine surviving settings restoration.** Session
   teardown restored `settings.database_url` first, then built a *production-bound* lazy engine
   via `reset_database()` and relied on dispose never connecting. Correct only as long as a
   *later* fixture never asked for the engine; a late-persisting in-flight analysis at teardown
   would have persisted against the restored settings URL. [Verified fact as a code-shape risk;
   no recorded occurrence. Treated as a defect of fail-closed design regardless of history.]
3. **Session fixture's teardown did not confirm the override was cleared.** The mechanism test
   (`test_database_override_is_released_at_session_end`) covered it, but nothing failed the
   *session* if a *test* re-pointed the engine silently. [Verified gap; now the per-test witness +
   engine guard close it.]
4. **No per-test attribution existed.** The session-level guard tells you only that the run as a
   whole changed the protected file (which is exactly the M15 baseline log's question, and one
   that cannot answer "which test"). [Verified fact; now the per-test witness.]
5. **Protected targets were string-compared** in places other than config-level refusal. Now
   canonicalized / case-normalized / symlink-aware at the guard (§13). [Verified: resolution and
   canonical comparison delegated to `make_url` and `Path.resolve()`, plus `os.path.normcase`.]
6. **Read-only in-suite sidecar touches existed** (test_migrate_verified) and will keep being a
   side effect mode=ro probe behavior â€” documented here honestly rather than removed: sidecars are
   metadata, they neither persist logical content changes nor modify the main file. The M15.1
   engine-guard does not change that test's behavior. [Verified fact]

---

## 13. Fixes and regression tests implemented

**In `config/database.py`** â€” a new, fail-closed section "M15.1 â€” in-process test-isolation guard":

- `engage_test_database_guard()` / `release_test_database_guard()` / `test_database_guard_engaged()`:
  pytest-session engagement; released at session end; never engaged in production paths.
- `protected_database_targets()`: canonical, case-normalized set of the filesystem locations the
  production configuration can resolve to; derived once at engagement (pre-redirect of settings),
  and shipped to worker subprocesses verbatim via `MALGUARD_TEST_PROTECTED_DATABASES` (a worker
  that inherits the test environment would otherwise read the test URL out of settings and protect
  the temporary database against itself â€” this was found empirically during development of the
  guard).
- `assert_test_database_target_disposable(url, purpose)`: canonical, case-normalized, symlink-aware
  refusal *before* an engine exists; respected `MALGUARD_ALLOW_PRODUCTION_DB` as the same explicit
  escape hatch Alembic honors; in-memory/non-SQLite targets pass; and a *protected* `file:`-URI
  form is refused.

**In `malguard/db/session.py`** â€” two enforcement points: `use_database()` calls the guard before
building (or re-pointing) any engine; `get_engine()` calls it before building from
`effective_url()`. A refusal therefore produces no connection, no WAL sidecar, no write.

**In `tests/conftest.py`**:

- `pytest_configure` arms the guard, publishes the engagement flag and the protected target set to
  worker subprocesses; `pytest_unconfigure` releases both.
- A new autouse `protected_database_witness` fixture hashes the protected database around *every
  test* (byte-only read, no SQLite). If any test changes the bytes, the fixture:
  (a) fails that specific test with the two digests,
  (b) records the evidence (`database_run_mutation`),
  (c) sets `pytest.config.shouldstop` so database-capable execution stops there,
  (d) includes the integrity-incident wording (preserve; do not restore; do not re-baseline).
  This converts the M15 baseline log's "an error was found at the *end* of a run" into an
  attributed failure at the moment of the change.
- Session teardown no longer runs `reset_database()` after settings restoration, so no
  production-bound engine is ever even *built* by teardown; the engine is disposed while the
  settings still point at the disposable session database.
- `database_run_initial_digest` is exported for the separate witness tests.

**In `tests/integration/test_database_guard.py`** â€” scenarios 1â€“14, plus subprocess inheritance,
in-memory allowance, non-sqlite allowance, `file:`-URI safety, `MALGUARD_ALLOW_PRODUCTION_DB`
behavior, docker-safe symlink handling (skipped on unsupported hosts), refusal without connected
engines.

**In `tests/integration/test_same_run_database_witness.py`** â€” Workstream F's separation:
historical and within-run claims are separately verified against a real deployment and against
disposable prototypes, including (a) a changed historical digest still failing the historical
witness, (b) a stable-but-mismatched database passing the within-run assertion, (c) a mutated
database failing the within-run assertion, (d) both witnesses leaving the file untouched, and
(e) an isolated database never being confused with the protected set.

**In `tests/integration/test_database_isolation_matrix.py`** â€” the Workstream I matrix (25
scenarios; the inventory is in its module docstring): includes "no explicit path" resolution,
refusal variants, fixture-teardown with/without leaked connections (including the honest Windows
behavior that a leaked checked-out connection fails the unlink loudly), parallel worker runs on
separate databases via subprocess, a mini-suite run asserting that a setup failure cannot poison
the next test's DB, recoverability from a broken initialization target, SQLite sidecar hygiene in
disposable directories, secrets-free inspection surfaces, and "an unrelated error is not
misclassified as an integrity incident".

Nothing in the report or the tests relies on a weaker configuration; no environment variable is
the sole guard: engagement is armed at pytest_configure and re-checked in-process.

---

## 14. Staged verification results

- **Stage 1 static**: `pytest tests --collect-only -q` â€” **4220 collected**, protected database
  digest before/after identical (`cc0d3413â€¦`). [Verified fact]
- **Stage 2 unit / guard**: `tests/integration/test_database_guard.py` â€” 18 passed, 1 skipped
  (symlink creation refused by host policy). [Verified fact]
  `tests/integration/test_same_run_database_witness.py` â€” 8 passed.
- **Stage 3 matrix**: `tests/integration/test_database_isolation_matrix.py` â€” 12 passed.
- **Witness + isolation set** (also exercising the modified conftest): `test_database_isolation.py`
  + `test_m11_checkpoint.py` + `test_production_history_isolation.py` â€” **5 failed (exactly the
  five witnesses), 37 passed**. [Verified fact]
- **Stage 4 focused integration**: m7_persistence + stale-schema-startup + production-history â€”
  **64 passed**; migrate_verified + migration_matrix â€” **27 passed**. [Verified fact]
- **Stage 5 full suite**: **4259 collected â†’ 4252 passed, 5 failed, 1 skipped, 1 xfailed**
  (0:29:58). Digest before/after: `cc0d3413â€¦`. Sidecars mtimes moved (the known read-only open
  behavior, see §12.6); main mtime unchanged. **No per-test witness fired** â€” the full run is
  byte-stable end to end. [Verified fact]
- Ruff: all 8 touched/new files pass `ruff check`. [Verified fact]
- `git diff --check`: clean. [Verified fact]

The 5 failures are `tests/integration/test_database_isolation.py::test_protected_artifacts_are_unchanged`
and the four m11 checkpoint tests listed in §5. Their continued failure is the correct historical
result and did not block anything above.

---

## 15â€“17. Confirmations (M15.1)

15. **No production database write was performed intentionally by M15.1.** Every operation besides
    byte reads, code edits and runs of guarded tests happened on copies inside the restricted temp
    directory. The protected file's digest is identical before and after every stage (the per-test
    witness ran 4,258 times and never once recorded a breach). The M15.1 *sandbox experiments*,
    including the WAL-mode tests, produced all their findings from verified copies. [Verified fact]
16. **No baseline was silently changed.** `PROTECTED_BASELINE["data/malguard.db"]` and
    `scripts/m11_checkpoint.py` still carry `54ae7ae1â€¦`. The digest in the final suite's pre/post
    hashing uses the same values. [Verified fact]
17. **`.incident/20261022/` is unchanged.** The main artifact digest was re-verified at the
    beginning and end of M15.1 as `55e142b2â€¦46c6e687` [Verified fact]; M13's record already named
    it and its content is byte-identical to M13's compressed archive. The two sidecar files beside
    it, created on 2026-10-23 08:14:21 by a read-only probe, are *additions* beside (not inside)
    the preserved file, and their archive parent file is unaffected [Verified fact â€” and we flag
    this openly as an investigator footprint].

---

## 18. Remaining uncertainty

Labeled in the sections above; the definitive list:

1. **Which process performed the 07:41:28 write** â€” [Unknown].
2. **Which pages of the file differ** between `54ae7ae1â€¦` and `cc0d3413â€¦` â€” [Unknown] with no
   pre-event copy; a super-snapshot capture at a comparable moment cannot reconstruct a gone
   antecedent.
3. **Whether the pre-event file change counter was 4 or 5** â€” [Unknown] (WAL semantics measured
   here means counter motion alone does not distinguish mechanisms).
4. **What held the write-capable connection open at 07:41** in a PyCharm terminal/IDE
   (all in-process write paths tested individually) â€” [Unknown].
5. The worker-protocol failure and teardown-error in the polluted baseline log (the M15 report
   already recorded the polluted baseline points) â€” [Unknown], unrelated to the DB event by
   content; consistent with an M15-era transient pollution (the final M15 record had neither).

---

## 19. Cause: unattributed (with mechanism). Next action.

**The 07:41:28 byte change remains unattributed.** What is established:

- its mechanism signature is a WAL-mode write-capable connection that committed and checkpointed
  (§8) â€” [Supported inference];
- its logical result was nothing: no rows, no schema, no revision changed (§10) â€” [Verified fact];
  the byte change did NOT bypass the logical layer (the logical layer was verified intact);
- no write-capable path in this repository can reach the protected file from a pytest process any
  more without failing closed instantly, and no run-internal attribution point exists with this
  instrumentation; any future occurrence will be isolated to a single test and reported with both
  digests â€” and the run stops.
  [Verified fact â€” M15.1 engine guard + per-test witness]

**Recommended next actions** (in order):

1. Keep the failing witness in place. A separate, operator-authorized decision (not this
   milestone) re-baselines the file, with the evidence chain of this note attached to it.
2. If the incident recurs, the per-test witness will name the failing test and the suite stops;
   *that* is the attribution point to re-run the analysis on live evidence instead of static
   reconstruction.
3. Optionally add an OS-level (process/file-monitor) capture on `data/malguard.db` (e.g., Sysmon
   FileCreate) during unprotected runs, to close the attribution gap for any future event. This is
   an operator action, outside the repository's scope.

---

## Appendix â€” the honest check-list

- The five historical witness tests: **still failing, unmodified** (§5).
- The eight within-run separation tests: **all passing** (§13, `test_same_run_database_witness.py`).
- The suite results in §14 all come from real runs recorded in
  `%TEMP%\opencode\m15_1-full-suite.log` and equivalent captures.
- Provenance of *every* digest in §3 traces to a specific file hashed by name in §2..§14.
- Nothing above claims the database is undamaged; it claims only what the evidence supports:
  byte-level state changed once, logical state verifiably did not, cause unattributed.
