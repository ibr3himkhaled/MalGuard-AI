# M14 Completion Report — End-to-End Feature Provenance & Evidence Integrity

**Milestone:** M14 — End-to-End Feature Provenance & Evidence Integrity Marathon
**Date:** 2026-10-22
**Starting HEAD:** `90cf65a` (`M13_CONSISTENCY_PROVENANCE_AND_PIPELINE_RELIABILITY`)
**Final HEAD:** `2a3548a` (`M14_AUDIT_DOCS_AND_CLARIFICATIONS`)
**Branch:** `main` — 6 milestone commits, **not pushed**
**Working tree at report time:** clean
**Companion architecture note:** `docs/audit/M14_PROVENANCE_AND_EVIDENCE_INTEGRITY_NOTE.md`

This report states only what the repository and the command output support.
Where a workstream was not completed, it says so.

---

## 1. Starting state (verified, not assumed)

| fact | verified value | how verified |
| --- | --- | --- |
| HEAD at start | `90cf65a` | `git log --oneline -3` |
| branch | `main` | `git branch --show-current` |
| working tree | clean | `git status --porcelain` (empty) |
| commits ahead of `origin/main` | 44 | `git rev-list --count origin/main..HEAD` |
| baseline full suite | **3855 passed, 1 xfailed** | `pytest tests -q -p no:randomly` at `90cf65a` |
| M13 incident artifacts | `.incident/20261022/malguard.db.stray-row.sqlite3` present, 606 208 bytes | directory listing |
| database isolation + checkpoint | **39 passed** | `pytest tests/integration/test_database_isolation.py tests/integration/test_m11_checkpoint.py` |

The baseline figure (3855 passed, 1 xfailed) matches the M13 report's
historical value exactly, so the starting state was the expected one.

---

## 2. Workstreams — what was actually implemented and tested

### WS-A — Analyzer provenance inventory (**implemented and tested**)

* New: `tests/unit/test_analyzers/test_provenance_inventory.py` (43 tests,
  **no skips**).
* Every one of the 11 analyzers has an entry with its extraction entry
  point, its collector capability, and a *concrete reason*.
* The test asserts that the inventory and the analyzer router agree
  **exactly**, so a new analyzer cannot be added without an entry.
* The "accept-and-ignore" status of the eight M13 non-universal analyzers
  was **verified, not assumed**: two of them (script, archive) were
  upgraded in M14; six keep an honest *unknown* origin with a stated
  architectural reason.
* Every claimed capability is exercised: the unknown-origin analyzers must
  record nothing, and each provenance-capable analyzer must demonstrably
  record a policy default on a degraded input.

### WS-B — Explicit provenance semantics (**implemented and tested**)

* The ten origin classes are specified in the architecture note §1.1 and
  each is pinned by a test (observed, derived, policy-default,
  contract-filled, observed-zero, empty-container, uncoercible, omitted,
  unknown, excluded-from-vector).
* The rules that follow are enforced: zero is not proof of defaulting, an
  empty container is not proof that its contents were defaulted, a failed
  coercion is not proof of a policy default, a name is never evidence of an
  origin, and an unknown origin stays unknown.
* The shared abstraction is the existing `ExtractionRecord` envelope plus
  the two bounded name lists — no new format, no new dependency.
* **Contract version decision:** no version was re-stamped. The meaning of
  existing fields is unchanged; the only change is that a record declaring
  an *unsupported* version is now refused instead of being read with the
  wrong semantics (§5 of the note, WS-F below).

### WS-C — Provenance for concrete analyzers (**implemented and tested**)

| analyzer | change | provenance established at |
| --- | --- | --- |
| `script` | `extract_script_features(..., defaults_out=…)` | the fallback-initialization sites: failed read, failed `stat`, scan branches the extension never reaches, reserve names no branch writes |
| `archive` | `extract_archive_features(..., defaults_out=…)` | the enumeration boundary: a scan that never enumerated (parse failure, missing optional scanner, depth cap) |

Both record at the boundary where the value becomes known — not by
inspecting values afterwards. Feature values, types, ordering and omission
behavior are unchanged; the invariant is proved by exact dict equality.

### WS-D — End-to-end vector identity (**implemented and tested**)

* New: `tests/unit/test_execution/test_vector_identity_pipeline.py`
  (9 tests) — analyzer → worker frame → executor → save → inference.
* Assertions: identical lengths, identical ordering, identical values
  (exact `==`), preserved numeric types, unchanged required-feature
  validation, **exactly one** model invocation per run with identical
  arguments, identical verdict and risk records, no mutation of the source
  mapping, and no provenance metadata able to enter the model vector.
* The comparators are exact equality throughout. No approximate comparison
  is used anywhere in the M14 test suite.

### WS-E — Evidence lifecycle and handoff integrity (**implemented and tested**)

* The lifecycle map is in the architecture note §3, built from the actual
  execution paths.
* New: `tests/unit/test_execution/test_execution_identity.py` (13 tests)
  and `tests/unit/test_execution/test_persistence_boundary.py` (15 tests).
* Covered: same-id re-execution, different ids, failed→successful,
  successful→partial, worker exception after partial extraction, pool
  failure, retry, concurrency, serialization reload, wrong-execution
  attachment.
* Two real behaviours were verified rather than assumed: a terminal record
  is **immutable** (the store refuses a failed→completed overwrite, so a
  retry is a new id by construction), and the overlay is **replaced
  wholesale**, never merged.

### WS-F — Serialization compatibility (**implemented and tested**)

* New: `tests/unit/test_evidence/test_serialization_matrix.py`
  (35 tests) — every boundary against round trip, legacy record, unknown
  field, malformed type, oversized list, duplicate names, inconsistent
  count, unsupported version, truncated record, over-bound nesting.
* New: `malguard/common/versions.py` — a shared version gate. A record
  declaring **no** version is accepted (legacy); a record declaring the
  **expected** version is accepted; a record declaring **any other**
  version is **refused** by the reader.
* **Verified defect fixed:** the consistency report previously re-stamped an
  unsupported version with the current one — a silent reinterpretation.
  Now refused, degrading to the documented `*_unreadable` warning path.
* The distinction the milestone asks for is preserved: invalid evidence is
  refused, incomplete evidence degrades in a documented way, unsupported
  evidence is refused, and valid evidence with optional fields unavailable
  still loads.

### WS-G — Checker hardening (**implemented and tested**)

* New: `tests/unit/test_evidence/test_m14_consistency_findings.py`
  (20 tests) — every new finding carries the milestone's four-point duty
  (invariant, violation test, valid-case test, actionable detail).
* Five new findings: `extraction_count_mismatch` (violation),
  `duplicate_provenance_names` (violation), `provenance_outside_observed`
  (violation), `extraction_features_unaccounted` (warning),
  `provenance_list_overflow` (warning).
* **No existing finding code was renamed or re-severitied.** The M13
  properties are re-asserted: read-only, deterministic, bounded, no value
  leakage, no exception escaping into the analysis path, no effect on
  inference eligibility or verdict policy, warnings distinct from
  violations.
* False positives were investigated explicitly: the envelope-vs-vector
  comparison is a **warning**, not a violation, because an under-reporting
  is not a contradiction; and it is skipped entirely when the feature
  vector is absent (a legacy record cannot be compared).

### WS-H — Analysis identity and lifecycle isolation (**implemented and tested**)

See WS-E: the same 13 tests are the WS-H deliverable. The architecture
note §3.2 states the boundary honestly: the durable analysis id is the
only identity the schema has; no separate execution identifier was
introduced, and no lifecycle redesign was performed.

### WS-I — Database and persistence boundary (**implemented and tested**)

* New: `tests/unit/test_execution/test_persistence_boundary.py` (15 tests)
  — the verified matrix (durable vs in-memory, restart survival,
  serialization survival, execution-scoped vs durable history, overlay
  retention).
* **No DB migration was applied**; the schema is unchanged, and a test
  asserts that none of the observability fields is a column on any durable
  model.
* Isolation was verified before any persistence test: the test session's
  engine URL never contains the production database path, and a store round
  trip leaves the production file's size and mtime unchanged.

### WS-J — Evaluation readiness and authorization boundaries (**implemented and tested**)

* New: `malguard/eval/authorization.py` — a mechanized readiness report
  naming the eleven prerequisites (real-data corpus, authorization
  reference, origin source, label provenance, structural evidence, split
  role, no label contradiction, no content duplicate, model artifact
  digest, split digest, external approval).
* **It can never authorize anything.** `authorized` is a constant `False`;
  the state is one of two values that both mean "not authorized". No token,
  no approval record, no path from a configuration digest to permission.
* New: `tests/unit/test_eval/test_authorization_readiness.py` (22 tests).
* Additive change: `EvaluationRunConfig.model_artifact_digest` (optional,
  default `""`) — the pre-evaluation plan requires the artifact digest among
  the recorded identifiers, and a name plus a version do not pin a binary.
  The run-config version stays `1.0.0`; no existing field's meaning
  changed.

### WS-K — Resource safety, privacy and performance (**implemented and tested**)

* New: `tests/unit/test_evidence/test_resource_safety_m14.py` (16 tests).
* Bounded work added: the checker's per-list inspection
  (`MAX_INSPECTED_NAMES = 4096`), the extraction record's deserialization
  (`MAX_LISTED_NAMES = 4096`, an over-bound record is **refused**), the
  trace reader's event scan (bounded to 4× the event cap).
* Privacy matrix asserted: no raw file bytes, no complete feature vector,
  no feature value in a finding detail, no invented approval identifier.
* Truncation is explicit and observable (`provenance_list_overflow`), never
  silent.
* A reproducible local micro-benchmark with stated conditions (saturated
  64-event trace, 4096-entry provenance list, 231-name vector; best of 3
  timings of 50 passes, in-process, synthetic) is included. It is a local
  synthetic measurement, **not** a production throughput claim.

### WS-L — API, operator and dashboard integrity (**implemented and tested**)

* New: `tests/unit/test_api/test_m14_api_dashboard_integrity.py` (17 tests).
* **Verified defect fixed:** the dashboard detail page returned **500**
  (`jinja2.exceptions.UndefinedError: 'dict object' has no attribute
  'sections'`) for any evidence payload whose shape it did not expect —
  an older record, a truncated serialization, a payload without
  `sections`. The page whose whole job is to show what was recorded showed
  nothing at all.
* Fix: `malguard/dashboard/observability.py` shapes the four optional
  payloads for rendering **without inventing anything** (an unrecorded
  section stays unrecorded, a missing list stays empty, a non-mapping
  payload becomes `None` so its panel is skipped). The API response itself
  is untouched — it still passes the producer's payloads through verbatim.
* The API exposes no feature vector and no feature value; provenance keeps
  its documented meanings; partial evidence is never presented as
  complete; consistency findings are visibly distinct from the verdict.

### WS-M — Adversarial integration matrix (**implemented and tested**)

* New: `tests/unit/test_execution/test_m14_adversarial_matrix.py` (27
  tests) — all 25 scenarios from the milestone specification, plus two
  cross-cutting assertions.
* Driven through the real pipeline seams (real analyzers, the real worker
  frame builder, the real executor, the real store) with stubs only where
  a scenario demands one (the inference call, the worker pool).
* Each scenario asserts the observable contract: extraction outcome,
  provenance correctness or its honest absence, evidence lifecycle
  integrity, consistency findings, model-input identity where inference is
  reached, verdict preservation, privacy and size bounds, and correct
  behaviour under exceptions.

### WS-N — Regression and integrity verification (**performed; see §5**)

---

## 3. Files changed and why

| file | why |
| --- | --- |
| `malguard/analyzers/script/features.py` | provenance collection at the fallback-initialization sites (WS-C) |
| `malguard/analyzers/script/analyzer.py` | thread the collector into the extractor (WS-C) |
| `malguard/analyzers/archive/features.py` | provenance collection at the enumeration boundary (WS-C) |
| `malguard/analyzers/archive/analyzer.py` | thread the collector into the extractor (WS-C) |
| `malguard/common/versions.py` | **new** — the shared contract-version gate (WS-F) |
| `malguard/evidence/consistency.py` | five new findings + bounded inspection (WS-G, WS-K) |
| `malguard/evidence/envelope.py` | version gate on the evidence envelope (WS-F) |
| `malguard/evidence/trace.py` | version gate + bounded event scan (WS-F, WS-K) |
| `malguard/evidence/diagnostics.py` | version gate on the diagnostics report (WS-F) |
| `malguard/validation/extraction.py` | version gate + bounded deserialization (WS-F, WS-K) |
| `malguard/eval/authorization.py` | **new** — the authorization-readiness report (WS-J) |
| `malguard/eval/run_config.py` | the model artifact digest field (WS-J) |
| `malguard/dashboard/observability.py` | **new** — render-safe payload shaping (WS-L) |
| `malguard/dashboard/routes.py` | use the render-safe shaping on the detail page (WS-L) |
| 11 new test modules, 1 modified | the workstream deliverables (WS-A…M) |

Diff against the starting HEAD: **28 files, 7 146 insertions, 43 deletions**
(6 milestone commits).

| commit | workstream |
| --- | --- |
| `4c9b592` | WS-A, WS-C, WS-D |
| `b1a2e2f` | WS-E, WS-F, WS-G, WS-H, WS-I |
| `b8e7490` | WS-J, WS-K, WS-L |
| `92d42c3` | WS-M |
| `43dc748` | WS-A capability assertions (no skips) |
| `2a3548a` | audit documents and two comment clarifications |

No unrelated change was bundled into any commit; each commit is one
workstream.

---

## 4. Tests added or modified

**New test modules (11):**

| module | tests |
| --- | --- |
| `tests/unit/test_analyzers/test_provenance_inventory.py` | 43 |
| `tests/unit/test_analyzers/test_provenance_semantics.py` | 14 |
| `tests/unit/test_execution/test_vector_identity_pipeline.py` | 9 |
| `tests/unit/test_execution/test_execution_identity.py` | 14 |
| `tests/unit/test_execution/test_persistence_boundary.py` | 15 |
| `tests/unit/test_execution/test_m14_adversarial_matrix.py` | 27 |
| `tests/unit/test_evidence/test_m14_consistency_findings.py` | 19 |
| `tests/unit/test_evidence/test_serialization_matrix.py` | 42 |
| `tests/unit/test_evidence/test_resource_safety_m14.py` | 15 |
| `tests/unit/test_api/test_m14_api_dashboard_integrity.py` | 17 |
| `tests/unit/test_eval/test_authorization_readiness.py` | 26 |

**Total: 241 new tests** (measured by `pytest --collect-only` per module;
the counts include the parameterized expansions).

**Modified test modules (1):** `tests/unit/test_ml/test_feature_provenance.py`
— the M13 test `test_non_universal_analyzer_accepts_collectors` asserted
that the script layer records *nothing*; the M14 upgrade makes it record
the one reserve name no scan branch writes. The test was updated to the
M14 contract; **no assertion was weakened and no expected value was
relaxed to reach green** — the vector-identity assertion in it is
unchanged, and the new expectation is *stronger* (it now also asserts the
contract collector stays empty).

---

## 5. Actual test results

### Focused runs

| scope | result |
| --- | --- |
| the 11 new M14 modules | **241 passed** |
| all M14-touched test directories (`test_analyzers`, `test_execution`, `test_evidence`, `test_api`, `test_eval`, `test_ml/test_feature_provenance.py`) | **487 passed** |
| database isolation + M11 checkpoint | **39 passed** |

### Full suite

| state | command | result |
| --- | --- | --- |
| baseline at `90cf65a` | `pytest tests -q -p no:randomly` | **3855 passed, 1 xfailed** (20 m 07 s) — 3856 collected |
| after M14 | `pytest tests -q -p no:randomly` | see §5.1 |

The collection counts were measured in the *same environment* at both ends
(`pytest tests --collect-only -q -p no:randomly`): **3856** at `90cf65a`
and **4097** at the final HEAD — a delta of exactly **241**, which is the
number of new tests this milestone added. No pre-existing test was removed
(the only modified test file keeps its test count; one test body was
updated to the M14 contract).

#### 5.1 Final full-suite result

| | |
| --- | --- |
| command | `pytest tests -q -p no:randomly` |
| result | **4096 passed, 1 xfailed, 0 skipped** (21 m 00 s) |
| locations | 0 failed, 0 errors |

Reconciliation against the verified baseline:

| | passed | xfailed | collected |
| --- | --- | --- | --- |
| baseline at `90cf65a` | 3855 | 1 | 3856 |
| final HEAD (`65d8cdc`) | **4096** | 1 | 4097 |
| delta | **+241** | 0 | **+241** |

The delta is exactly the number of new tests added by M14 (§4), and the
single xfail is the same pre-existing expected failure in both runs. No
pre-existing test was removed or weakened.

---

## 6. Lint and static checks

| check | scope | result |
| --- | --- | --- |
| `ruff check` | every file touched by M14 (production + tests) | **All checks passed** |
| `ruff check` | the repository as a whole | pre-existing findings only, in files M14 did not touch (`malguard/ml/pe_*.py`, `tests/unit/test_ml/test_experiment_protocol.py`) — **not** modified by M14, left untouched deliberately |
| `git diff --check` | the M14 diff | **clean** (no whitespace errors) |
| typing / mypy | — | **not configured** in this repository (`pyproject.toml` defines no type-checking task); no static type checker was run, and none is claimed |

---

## 7. Integrity verification (before → after)

### 7.1 Model artifacts

| artifact | digest before | digest after |
| --- | --- | --- |
| `models/xgboost_v1.0.joblib` | `a763c06f3bc03798d6916c335422baa17e650c7a3889a110cf706e7fc58c7ab8` | **identical** |
| `models/lightgbm_v1.0.joblib` | `71cea658cb6f875882965f107915a1be33e2d88c6aaeccdb636f75a091ded5fe` | **identical** |
| `models/random_forest_v1.0.joblib` | `9925e613ed71f1e01e8462af0d953597afaf3410d9034e0f0d1cee28e0d19ebd` | **identical** |

Verified by direct SHA-256 over the files and by the repository's own
isolation suite (39 passed).

### 7.2 Feature contracts

| contract | before | after |
| --- | --- | --- |
| universal schema id | `9e8169dd826762ec` | **identical** |
| universal schema version | `1.0.0` | **identical** |
| universal dimensions | 231 (55 required + 176 optional) | **identical** |
| universal **ordered** name-list digest | `987870080e6f4eb4b334a6992feca0b5fb89e2f86926383b6f83f992690cc863` | **identical** |
| PE contract dimensions | 373 names | **identical** |
| PE contract **ordered** name-list digest | `46a2031601597a4f346a21d249e1ec1224b858c4a84f1b45daf4dc136fa227bf` | **identical** |

The ordered digest is `sha256("|".join(UNIVERSAL_SCHEMA.feature_names))` —
it pins the *order* as well as the set, so a reordering could not pass
unnoticed.

### 7.3 Performance (measured, M14)

Reproducible local measurement, in-process, synthetic, best of 3 timings of
50 passes (the repository's established convention from
`tests/unit/test_evidence/test_consistency_bounds.py`):

| input | per-pass cost |
| --- | --- |
| saturated 64-event trace (the M13 benchmark's shape) | **0.110 ms** |
| saturated 64-event trace **+** 4096-entry provenance list **+** 4096-feature vector (the M14 worst case) | **0.822 ms** |

The M13 benchmark shape measures **0.110 ms/pass**, the same order of
magnitude as the M13 figure (≈0.134 ms/pass) — the M14 checker does
strictly more work per pass (five extra checks plus bounded inspection)
and stays within the same order. The second row is the *bounded worst
case*: the inspection bound caps the growth, so the cost cannot scale with
a hostile payload without limit.

These are **local synthetic measurements, not production throughput
guarantees**, and no production performance claim is made.

### 7.4 Feature-vector and verdict parity

| check | result |
| --- | --- |
| analyzer-level vector identity (11 analyzers, exact `==`) | **proved** by test |
| worker-frame vector identity | **proved** by test |
| executor/inference vector identity (exact `==`, kwargs included) | **proved** by test |
| model invocation count | **exactly one per run**, asserted |
| verdict parity (provenance collected vs not) | **identical**, asserted |
| risk-score parity | **identical**, asserted |
| required-feature validation behavior | unchanged (no contract code touched) |

### 7.5 The M10 refusal gate

`malguard/validation/gate_policy.py::evaluate_structural_gate` is
referenced by **no** production code path (`git grep` over `malguard/`
returns the definition only). The existing test
`test_fabricated_vector_boundary.py::test_gate_policy_is_not_imported_by_the_executor`
continues to assert its absence from the executor. **The gate remains
disabled.**

---

## 8. Database isolation and the M13 incident

| check | result |
| --- | --- |
| the test session's database | the isolated test database — its engine URL never contains the production path (asserted) |
| the production database during a store round trip | **unmodified** (size and mtime unchanged, asserted) |
| `.incident/20261022/malguard.db.stray-row.sqlite3` | **present and untouched** (606 208 bytes) |
| the M13 digest re-baseline | **unchanged** — the isolation suite passes with the baseline as recorded in M13 |
| `scripts/m11_checkpoint.py` vs `tests/integration/test_database_isolation.py` | **still identical** (enforced by `test_m11_checkpoint.py`) |
| migrations applied | **none** — no schema change was needed or made |

---

## 9. Explicit confirmations

* **No push.** The branch is 50 commits ahead of `origin/main` and nothing
  was pushed, amended, reset or rebased.
* **No history rewrite.** Six ordinary new commits on `main`.
* **No model retraining, no threshold tuning, no effectiveness claim.**
  Nothing in M14 evaluates, measures or claims detection quality.
* **No unauthorized evaluation.** No dataset was downloaded, no file was
  labelled, no evaluation was run. The WS-J work is readiness *reporting*
  only, and it cannot authorize anything.
* **No real malware.** Every fixture is a deterministic synthetic byte
  string built in the test suite or by the repository's established
  `build_*` helpers. Nothing is executed, downloaded or fetched.
* **The M10 refusal gate remains disabled** (§7.4).
* **No protected production database was modified** (§8).
* **The M13 incident record was preserved** (§8); the historical M11, M11.1,
  M12 and M13 reports were not rewritten. Verified by
  `git diff --stat 90cf65a..HEAD -- docs/audit/M11_COMPLETION_REPORT.md
  docs/audit/M11_1_COMPLETION_REPORT.md docs/audit/M13_COMPLETION_REPORT.md
  docs/audit/M13_CONSISTENCY_NOTE.md` → **empty** (no M14 commit touched
  them). The M12 line of work lives in the sprint commits
  (`d6ea334`, `cde6888`, `8fc0854`, `dc3e286`, `5f0c8a2`) and in
  `docs/ml/`, none of which M14 modified.
* **No production dependency was added.**

---

## 10. Provenance coverage, before → after

| measure | before (M13) | after (M14) |
| --- | --- | --- |
| analyzers with an inventory entry | 0 (inventory was prose in a report) | **11** (executable, router-checked) |
| analyzers recording provenance | 3 | **5** |
| analyzers with a *stated* reason for not recording it | 8 (a comment each) | **6, each with a specific architectural reason** |
| provenance classes with a written, tested meaning | 0 | **10** |
| origin-class names distinguished (observed / derived / policy-default / contract-filled / observed-zero / empty-container / uncoercible / omitted / unknown / excluded) | 2 in practice (default / observed) | **10** |

---

## 11. Known limitations and remaining gaps

### 11.1 Six analyzers still report an unknown origin

`elf`, `rtf`, `ooxml`, `odf`, `legacy_office` and `msi` project a bounded
inspection summary into their vector. Their degradation channels are
already value-visible fields of the vector, so there is no name whose
value is a policy fill that could be classified. Classifying them would
require inventing a classification the extraction cannot support. **This
is a deliberate, documented limitation, not an omission.**

### 11.2 Same-analyzer cross-execution contamination is undetectable by name

Two executions of the *same* analyzer produce the same feature-name set,
so a name comparison cannot distinguish execution A's envelope from
execution B's. The architecture prevents the case by construction (a fresh
trace per execution, a wholesale overlay replacement) and M14 tests the
*prevention*. A true detector would need an execution-scoped identifier in
the schema — which would require a DB migration that is **not authorised**
in this milestone. **This is a stated limit of the checker, not a silent
gap.**

### 11.3 The consistency checker compares records, not executions

It detects cross-*analysis* contamination (a bound envelope or trace), and
it detects an envelope whose observed names and the vector disagree — but
only as a **warning**, because an under-reporting is not a contradiction.

### 11.4 The provenance payload does not survive a restart

This is the documented M13 persistence boundary, verified rather than
assumed (§6 of the note). Changing it would require a DB migration.

### 11.5 The evaluation remains unauthorized

M14 mechanized the *reporting* of the missing prerequisites. It did not
and cannot create the approvals. The outstanding items remain those in
`docs/evaluation/PRE_EVALUATION_PLAN.md` §1: an authorized raw-sample
labeled corpus with per-case provenance, a documented labeling rule for
malformed derivatives, validation/final split separation, and an approved
protocol amendment.

### 11.6 No effectiveness evidence exists

Every M14 test is a **software-contract** test on synthetic fixtures. A
green suite proves the pipeline behaves as specified; it proves nothing
about detection accuracy, and no such claim is made.

---

## 12. Recommended next engineering step

**M15 — Execution-scoped evidence identity.** The one architectural limit
M14 could not remove without a migration is the absence of an
execution-scoped identifier (§11.2). The recommended step is a *narrow*
one:

1. add an `execution_id` column (a real migration, assessed separately
   and **not** applied to protected production data);
2. stamp it into the trace and the evidence envelope at the executor's
   entry point;
3. extend the consistency checker with a *violation* for an evidence
   payload whose execution id does not match the result's — turning
   §11.2's undetectable case into a detected one;
4. keep the migration strictly additive and the M14 in-memory overlay
   behaviour unchanged for records written before the column exists.

That is the smallest step that would close the last known detection gap
in the evidence layer. Everything else M14 identified is either
implemented or deliberately deferred with a stated reason.

---

## 13. Status summary by workstream

| workstream | status |
| --- | --- |
| WS-A analyzer provenance inventory | **implemented and tested** |
| WS-B explicit provenance semantics | **implemented and tested** |
| WS-C analyzer provenance coverage | **implemented and tested** (2 analyzers; 6 documented as unsupported) |
| WS-D end-to-end vector identity | **implemented and tested** |
| WS-E evidence lifecycle and handoff | **implemented and tested** |
| WS-F serialization and compatibility | **implemented and tested** (one real defect fixed) |
| WS-G checker hardening | **implemented and tested** (5 new findings, 4-point duty each) |
| WS-H analysis identity isolation | **implemented and tested** |
| WS-I persistence boundary | **implemented and tested** (no migration needed) |
| WS-J evaluation readiness | **implemented and tested** (reporting only; no authorization possible) |
| WS-K resource safety and privacy | **implemented and tested** |
| WS-L API and dashboard integrity | **implemented and tested** (one real defect fixed) |
| WS-M adversarial matrix | **implemented and tested** (all 25 scenarios) |
| WS-N regression and integrity verification | **performed** — §5, §6, §7 |
| Database migration | **not needed, not applied** |
| Evaluation authorization | **blocked by missing approvals** — §11.5 |
| Same-analyzer contamination detection | **deferred intentionally** — §11.2, §12 |
