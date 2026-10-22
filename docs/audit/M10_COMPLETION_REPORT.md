# M10 Completion Report — Structural Validation & Detection Boundary Engineering

**Status:** COMPLETED (all workstreams A–J; two real defects found and fixed during
the sprint, both caught by the new tests).
**Baseline:** branch `main`, HEAD `24c79ee` (`M9_5_DETECTION_EFFECTIVENESS_GAP_ANALYSIS`),
clean tree. **Final:** HEAD `M10_5_COMPLETION_REPORT` (report commit on top of
code HEAD `a676592`), clean tree, nothing pushed, nothing amended, linear
history only.

Protected state held throughout: no retraining, no model overwrite, no threshold
change, no verdict-policy change, no held-out-data access, no activation. Model
artifact digests verified unchanged before every milestone commit and at HEAD:

| Artifact | SHA-256 (first 16 hex) |
| --- | --- |
| `lightgbm_v1.0.joblib` | `71cea658cb6f8758` |
| `random_forest_v1.0.joblib` | `9925e613ed71f1e0` |
| `xgboost_v1.0.joblib` | `a763c06f3bc03798` |

Feature contract unchanged and live at HEAD: **231 features / 55 required /
176 optional, version `1.0.0`**.

## 1. What this milestone is

A structural-validation layer now exists as its own package,
`malguard/validation/`, giving every completed analysis three *separate*,
machine-checkable opinions about the uploaded bytes:

1. **Structural validation** (`StructuralValidationResult`) — is this actually a
   well-formed PDF/APK/PE, checked by bounded byte inspection plus a real parser,
   producing per-check evidence with explicit reasons?
2. **Feature-extraction provenance** (`ExtractionRecord`) — which feature names
   were observed, defaulted, or unavailable for this run, contract-versioned,
   carrying *names only* and never touching the numeric vector.
3. **A dry-run refusal gate** (`gate_policy.evaluate_structural_gate`) — a pure,
   deterministic function showing exactly what a pre-inference structural refusal
   would do, deliberately **not wired into production** (see §6).

The sprint's purpose was boundary honesty, not detection improvement, and no
real-file or held-out experiment was run (governance-blocked by design, M9.5).

## 2. Milestones (5 local commits, linear, nothing pushed)

| Commit | Content | Insertions |
| --- | --- | --- |
| `c28ae52` `M10_1_STRUCTURAL_VALIDATION_CONTRACT_AND_FORMAT_VALIDATORS` | WS-A contract + WS-B PDF + WS-C APK/ZIP + WS-D PE validators and their suites | 2,632 |
| `9cf0e39` `M10_2_EXTRACTION_PROVENANCE_ENVELOPE_AND_DRYRUN_GATE_POLICY` | WS-E envelope + WS-F dry-run gate policy + boundary tests | 875 |
| `8070195` `M10_3_PIPELINE_STRUCTURAL_EVIDENCE_AND_EXTRACTION_PROVENANCE_HANDOFF` | WS-G worker → pool → executor → `AnalysisResult` handoff | 389 (+1 changed line) |
| `a676592` `M10_4_ADVERSARIAL_BOUNDARY_MATRIX_AND_RESOURCE_SAFETY_REGRESSIONS` | WS-H adversarial matrix + WS-I resource-safety regressions (+ one real leak fix) | 468 |
| `M10_5_COMPLETION_REPORT` | WS-J this report | — |

Change manifests (from `git show --stat`):

* **M10_1** — `malguard/validation/{__init__,result,pdf,apk,pe}.py` (new package:
  result 257, pdf 473, apk 490, pe 323 lines) +
  `tests/unit/test_validation/{__init__,test_contract,test_pdf_validator,
  test_apk_validator,test_pe_validator}.py`.
* **M10_2** — `malguard/validation/{extraction,gate_policy}.py` +
  `tests/unit/test_validation/{test_extraction_envelope,test_gate_policy,
  test_fabricated_vector_boundary}.py`. 5 files, 875 insertions.
* **M10_3** — `malguard/common/types.py` (+11), `malguard/execution/{contracts,
  executor,pool,worker}.py` (+5/+4/+4/+86) +
  `tests/integration/test_worker_protocol.py` (+55) + new
  `tests/unit/test_execution/test_pipeline_boundary.py` (225 lines). 8 files,
  389 insertions.
* **M10_4** — `malguard/validation/apk.py` (+8: the probe `OSError` fix) +
  `tests/unit/test_validation/{test_adversarial_matrix,test_resource_safety}.py`.
  3 files, 468 insertions.

## 3. The contract (WS-A)

`malguard/validation/result.py` defines the shared vocabulary every format
validator and every consumer speaks:

* **`StructuralStatus`** — `NOT_CHECKED / VALIDATED / INVALID / INDETERMINATE /
  UNSUPPORTED`. Status, not opinion: none of them implies maliciousness or
  benignness (enforced by construction — the record has no such field).
* **`downstream_eligible`** — `True` **only** for `VALIDATED`, enforced in
  `__post_init__` together with the other invariants (an `INVALID` record
  without a failed check is unconstructible; `INDETERMINATE`/`UNSUPPORTED`
  without a `reason` is unconstructible).
* **`CheckOutcome`** — one named check with `passed`/`evidence` (evidence
  bounded at 400 chars, `MAX_EVIDENCE_LENGTH`).
* Listening-vs-ambiguity discipline baked into the vocabulary: *parser
  unavailable* is `UNSUPPORTED` (a capability statement), *input malformed* is
  `INVALID` (an evidence statement), *cannot complete* is `INDETERMINATE`
  (an honesty statement), *no validator ran* is `NOT_CHECKED` (a pipeline
  statement). They are four different answers and never collapse into one.
* Serialized round-trip: `as_dict()` / `from_dict()`, with `from_dict(None)`
  and `from_dict(garbage)` returning `None` rather than a half-built record.

25 contract tests pin the invariants, the round-trip, and the evidence bounds.

## 4. Format validators (WS-B/C/D) and boundary discipline

All check fixtures are locally synthesized (builders live in the test modules); no
real-world sample, no held-out data, no external scanning was used.

### PDF (`pdf.py`)

Bounded byte scanning on the repo's own windows — head `ANALYSIS_WINDOW`
(16 MiB) plus `_TAIL_WINDOW` (1 MiB) — with a coverage rule: if the head and
tail windows do not cover the whole file, the run is `INDETERMINATE`
(`complete=False`) and can never be `VALIDATED`. Checks (each with pass/fail +
bounded evidence):

`pdf_header` (≤1024-byte junk prefix tolerated, as real PDFs carry),
`eof_marker`, `startxref_resolves`, `xref_wellformed` (classic tables; the
free-head rule applies only when a subsection begins at object 0, so
incremental updates validate; 2048-entry / 4-subsection caps emit *passing
bound notes* — capped work, stated in evidence, never a disguised failure),
`trailer_structure` (classic **and** xref-stream styles), `catalog_object`,
plus an `encryption_declared` note (observation only, never an invalidity).

### APK (`apk.py`)

`validate_zip_container`: central-directory presence and well-formedness,
declared entry-count / size / ratio bounds (reusing the existing leakage-policy
settings through a patchable module-level `settings` name), `entry_name_safety`
recorded as provenance notes about *contents*, never container invalidity,
duplicate-entry notes. CRC verification is budgeted:
`_CRC_BUDGET_BYTES` (8 MiB) / `_CRC_MAX_ENTRY` (1 MiB), smallest entries first,
and a spent budget yields a **passing coverage note** ("verified K of N within
budget …") rather than failure or silence. `BadZipFile` → `INVALID` with the
signature-vs-central-directory distinction stated; `ImportError` →
`UNSUPPORTED`; `OSError` → `INDETERMINATE`.

`validate_apk` on top: exact, case-sensitive `AndroidManifest.xml` presence,
uniqueness, AXML magic (`b"\x03\x00\x08\x00"`) within `MANIFEST_READ_BOUND`
(2 MiB). The XML is deliberately **not parsed** — manifest structure is
container evidence, not content interpretation.

### PE (`pe.py`)

Two stages. `_prechecks`: pure bounded byte geometry — `MZ` at 0, ≥64 bytes,
`e_lfanew` ≥ `0x40` with `e_lfanew+4` in bounds, PE signature, COFF header
(`<HHIIIHH`), optional-header magic `0x10B`/`0x20B`, section-table end, raw
pointer ≥ EOF fails while truncated tails are tolerated, and `machine==0`
fails as `machine_declared`. The authoritative stage parses with LIEF
(`None` → `INVALID`; exception → `INDETERMINATE`; `ImportError` →
`UNSUPPORTED` with prechecks retained as partial evidence). Precheck failures
decide the verdict regardless of what any parser later claims.

### Bugs found and fixed while building these (M10_1)

Two defects surfaced as soon as the byte-level fixtures exercised the code:

1. xref position arithmetic read `pos = 4` instead of `pos = len(b"xref\n")`
   (5, not 4 — the offset after the literal token). Caught by the xref-stream
   fixture.
2. The COFF struct layout was unpacked as `<HHIII` — six fields — while the
   real COFF header has seven `<HHIIIHH`, mis-aligning every subsequent
   precheck on real PE geometry. Caught by the synthesized PE that LIEF
   genuinely parses.
3. Two more were caught in review of the same workstream: `e_lfanew` was
   required `> 0x44` instead of `>= 0x40` (rejecting a legal minimal PE), and
   the section-table check could pass without ever running its own bound
   assertion.

All fixed before commit `c28ae52`; the corresponding tests fail without the
fixes.

## 5. Provenance envelope and the dry-run gate (WS-E/F)

* **Envelope** (`extraction.py`): `ExtractionStatus COMPLETE/PARTIAL/FAILED` —
  a `FAILED` record is unconstructible without an error note; missing evidence
  and successful extraction remain distinct (`PARTIAL` is honest, not failed).
  The record carries sorted, deduped, disjoint **name sets** — observed /
  defaulted / unavailable — plus `ENVELOPE_VERSION "1"` and a
  `validation_ref` (`"<format>:<status>"`). The numeric vector passed to
  inference is never touched; a field-equivalence test asserts the worker's
  result-frame features equal the analyzer's direct return value.
  The envelope's `unavailable_names` was cross-checked against the schema
  gate's zero-filled set for a fabricated-vector case: same holes, two
  independent statements (9 tests in `test_fabricated_vector_boundary.py`,
  reproducing the live-verified `b"%PDF-1.4\n"` → 193 contract keys / all 55
  required present behavior without claiming it is *real* evidence).
* **Dry-run gate** (`gate_policy.py`): a pure function
  `evaluate_structural_gate(...) → allow | would_refuse | not_evaluable` plus
  the documented `FABRICATED_VECTOR_RISK_TYPES` list. It is deliberately
  **not imported by any production module**; the pin is a source-scan test
  asserting the module/function names are absent from the executor, pool,
  worker, contracts, inference, engine, file-type detector, and all three
  analyzers. `docs/evaluation/REFUSAL_GATE_DECISION_MEMO.md` remains the
  controlling memo: the M9.2 fabricated-vector limitation does **not** get a
  production refusal gate in this sprint; the mechanism is testable and
  isolated, the activation decision is still **outstanding**.

## 6. Pipeline handoff (WS-G)

Additive only; no existing field was repurposed, and behavior for every
existing consumer is unchanged:

* `worker.run_job` — after feature extraction, resolves the per-format
  validator via a lazy `module:attr` lookup (`_FORMAT_VALIDATORS`), runs it,
  and attaches two new keys to the successful result frame: `structural`
  (serialized `StructuralValidationResult`) and `extraction` (serialized
  `ExtractionRecord`). A format without a validator gets an explicit
  `NOT_CHECKED` record — absence of validation is evidence about the
  pipeline, never silently collapsed into success. A validation-stage crash
  becomes a synthetic `INDETERMINATE` dict; the analysis itself never fails
  because evidence production broke.
* `pool` — result frames decode `structural`/`extraction` into new optional
  `WorkerOutcome` fields (type-checked dicts); failure constructors leave
  them `None`. **Failure frames carry no invented evidence.**
* `executor` → `AnalysisResult` — two new optional fields, annotated as
  **in-memory provenance only**: no database schema carries them (the store's
  `_apply_result` is untouched), which is itself part of the outstanding
  activation decision. `_failed_result` leaves both `None`.

Real-subprocess proof: `TestWorkerIntegrityEvidence` runs the actual
`python -m malguard.execution.worker` against a real synthesized PE and
asserts the validated record and envelope arrive across the process boundary
within frame bounds (<10 KB structural, <100 KB envelope), and that an error
frame carries neither key.

## 7. Adversarial matrix and resource safety (WS-H/I)

* **WS-H matrix** (`test_adversarial_matrix.py`, 15 tests, per-format
  parameterized registry): hostile fixtures (a signature claim without
  structure) are `INVALID` for all three formats and name their failed check;
  truncated runs are `INDETERMINATE` with a reason, never quiet passes;
  parser-exception and parser-missing are `INDETERMINATE`/`UNSUPPORTED` and
  *never* `INVALID` (a parser bug is not proof of malformed input);
  feature-schema acceptance and structural validation are independent
  opinions about the same bytes (M9.2, stated generically); a `VALIDATED`
  record carries no benignness semantics by construction; and re-analysis
  after byte mutation produces fresh evidence — no memoized verdicts.
* **WS-I resource safety** (`test_resource_safety.py`, 13 tests): a
  5000-entry xref validates as `VALIDATED` with an explicit bound note and
  capped (generous, explicitly non-benchmark) wall time; a monkeypatched
  16-byte CRC budget yields a passing coverage note, never `INVALID`;
  exception storms (all-zero bytes, all-`0xFF`, noise, `MZ`-only, directory
  paths, nonexistent paths) return honest statuses and never raise out of any
  validator; repeated validation is deterministic (equal checks, equal
  status).

**Real defect caught by WS-I:** `validate_apk`'s zip probe caught only
`BadZipFile`/`ImportError`, so a `PermissionError` on a directory-path input
leaked past the validator boundary. Fixed in commit `a676592` with an
`except OSError → INDETERMINATE` arm. This is the same class of bug WS-I
exists to catch — no input shape may raise past the boundary.

## 8. Structural status → readiness vocabulary map

`malguard/eval/readiness.py` defines `STRUCTURAL_STATES` and requires
`structural_evidence` for the four analytic states in `_EVIDENCE_REQUIRED`.
The M10 result maps onto it as follows (the mapping is documentation for the
future readiness flow, not new production wiring):

| M10 `StructuralStatus` | readiness `structural_status` | Evidence carried |
| --- | --- | --- |
| `VALIDATED` | `structurally_valid` | validator id, complete=True, passing checks |
| `INVALID` | `structurally_malformed` | the failed checks' named evidence |
| `INDETERMINATE` | `truncated` **or** `parseable_but_incomplete` **or** `structurally_malformed` | per case; the record's `reason` string is the `structural_evidence` |
| `UNSUPPORTED` | `unknown` (unless a human asserts otherwise) | missing-parser capability statement |
| `NOT_CHECKED` | `unknown` (or `signature_only` when `signature_only_detection=True`) | "no structural validator ran" |

The boundary principle maps 1:1: parsing a signature is what the *detector*
does and is never structural evidence — which is exactly the
`signature_only_detection` flag in every M10 record.

## 9. Test inventory

166 new tests (all passing, plus the pre-existing 3,493):

| Suite | Tests |
| --- | --- |
| `test_validation/test_contract.py` | 25 |
| `test_validation/test_pdf_validator.py` | 21 |
| `test_validation/test_apk_validator.py` | 23 |
| `test_validation/test_pe_validator.py` | 17 |
| `test_validation/test_extraction_envelope.py` | 17 |
| `test_validation/test_gate_policy.py` | 19 |
| `test_validation/test_fabricated_vector_boundary.py` | 9 |
| `test_validation/test_adversarial_matrix.py` | 15 |
| `test_validation/test_resource_safety.py` | 13 |
| `test_execution/test_pipeline_boundary.py` | 5 |
| `integration/test_worker_protocol.py` (+`TestWorkerIntegrityEvidence`) | 2 |
| **Total** | **166** |

Combined regression at HEAD before this report: **full suite `pytest tests` —
3,659 passed, 1 xfailed** (pre-existing xfail), zero failures, zero errors.
Ruff clean on every touched file (repo-wide pre-existing lint findings
untouched, per sprint convention). M9 characterization suites
(`test_m9_reproducibility.py`, `test_m9_registry_guards.py`, 87 tests) stay
green at every milestone — the unactivated FA-fabricated-vector production
behavior remains exactly as pinned.

## 10. Final checklist — workstream evidence

* [x] **Boundaries named in the sprint exist as code, not prose.**
      `malguard/validation/` package: contract (§3), three format validators
      (§4), envelope + dry-run gate (§5), pipeline handoff (§6).
* [x] **Structural validation is distinct from signature detection.**
      Validators parse container structure with bounded byte checks + real
      parsers; `signature_only_detection` is an explicit field; source-scan
      tests pin `gate_policy` out of all production modules; the readiness
      map keeps `signature_only` outside `_EVIDENCE_REQUIRED` semantics (§8).
* [x] **Validity is not benignness.** No validator result field can carry
      maliciousness; asserted per-format in the matrix (`has_no_malware_
      semantics`) and enforced by construction in the contract (§3, §7).
* [x] **Parser-unavailable is not invalid input.** `UNSUPPORTED` ≠ `INVALID`,
      asserted for both ZIP machinery and LIEF, with prechecks surviving as
      partial evidence (§7).
* [x] **Missing evidence is not success.** `INDETERMINATE`/`NOT_CHECKED`
      records require reasons; pipeline gaps produce explicit `NOT_CHECKED`;
      failure frames carry nothing; CRC budget exhaustion is a stated
      coverage note (§4–§7).
* [x] **Fabricated-vector limitation did NOT get a production refusal gate.**
      Dry-run only, production-pinned by source-scan; controlling memo
      unchanged; activation outstanding (§5, §11).
* [x] **Protected state intact.** Model digests unchanged (header table);
      contract 231/55/176 v1.0.0 verified live at HEAD; thresholds, risk
      weights, verdict policy, labels untouched; no held-out data touched.
* [x] **Resource bounds tested.** Window/budget caps proven to cap work with
      stated evidence, not to fake success (§7).
* [x] **No new dependencies.** Validators use stdlib (`zipfile`, `struct`)
      and the already-present LIEF; nothing added.
* [x] **No real-data experiments.** All fixtures locally synthesized; no
      external scanning; no efficacy claims.
* [x] **Regressions.** Full suite green at HEAD; M9 suites green throughout.
* [x] **Hygiene.** 5 linear local commits, clean tree, nothing pushed, no
      amends/resets/rebases.

## 11. What is deliberately NOT done (still outstanding)

1. **Refusal-gate activation** — the dry-run exists; whether production
   refuses pre-inference on structural evidence remains the open decision of
   `docs/evaluation/REFUSAL_GATE_DECISION_MEMO.md` (unreachable from
   production by pinned absence).
2. **Persistence of the new evidence** — `AnalysisResult.structural_validation`
   / `extraction_provenance` are in-memory only; a schema decision is part of
   the same future activation work.
3. **Formats beyond PDF/APK/PE** — carry explicit `NOT_CHECKED` records;
   validators for other formats are future work.
4. **Real-file effectiveness** — governance-blocked since M9.5 by design; M10
   changed nothing about that authorization boundary and ran no real-file
   experiment.

## 12. Manifest

```
MINOR commits: 5 (4 code + 1 report), all local, linear on main
New code:      malguard/validation/ (7 modules, ~1,880 lines)
Integrations:  worker/pool/executor/contracts/types (additive, in-memory
               provenance only)
New tests:     166 (159 test_validation + 5 test_execution + 2 integration)
Suite:         3,659 passed + 1 xfailed at HEAD
Artifacts:     lightgbm 71cea658cb6f8758 / rf 9925e613ed71f1e0 /
               xgboost a763c06f3bc03798 — unchanged
Contract:      universal v1.0.0 — 231/55/176 — unchanged
Pushes:        none
```
