# MSI CreateFolder Static Analysis — Validation Report

**Decision:** `MSI_CREATEFOLDER_STATIC_ANALYSIS_IMPLEMENTED`
**Date:** 2026-10-20
**Base commit:** `db574ff` (`MSI_FEATURE_COMPONENTS_STATIC_ANALYSIS_IMPLEMENTED`)
**Branch:** `main` (local only; nothing pushed)

---

## 1. Scope

One new bounded logical-table decoder on top of the thirteen existing
ones, completing the deferred CreateFolder item from the Directory
relationship sprint:

- **CreateFolder association decoding** — the documented
  Directory↔Component table is read through the existing validated CFB /
  string-pool / `_Columns` infrastructure; its `(Directory_, Component_)`
  references are resolved against the already-decoded Directory key
  inventory and Component primary-key inventory; duplicate pairs,
  duplicate primary keys and partial bases are reported honestly.

Explicitly excluded: CreateFolders/RemoveFolders action simulation,
directory creation or filesystem access, additional MSI table families,
path construction, ML training, database-engine refactors.

## 2. Files changed and purpose

| File | Purpose |
| --- | --- |
| `malguard/analyzers/msi/database.py` | `CREATE_FOLDER_STATUSES` vocabulary; `CreateFolderInventory` dataclass + allowlisted payload; `_decode_create_folder` (bounded decoder); `_MAX_CREATEFOLDER_BYTES` (256 KiB) / `_MAX_CREATEFOLDER_ROWS` (4096) / reader cap; orchestrator wiring (`create_folder` threaded into `DatabaseInventory` after `feature_components`, reusing the orchestrator's already-computed Directory basis decision — no extra Directory reparse) |
| `malguard/analyzers/msi/package.py` | `MsiSummary.create_folder_attempted/status/detail/inventory` fields + wiring |
| `malguard/analyzers/msi/features.py` | extraction keys `create_folder_attempted/status/decoded/inventory` (`decoded` = `status in ("decoded", "empty")`) |
| `tests/unit/test_analyzers/test_msi_database.py` | `createfolder_rows` / `createfolder_columns` fixture parameters (with `None` → null-cell writes), declared-empty CreateFolder spec entry; 21 new tests |
| `tests/integration/test_msi_real_file_acceptance.py` | `TestRealCreateFolder` for the three genuine packages (2 tests) |
| `docs/product/MSI_CREATEFOLDER_STATIC_ANALYSIS_REPORT.md` | this report |
| `experiments/msi_create_folder.json` | structured validation record |

## 3. How the table is decoded (existing infrastructure, reused)

- Presence: `_table_stream_status(reader, "createfolder", declared)` —
  the `_Tables`-catalog-backed mechanism. Declared-with-no-stream is
  `empty`; absent from a trustworthy catalog is
  `create_folder_table_absent`; unreadable / over-budget streams fail
  with their existing statuses. A zero-size stream alone never proves
  emptiness.
- Schema: `_table_schema(strings, blocks, "createfolder")` from the
  validated `_Columns` metadata. Both `Directory_` and `Component_`
  must be present and string-typed; either violation is
  `schema_unsupported` with an explicit detail
  (`cf:directory_column_missing_or_not_string` /
  `cf:component_column_missing_or_not_string`), and **no rows are ever
  read from a schema the analyzer cannot validate**. (Column numbering,
  ordering and type flags are enforced inside `_table_schema`; plugins
  test integer-typed and truncated-column variants.)
- Rows: existing `_decode_table_cells`; existing `_string_cell`
  pool-reference validation (raw `0` = null cell).
- Reference bases:
  - **Directory basis** — the orchestrator's established basis decision
    (`directories._key_counts` when the Directory status is
    decoded/empty and not truncated, else `None`), handed down without
    a second Directory reparse. A declared-empty Directory basis is a
    complete empty dict that proves misses (`unresolved`); `None`
    (absent/truncated/unusable) means references stay `unavailable`.
  - **Component basis** — one reuse of `_decode_component_table` (the
    same bounded read the Shortcut and FeatureComponents decoders
    perform), with internal duplicate-key fold-counts; a truncated
    Component table is never a usable basis.
  - Duplicate primary keys in either basis make matching references
    `ambiguous` (no silent first-key choice).
- Row classification (aggregate only, deterministic):
  - any required-identifier cell null or unreadable →
    per-reference `*_invalid` counters increment and the row lands in
    `rows_invalid` (never classified, never silently discarded);
  - any reference against an unusable basis → `rows_unavailable_basis`;
  - any ambiguous reference → `pairs_ambiguous`; no resolved reference
    → `pairs_unresolved`; one resolved / other unresolved →
    `pairs_partial`; both resolved → `pairs_resolved`.
- Pairs: `(directory_text.casefold(), component_text.casefold())` keys
  count unique associations exactly once across processed rows;
  duplicates increment `duplicate_pairs` without inflating
  `unique_pairs`. Nothing beyond folded aggregate counters is retained —
  no pair list is stored or serialized.
- Table completeness vs relationship availability stay orthogonal:
  `rows_decoded` can be complete while both bases are unusable — in
  that state `decoded=True` stands and `inventory_complete=False`
  reflects only the unusable bases (dedicated test).

## 4. Duplicate and partial-inventory semantics

- Repeated `(Directory_, Component_)` rows → duplicate evidence
  counted, unique count not inflated, evidence never dropped, raw keys
  never exposed.
- Duplicate Directory or Component primary keys → `ambiguous`
  resolution for matching references, never a first-match choice.
- Partial (truncated, absent, unsupported) Directory or Component
  inventories → referencing rows are `rows_unavailable_basis` /
  `*_references_unavailable`; **no unmatched key is ever reported as
  definitively `unresolved` on a partial basis**.
- Missing vs valid-empty vs malformed vs unsupported table states remain
  distinct through the inherited `_Tables`/`_Columns` statuses.

## 5. Output contract and privacy

Serialized via `create_folder_inventory`
(`CreateFolderInventory.as_payload()`): status, detail, decoded,
`rows_read`, `rows_decoded`, `rows_invalid`, `rows_truncated`,
`unique_pairs`, `duplicate_pairs`, `directory_references_*` (resolved /
unresolved / ambiguous / unavailable / invalid), `component_references_*`
(same five), `pairs_resolved` / `pairs_partial` / `pairs_unresolved` /
`pairs_ambiguous`, `rows_unavailable_basis`, `inventory_complete`.

Never serialized in any path: Directory keys, Component names or GUIDs,
raw CreateFolder rows or pairs, paths, arbitrary string-pool contents,
raw table rows. The unit suite asserts the exact payload key set on
synthetic fixtures plus identifier non-leakage; the real-file suite
asserts the Node payload contains only statuses, counts, booleans and a
null detail.

No UI change was needed or made; the summary flows through the existing
bounded `features` extraction as structural metadata. No risk weights,
no score/verdict changes, no new risk keys.

## 6. Resource limits

| Limit | Value | Enforcement |
| --- | --- | --- |
| CreateFolder reader stream cap | 256 KiB | `_READER_CAPS["createfolder"]` |
| Maximum CreateFolder rows | 4096 | excess rows truncate → `rows_truncated=True`, `inventory_complete=False` |
| Directory basis | orchestrator's existing truncated → `None` rule | inherited, zero extra reparses |
| Component basis | existing Component decode (truncated → unusable) | inherited |
| Pair tracking | bounded folded-key dict up to processed rows (≤ 4096) | structurally bounded |

Row-cap monkeypatches exercised with `try/finally` restore; CFB 512 B
and 4 KiB sector layouts and mangled-name layouts decode identically
(dedicated layout test). Allocation is never driven by untrusted row
counts (row streams are read into the existing `_READER_CAPS` budget
enforcement).

## 7. Genuine-package results (out-of-repo corpus, decode-only)

| Package | Result |
| --- | --- |
| `wix-cli-x64.msi` | `create_folder_table_absent` — the trustworthy `_Tables` catalog does not list CreateFolder; no stream exists; zero rows guessed |
| `node-v22.23.3-x64.msi` | declared; schema validated as exactly `[Directory_, Component_]` string columns; **1 row decoded, 1 unique pair, 0 duplicates; Directory_ and Component_ both resolve uniquely; `pairs_resolved=1`; complete** |
| `mercurial-1.6.2.msi` | `create_folder_table_absent` — same honest declared-absence |

No row was assumed or fabricated; the Node row's cells were decoded
through the real pool and resolved against the real 512-row Directory
and 2036-row Component inventories. Existing File→Component,
Component.Directory_, Feature.Directory_, FeatureComponents and Shortcut
results verified unchanged on all three packages.

## 8. Test results (all executed this sprint)

| Suite | File | Result |
| --- | --- | --- |
| Synthetic database unit tests | `tests/unit/test_analyzers/test_msi_database.py` | **246 passed** (225 previous + **21 new**) |
| Genuine-file acceptance | `tests/integration/test_msi_real_file_acceptance.py` | **51 passed** (49 previous + **2 new**) |
| Regression (analyzer/validation/ML compatibility/routing) | `test_msi_analyzer.py`, `test_msi_validation.py`, `test_compatibility_matrix.py`, `test_capability_routing.py` | **144 passed** |
| FastAPI subset (upload progress, analysis workflow) | `test_upload_progress.py`, `test_analysis_workflow.py` | **23 passed** |
| Ruff | all five touched files | **clean** |

New synthetic coverage: full 3-row classification with distinct pairs;
forward references; complete-basis misses (`unresolved` both sides);
null required cells (each column's invalid count separate); absent
(`create_folder_table_absent`); declared-empty (vacuously complete,
no fabricated counts); three `schema_unsupported` variants; Directory
basis absent and truncated (never fabricating `unresolved`); Component
basis truncated; duplicate Directory PK and duplicate Component PK
ambiguity; duplicate-pair accounting; shared Component/Directory
distinct-pair shape; row-cap truncation; exact payload key-set +
identifier-non-leakage; status vocabulary; CFB v3/v4 + mangled-name
layouts; shared pool-failure mirroring; FastAPI wiring round-trip.
Invalid string-pool references, misaligned cells, cyclic allocation
chains and `_Tables`/`_Columns` corruption are covered by the existing
fixture failure-mode tests that the decoder inherits through
`_table_stream_status` / `_table_schema` / `_string_cell`.

## 9. Risk / ML policy compliance

- No risk weights were added for table presence, row counts, pair
  counts, resolution outcomes, duplicate pairs, missing referenced
  tables, valid-empty tables or malformed metadata — structural
  observations only; the verdict stays inconclusive on structure alone.
- No folder was created and no filesystem path was resolved or touched;
  no installer action (CreateFolders, RemoveFolders or otherwise) was
  evaluated or simulated.
- No model training, activation, promotion, threshold, feature-schema or
  compatibility-rule change; MSI remains static-only; routing and
  compatibility suites pass with no actual prediction executing.
- Model artifacts verified byte-identical this sprint: xgboost
  `a763c06f…cf706e7fc58c7ab8`, lightgbm `71cea658…a091ded5fe`,
  random_forest `9925e613…e28e0d19ebd`.

## 10. Limitations

- The 4096-row / 256 KiB caps are analyzer limits, not documented MSI
  maxima; oversized genuine tables truncate to
  `inventory_complete=False`.
- Databases without a readable `_Tables` catalog keep the legacy
  stream-presence convention (absent, not empty).
- The Documented compound-key semantics (Directory_/Component_ as keys
  of the table) are honored for pair-uniqueness; `_Columns` carries no
  key/nullability metadata, so nullability is never claimed and null
  required-key cells report as malformed rows.
- Component basis semantics are shared with FeatureComponents: one fresh
  bounded Component decode; an unreadable Component table yields
  `component_references_unavailable`, never `unresolved`.
- Per-directory aggregate counts were intentionally not exposed: they
  add little public value beyond `unique_pairs` while widening the
  identifier-adjacent surface.

## 11. Confirmations

- No directory was created, opened or removed; no path was constructed
  or resolved; no filesystem, registry, SCM, cabinet or network access
  occurred.
- No MSI was installed, executed or extracted; no msiexec invocation.
- No risk weights, thresholds or verdict logic changed.
- No model artifacts or activation states changed (hashes above).
- No MSI binaries, extracted content or secrets committed; samples stay
  in the out-of-repo validation corpus.
- Nothing pushed; all work is one focused local commit on `main`.
