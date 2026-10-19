# MSI FeatureComponents Static Analysis — Validation Report

**Decision:** `MSI_FEATURE_COMPONENTS_STATIC_ANALYSIS_IMPLEMENTED`
**Date:** 2026-10-20
**Base commit:** `d527b51` (`MSI_DIRECTORY_RELATIONSHIPS_COMPLETED`)
**Branch:** `main` (local only; nothing pushed)

---

## 1. Scope

One new bounded logical-table decoder on top of the twelve existing ones:

- **FeatureComponents association decoding** — the documented
  Feature↔Component table is read through the existing validated CFB /
  string-pool / `_Columns` infrastructure, its `(Feature_, Component_)`
  references are resolved against the already-decoded Feature key
  inventory and Component primary-key inventory, and duplicate pairs,
  duplicate primary keys and partial bases are reported honestly.

Explicitly excluded: Feature selection / installation-level evaluation,
runtime installation modelling, CreateFolder, Icon, and other MSI
table families, path construction, filesystem/registry access, ML
training, adapter refactors.

## 2. Files changed and purpose

| File | Purpose |
| --- | --- |
| `malguard/analyzers/msi/database.py` | `FEATURE_COMPONENTS_STATUSES` vocabulary; `FeatureComponentsInventory` dataclass + payload; `_decode_feature_components` (bounded association decoder); `_MAX_FEATURE_COMPONENTS_BYTES` (256 KiB) / `_MAX_FEATURE_COMPONENTS_ROWS` (8192) / reader cap; `_decode_component_table` extended to 4-tuple with internal Component key fold-counts (backs duplicate-Component-key ambiguity); orchestrator wiring (decode order: after Feature decode, `feature_components` threaded into `DatabaseInventory` after `shortcuts`) |
| `malguard/analyzers/msi/package.py` | `MsiSummary.feature_components_attempted/status/detail/inventory` fields + wiring |
| `malguard/analyzers/msi/features.py` | five feature keys: `feature_components_attempted/status/decoded/inventory` (`decoded` = `status in ("decoded", "empty")`) |
| `tests/unit/test_analyzers/test_msi_database.py` | `feature_components_rows` / `feature_components_columns` fixture parameters (with `None` → null-cell writes), declared-empty FeatureComponents spec entry; 19 new tests |
| `tests/integration/test_msi_real_file_acceptance.py` | `TestRealFeatureComponents` for the three genuine packages (2 tests) |
| `docs/product/MSI_FEATURE_COMPONENTS_STATIC_ANALYSIS_REPORT.md` | this report |
| `experiments/msi_feature_components.json` | structured validation record |

## 3. How the table is decoded (existing infrastructure, reused)

- Presence: `_table_stream_status(reader, "featurecomponents", declared)`
  — the same `_Tables`-catalog-backed mechanism from the previous
  sprint. A declared table with no row stream is `empty`; an undeclared
  one is `feature_components_table_absent`; unreadable / over-budget
  streams fail with their existing statuses. A zero-size stream alone
  never proves emptiness.
- Schema: `_table_schema(strings, blocks, "featurecomponents")` from the
  validated `_Columns` metadata. Both `Feature_` and `Component_` must
  be present and string-typed; either violation is
  `schema_unsupported` with an explicit detail
  (`fc:feature_column_missing_or_not_string` /
  `fc:component_column_missing_or_not_string`) and **no rows are ever
  read from a schema the analyzer cannot validate**.
- Rows: existing `_decode_table_cells` row/width decoding; existing
  `_string_cell` pool-reference validation (raw `0` = null cell,
  out-of-range references are malformed evidence).
- Reference bases:
  - **Feature basis** — the internal Feature key fold-counts handed down
    from the validated Feature decode (`None` when that decode is
    absent, truncated or unusable: a truncated decode can never support
    definitive claims).
  - **Component basis** — one reuse of `_decode_component_table` (the
    same bounded read the Shortcut decoder performs), now additionally
    returning internal Component key fold-counts; a truncated Component
    table is likewise never a usable basis.
  - Duplicate primary keys in either basis make matching references
    `ambiguous` (no silent first-key choice).
- Row classification (aggregate only, deterministic):
  - any required-identifier cell null or unreadable → the per-reference
    `*_invalid` counters increment and the row lands in `rows_invalid`
    (never classified, never silently discarded);
  - any reference against an unusable basis → `rows_unavailable_basis`
    (absence can never be claimed from an incomplete inventory);
  - any ambiguous reference → `pairs_ambiguous`; no resolved reference
    → `pairs_unresolved`; one resolved / other unresolved →
    `pairs_partial`; both resolved → `pairs_resolved`.
- Pairs: `(feature_text.casefold(), component_text.casefold())` keys
  count unique associations exactly once across the processed rows;
  duplicates increment `duplicate_pairs` without inflating
  `unique_pairs`. Nothing beyond folded aggregate counters is retained —
  no pair list is stored or serialized.
- Completeness: `inventory_complete` is `True` only when no rows were
  truncated **and** both reference bases were usable; a declared-empty
  table with zero rows is vacuously complete (there are no references
  to classify) regardless of basis availability, and it carries no
  fabricated counts.

## 4. Duplicate and partial-inventory semantics

- Duplicate (`Feature_, Component_)` rows → counted as duplicate
  evidence, never merged into distinct relationships and never dropped.
- Duplicate Feature or Component primary keys → every reference to such
  a key is `ambiguous`; the underlying duplicate-key status is preserved
  rather than resolved arbitrarily.
- Partial (truncated, absent, unsupported) Feature or Component
  inventories → all rows referencing that side are
  `rows_unavailable_basis` / `*_references_unavailable`; **no missing
  key is ever reported as definitively `unresolved` on a partial basis**.
- Missing vs valid-empty vs malformed vs unsupported table states remain
  distinct through the inherited `_Tables`/`_Columns` statuses.

## 5. Output contract and privacy

Serialized via `feature_components_inventory`
(`FeatureComponentsInventory.as_payload()`): status, detail, decoded,
`rows_read`, `rows_decoded`, `rows_invalid`, `rows_truncated`,
`unique_pairs`, `duplicate_pairs`, `feature_references_*` (resolved /
unresolved / ambiguous / unavailable / invalid), `component_references_*`
(same five), `pairs_resolved` / `pairs_partial` / `pairs_unresolved` /
`pairs_ambiguous`, `rows_unavailable_basis`, `inventory_complete`.

Never serialized, in any path: Feature keys, Component names or GUIDs,
raw FeatureComponents pairs, arbitrary string-pool contents, raw table
rows. The unit suite asserts the exact payload key set on synthetic
fixtures and an identifier-free payload on the genuine 2037-row Node
database.

No risk weights, no score/verdict changes, no new risk keys: the
FeatureComponents result flows only through the existing `features`
extraction as structural metadata.

## 6. Resource limits

| Limit | Value | Enforcement |
| --- | --- | --- |
| FeatureComponents reader stream cap | 256 KiB | `_READER_CAPS["featurecomponents"]` (over-budget → `limit_exceeded`) |
| Maximum FeatureComponents rows | 8192 | excess rows truncate → `rows_truncated=True`, `inventory_complete=False` |
| Feature basis | existing Feature decode basis (truncated → `None`) | inherited |
| Component basis | existing Component decode (truncated → unusable) | inherited |
| Duplicate-pair tracking | bounded by processed rows (≤ 8192 folded keys) | structurally bounded |

Row-cap monkeypatches were exercised with `try/finally` restore; both
CFB sector layouts (512 B and 4 KiB) and both FAT/mini-FAT paths decode
the table identically (dedicated layout test).

## 7. Genuine-package results (out-of-repo corpus, decode-only)

All three packages declare FeatureComponents in their validated `_Tables`
catalogs. Every figure below was produced by the merged decoder on the
real files; no row was assumed.

| Package | Status | Rows decoded | Unique pairs | Duplicate pairs | Feature refs resolved | Component refs resolved | Pairs resolved | Other outcomes | Complete |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `wix-cli-x64.msi` | decoded | 55 | 55 | 0 | 55 | 55 | 55 | 0 of every kind | yes |
| `node-v22.23.3-x64.msi` | decoded | 2037 | 2037 | 0 | 2037 | 2037 | 2037 | 0 of every kind | yes |
| `mercurial-1.6.2.msi` | decoded | 40 | 40 | 0 | 40 | 40 | 40 | 0 of every kind | yes |

Notes: the genuine packages contain no duplicate association pairs and
no duplicate Feature/Component primary keys; WiX packs all 55
associations under its single declared Feature, so one Feature key
legitimately resolves many rows. Existing inventories (File→Component,
Component.Directory_, Feature.Directory_, Shortcut resolution) verified
unchanged on all three.

## 8. Test results (all executed in this sprint)

| Suite | File | Result |
| --- | --- | --- |
| Synthetic database unit tests | `tests/unit/test_analyzers/test_msi_database.py` | **225 passed** (206 previous + **19 new** FeatureComponents tests) |
| Genuine-file acceptance | `tests/integration/test_msi_real_file_acceptance.py` | **49 passed** (47 previous + **2 new**) |
| Regression (analyzer/validation/ML compatibility/routing) | `test_msi_analyzer.py`, `test_msi_validation.py`, `test_compatibility_matrix.py`, `test_capability_routing.py` | **144 passed** |
| FastAPI subset (upload progress, analysis workflow) | `test_upload_progress.py`, `test_analysis_workflow.py` | **23 passed** |
| Ruff | all five touched files | **clean** |

New synthetic coverage highlights: full classification, forward
FeatureComponent→Feature resolution, null-cell malformed rows counted
once and never classified, declared-empty (independent of basis
availability), three `schema_unsupported` variants, absent/partial
Feature and Component bases never fabricating `unresolved`, duplicate
Feature PK and duplicate Component PK ambiguity, duplicate-pair
accounting, row-cap truncation, exact payload key-set and
identifier-non-leakage assertions, CFB v3/v4 + mangled-name layouts,
shared pool-failure mirroring, and the FastAPI wiring round-trip.

## 9. Risk / ML policy compliance

- No risk weights were added for table presence, row counts, unique
  pairs, duplicates, unresolved/ambiguous/partial references, empty or
  malformed tables — structural observations only, verdict stays
  inconclusive on structure alone.
- No Feature selection, installation level, condition or runtime state
  was evaluated; an association row is never evidence that a Feature or
  Component installs.
- No model training, activation, promotion, threshold or feature-schema
  change; inference compatibility untouched (routing/compatibility
  suites pass; no actual prediction executes for MSI).
- Model artifacts verified byte-identical this sprint:
  xgboost `a763c06f…cf706e7fc58c7ab8`, lightgbm
  `71cea658…a091ded5fe`, random_forest `9925e613…e28e0d19ebd`.

## 10. Limitations

- FeatureComponents reporting inherits the established convention that
  the Component basis comes from one fresh bounded Component decode; a
  database whose Component table is unreadable reports all Component
  references `unavailable`, never `unresolved`.
- The 8192-row / 256 KiB caps are analyzer limits, not documented MSI
  maxima; oversized genuine tables truncate to `inventory_complete=False`.
- Databases without a readable `_Tables` catalog keep the legacy
  stream-presence convention (absent, not empty).
- Nullability of `Feature_`/`Component_` is not claimed from `_Columns`
  (it carries no nullability metadata); null required-key cells are
  reported as malformed rows, not as "permitted-null" declarations.
- Per-Feature per-Component aggregate counts (optional item) were
  intentionally not implemented: they would add little public value
  beyond `unique_pairs` while increasing identifier-adjacent surface.
- Component-key duplicate ambiguity relies on the internal fold-count
  map added to `_decode_component_table`; its counting is bounded by
  the Component row cap.

## 11. Confirmations

- No MSI was installed, executed or extracted; no msiexec invocation; no
  cabinet, shortcut, directory, registry, service or filesystem
  operation was performed or simulated.
- No Feature selection or Component installation state was evaluated.
- No risk weights, thresholds or verdict logic changed.
- No model artifacts or activation states changed (hashes above).
- No MSI binaries, extracted content or secrets committed; samples stay
  in the out-of-repo validation corpus.
- Nothing pushed; all work is one focused local commit on `main`.
