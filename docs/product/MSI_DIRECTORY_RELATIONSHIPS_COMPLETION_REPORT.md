# MSI Directory Relationship Completion — Validation Report

**Decision:** `MSI_DIRECTORY_RELATIONSHIPS_COMPLETED`
**Date:** 2026-10-19
**Base commit:** `d3a7afc` (`MSI_DIRECTORY_STATIC_ANALYSIS_IMPLEMENTED`)
**Branch:** `main` (local only; nothing pushed)

---

## 1. Scope

Two narrowly scoped completions of the Directory sprint's deferred items, on
top of the twelve existing bounded decoders:

1. **Component.Directory_ and Feature.Directory_ aggregate validation**
   against the validated `DirectoryInventory`.
2. **Absent-vs-empty table distinction** via the database's own `_Tables`
   catalog for the four tables this sprint's status logic touches
   (Directory, Component, Feature, Shortcut); every other table keeps the
   established stream-presence convention unchanged.

Explicitly excluded: FeatureComponents, CreateFolder, additional MSI table
decoding, path resolution, runtime feature selection, ML training, adapter
or database-engine refactors.

## 2. Files changed and purpose

| File | Purpose |
| --- | --- |
| `malguard/analyzers/msi/database.py` | `_declared_tables` catalog reader; `declared` parameter and `empty` outcome on `_table_stream_status`; declared-empty handling in the Directory/Feature/Shortcut and Component decoders; Component.Directory_ / Feature.Directory_ aggregate counts on `FileTableInventory` / `FeatureTableInventory`; empty-aware Shortcut Directory basis; re-ordered orchestrator wiring |
| `malguard/analyzers/msi/features.py` | `shortcut_decoded` / `feature_decoded` / `directory_decoded` now `True` for declared-valid-empty (`status in ("decoded", "empty")`) |
| `tests/unit/test_analyzers/test_msi_database.py` | `declared_empty_tables`, `component_directory_refs`, `feature_directory_refs`, `tables_override` fixture parameters, `_Tables` catalog assembly; 27 new tests |
| `tests/integration/test_msi_real_file_acceptance.py` | `TestRealDirectoryRelationships` for the three genuine packages; feature-inventory allowlist extended |
| `docs/product/MSI_DIRECTORY_RELATIONSHIPS_COMPLETION_REPORT.md` | this report |
| `experiments/msi_directory_relationships.json` | structured validation record |

## 3. How table presence is established

- **Logical source of truth:** the `_Tables` catalog stream. Its decode is a
  direct, documented-layout read (one `i2` string-pool reference per row,
  refcount-free because `_Tables` is not described by `_Columns` — verified
  on all three genuine packages, 29/41/45 rows respectively, catalog does
  not list itself).
- `_declared_tables` returns the casefolded declared-table set, or `None`
  when the stream is absent, oversized (`_MAX_TABLES_CATALOG_BYTES` 256 KiB,
  `_MAX_TABLES_CATALOG_ROWS` 4096), misaligned, or carries an out-of-range
  pool reference. `None` means "no validated logical view".
- `_table_stream_status(reader, logical, declared)` maps outcomes:
  - stream present → `present` (unchanged);
  - stream missing/zero-size **and** `declared` contains the logical name →
    `empty` (the database itself declares the table with zero rows);
  - stream missing/zero-size **and** not declared (or no validated
    catalog) → `absent` (established convention, unchanged);
  - over-budget / unreadable → unchanged.
- The distinction is only claimed where a validated catalog exists; a
  broken catalog falls back to the prior convention rather than inventing
  empty/absent truth.

## 4. Valid empty vs absent

- A declared-empty table yields status `"empty"` with `decoded=True`,
  `rows_read == rows_decoded == keys == 0`, full relationship completeness,
  and **no fabricated rows** (tested directly for Directory and Feature and
  for the Shortcut/Component payloads).
- Empty inventories feed the same aggregates as decoded ones: the Shortcut
  Directory basis for a declared-empty Directory table is `"decoded"` with
  `directory_names_known == 0`, and every shortcut reference is a *proven
  miss* (`unresolved`), never `unavailable`. Same for the Feature basis:
  bare `Shortcut.Target` identifiers become `missing`/resolution misses,
  never `unavailable`.
- A zero-size stream **without** catalog declaration stays `absent`
  (tested with a physical zero-size Directory stream).
- A malformed or out-of-range `_Tables` view can never prove emptiness
  (tested with odd-length and out-of-range-ref catalogs — legacy statuses
  stand).

## 5. Malformed / incomplete `_Tables` / `_Columns`

| Situation | Outcome |
| --- | --- |
| Catalog stream missing | no declared view; legacy stream convention everywhere |
| Catalog odd-length / oversized / > 4096 rows | implied invalid → legacy statuses (`test_oversized_catalog_is_not_trusted`) |
| Catalog reference out of string-pool range | inferred invalid → legacy statuses |
| Table declared, `_Columns` rows present, zero rows | `empty` (schema still validated first) |
| Table declared, `_Columns` schema unsupported (`component` name column bad) | `schema_unsupported`, never `empty` |
| Truncated Component/Feature rows | relationship status `partial`, per-row classification only for retained rows |
| Directory inventory absent / truncated | component/feature relationship `unavailable`, per-reference `unavailable` — never `unresolved` |

## 6. Component.Directory_ outcomes

Aggregate fields on `FileTableInventory` (`component_directory_status`,
detail, `rows_inspected`, resolved / unresolved / ambiguous / absent /
invalid / unavailable counts, `inventory_complete`):

- Per reference: unique match → `resolved`; zero matches against a
  **complete** basis → `unresolved`; duplicate Directory keys → `ambiguous`
  (first-duplicate is never silently chosen); null cell → `absent`
  (Component.Directory_ nullability is not decodable from `_Columns`, so
  nulls are counted honestly as *absent*, not assumed invalid); bad pool
  ref → `invalid`; unusable Directory basis (absent/truncated/unsupported)
  → `unavailable`.
- Relationship-level status: `complete` (all rows classified against a
  usable basis), `partial` (truncated rows), `unavailable` (missing
  Directory_ column or unusable Directory inventory), `unchecked`
  (schema refusal or File-table shared failure — established convention:
  the Component ride-along only reports when the File table decodes).
- Declared-empty Component: `component_status == "empty"`,
  `components_known == 0`; any File.Component_ reference is a proven miss
  against the complete empty basis and the relationship is vacuously
  complete with zero inspected rows.

Real-package results (counts): WiX 55 rows / 55 resolved; Node 2036 / 2036;
Mercurial 40 / 40. Zero unresolved, ambiguous, invalid or unavailable
references in all three; `references_missing == 0` everywhere, consistent
with the File-to-Component cross-check.

## 7. Feature.Directory_ outcomes

Aggregate fields on `FeatureTableInventory` (`directory_relationship_status`
+ detail, `rows_inspected`, resolved / unresolved / ambiguous / absent /
invalid / unavailable, `inventory_complete`), serialized in the existing
feature-inventory payload (no new top-level feature keys):

- Same per-reference classification as Component.Directory_ (resolved /
  unresolved against a complete basis / ambiguous under duplicates /
  absent for nulls / invalid for bad refs / unavailable on an unusable
  basis). A non-string `Directory_` column is `schema_unsupported`
  (feature:directory_column_not_string); a missing column is only a
  relationship `unavailable` — the key inventory survives.
- Truncated Feature rows → `partial`; the pre-existing Feature_Parent fold
  counts and Shortcut.Target resolution behavior are untouched.
- Declared-empty Feature: status `"empty"`, zero rows, basis `{}` returned
  (usable, complete) so downstream shortcut resolution reports honest
  misses, and the relationship is vacuously complete.

Real-package results: WiX 1 row (1 null); Node 7 rows (7 null);
Mercurial 5 rows (1 resolved, 4 null). Clarity: WiX/Node author every
Feature with a null `Directory_`; that is a null reference counted as
`absent`, not an error and not a risk observation.

## 8. Shortcut behavior changes

Only the basis-handling changed, exactly as required for the empty
distinction: a Directory inventory with status `decoded` **or** `empty`
(and not truncated) is a usable basis; truncated → basis `None` →
`unavailable` (unchanged). `SHORTCUT_STATUSES` gained `empty`; an empty
declared Shortcut table decodes with zero rows and full vocabulary
compliance. Target categories, `[#filekey]` resolution, WkDir/Directory
statuses, and feature-target resolution semantics are unchanged, verified
by the existing 11 shortcut unit tests plus the new empty-basis tests.

## 9. Exact test and lint results

| Suite | Result |
| --- | --- |
| `tests/unit/test_analyzers/test_msi_database.py` | **206 passed** (179 previous + 27 new) |
| `tests/integration/test_msi_real_file_acceptance.py` | **47 passed** (45 previous + 2 new) |
| Regression: `test_msi_analyzer.py` + `test_msi_validation.py` + `test_compatibility_matrix.py` + `test_capability_routing.py` | **144 passed** |
| FastAPI subset: `test_upload_progress.py` + `test_analysis_workflow.py` | **23 passed** |
| Ruff on all five touched files | **All checks passed** (1 auto-fixed unused variable) |

## 10. Genuine-package validation summary

| Package | Tables present (validated `_Tables` view) | Component.Directory_ | Feature.Directory_ |
| --- | --- | --- | --- |
| WiX Toolset | 29 logical tables; no Shortcut, no ServiceInstall/ServiceControl | complete, 55/55 resolved | complete, 1 row: 1 absent (null), 0 resolved |
| Node.js | 41 logical tables | complete, 2036/2036 resolved | complete, 7 rows: 7 absent |
| Mercurial | 45 logical tables | complete, 40/40 resolved | complete, 5 rows: 1 resolved, 4 absent |

All three: Directory/Shortcut/File basis states match the previous sprint's
records exactly (e.g. Node/Mercurial shortcut dir-refs 4/4 resolved; Mercurial
3 bare-feature targets resolve through the non-empty Feature table). Every
legitimately absent table (WiX Shortcut, service tables in all three)
reports the unchanged absent status — no table was reclassified empty
because a stream was missing.

## 11. Known limitations

- Extrapolated emptiness: the `_Tables` catalog is present in all modern
  packages we inspected; databases without one keep the documented
  zero-size-stream convention (absent), so an empty table in such a
  database would be reported absent — an honest, bounded view, not a
  table-row fabrication.
- Pool-level invalid references are exercised indirectly (schema typing
  variants and truncation tests); the `_string_cell` refusal shared with
  every other decoder is the same code path its sibling tables test.
- `_Columns` carries no nullability metadata: null Directory_ cells are
  counted `absent` without claiming the schema permitted them.
- Component ride-along reporting still only occurs when the File table
  decodes (established file-sprint convention, preserved).
- `_MAX_TABLES_CATALOG_ROWS`/`_BYTES` are analyzer limits, not documented
  MSI maxima (mirrors the Directory-key 128 bound).

## 12. Policy confirmations

- **No filesystem, registry or Windows Installer state was accessed**; no
  path was constructed or joined; no property (SourceDir, TARGETDIR, folder
  identifiers) was evaluated; nothing was extracted or executed.
- **No risk weights were added** and no existing weight changed: relationship
  counts, empty/absent statuses and schema states are metadata-quality
  observations only; verdict and thresholds are untouched. Neither feature
  key adds a "risk"/"verdict" key (asserted in tests).
- **Model artifacts byte-identical** (SHA-256, re-verified this sprint):
  xgboost `a763c06f…cf706e7fc58c7ab8`, lightgbm
  `71cea658…a091ded5fe`, random_forest `9925e613…e28e0d19eb`
  (`models/*_v1.0.joblib`). No training, no activation changes, no
  inference-compatibility change; the ML-capability regression set passes
  and MSI remains static-only.
- **Be honest about the limits**: an unresolved relationship, an empty
  table, an absent table, a duplicate key or a null reference is never
  evidence of malware; the verdict layer is unchanged.
- **No raw identifiers published**: component names, feature keys,
  directory keys, DefaultDir text and string-pool contents stayed internal;
  payload allowlists were extended and re-asserted (allowlist tests updated
  to cover the new aggregate fields).
- **No samples or binaries committed**; the genuine WiX/Node/Mercurial
  packages remain outside the repository.
- **Nothing was pushed**: this sprint is local-only,
  `main…origin/main [ahead 1]` before the commit, still at the content
  described below after it.
