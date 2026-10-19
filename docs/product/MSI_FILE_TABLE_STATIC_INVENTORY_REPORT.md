# MSI File Table Static Inventory — Validated

**Decision:** `MSI_FILE_TABLE_STATIC_INVENTORY_IMPLEMENTED`
**Date:** 2026-10-19
**Base commit:** `d48fbce` (`MSI_PROPERTY_STATIC_DECODING_IMPLEMENTED`)
**Scope:** bounded, read-only decoding of the MSI `File` table from the
package's actual database records — display filename, extension, declared
size — plus an optional bounded `Component` name cross-check. Not a general
MSI database engine; no embedded payload is read, extracted or executed;
nothing here is a verdict.

## What the decoder now does

`malguard/analyzers/msi/database.py` exposes
`decode_database_inventory(window) -> DatabaseInventory`, returning the
pre-existing `PackageProperties` *and* a new `FileTableInventory`:

- The `File` table is identified by its *real* `_Columns` metadata rows
  (matched by the decoded logical table name), never by byte-string scans
  and never by hard-coded stream names or publisher strings.
- The schema is validated column by column: numbers contiguous, names
  distinct, string-typed cells (`0x800`) are 2-byte pool refs, numeric
  cells' low type byte is their width (`0x02`→2 B, `0x04`→4 B; observed
  as `FileSize`/`Sequence` `0x8104`, `Attributes` `0x9502`). A stream not
  an exact multiple of the validated row width is refused
  (`table_rows_misaligned`), never half-guessed.
- Integer cells are XOR-debiased (`0x8000`/`0x80000000`, raw `0` = null);
  validated against the真 values of three genuine packages (Node's
  `node.exe` row decodes to 86,973,768 declared bytes).
- `FileName` short/long pairs (`SHORT~1.TXT|Fixture ReadMe.txt`) split
  deterministically: the long component is the display name, the short
  component is recorded separately, bounded and sanitized like every
  other text field (control characters stripped, HTML/script-like text
  stays inert data, 256-char cap).
- Components: the `Component` table's name column is decoded into a
  bounded retained set (relationship-only data, never reported); each
  File row's `Component_` reference resolves as `resolved` /
  `unresolved` against it, or stays `unchecked` when the Component table
  is absent or undecodable. Component names/ids never leave the module.

### Allowlisted output per inventory (and nothing else)

Per-row entries (capped sample): `name`, `extension`, `short_name` (only
when a short/long pair existed), `declared_size_bytes`,
`component_status`. Aggregates over all processed rows: `rows_read`,
`rows_decoded`, `rows_invalid`, `complete`, `extension_counts`,
`declared_size_total`, `references_resolved`, `references_missing`.
Deliberately **not** exposed: `File` identifiers, `Version`, `Language`,
`Attributes`, `Sequence`, `ComponentId`/`Directory_`/`Condition`/
`KeyPath`, component names, and anything outside the two tables.

### Limits and partial results

Stream caps: File 8 MiB, Component 4 MiB (over budget ⇒ `limit_exceeded`,
honest, like every other over-budget stream). Processing caps: 20 000
file rows, 60 000 component rows (rows_truncated flags), 128 returned
entries (entries_truncated flags), 256-char filenames, 64 distinct
extensions tracked (`extension_count_overflow` flags the rest into
`__other__`), declared-size aggregate saturating at 2^48
(`declared_size_capped` flags). Partial inventories are labelled:
`complete` refers to row coverage of the validated table; entry/sample
and aggregate caps are separate, explicit flags. A decode failure never
crashes the service or reclassifies a package.

### Statuses

`FILE_TABLE_STATUSES`: `not_attempted`, `decoded`, `streams_absent`,
`file_table_absent`, `unreadable`, `refs_too_wide`, `codepage_unsupported`,
`limit_exceeded`, `schema_unsupported`. Absence is honest: no `File`
stream ⇒ `file_table_absent`, never a fabricated empty inventory.
Component sub-statuses: `unchecked`, `decoded`, `absent`, `unreadable`,
`schema_unsupported`, `limit_exceeded`.

## Structure reused, not duplicated

The same bounded CFB reader, stream-name codec, string-pool parser and
`_Columns` block reader the Property decoder proved in acceptance; the
Property path was re-exposed as `decode_database_inventory(window)`
returning both results, with `decode_package_properties` kept as a
compatibility wrapper. No second CFB parser, no new dependency.

## Genuine-package results (static only; nothing installed)

| Package | File stream | Rows decoded | Complete | Sample cap hit | Declared total | Components (known / resolved / missing) |
|---|---|---|---|---|---|---|
| WiX `wix-cli-x64.msi` | present | 56/56 | yes | no | 20,484,228 | 55 / 56 / 0 |
| Node `node-v22.23.3-x64.msi` | present | 2030/2030 | yes | yes (128 of 2030) | 98,812,487 | 2036 / 2030 / 0 |
| Mercurial `mercurial-1.6.2.msi` | present | 202/202 | yes | yes (128 of 202) | 22,784,173 | 40 / 202 / 0 |

First-entry spot checks from the real data: WiX `wix.exe` 27,568 B
(`resolved`); Node `node.exe` 86,973,768 B; Mercurial `hg.exe` 24,992 B
with the `ReadMe.html` row carrying the synthetic-none short name
`blvg8dge.htm` from the real short/long pair. Extensions counted from the
real databases: WiX `exe 5 / dll 48 / cub 2 / config 1`; Node `js 1061`,
`json 257`, `md 163`, `html 85`, `exe 1`, … 35 distinct; Mercurial
`tmpl 99`, `txt 15`, `mo 10`, `dll 10`, `exe 1`, … 29 distinct. These are
package-declared metadata values — not proof that every listed file is
physically embedded, that installation succeeds, or that any listed file
is malicious — and only values actually decoded from the MSIs were
recorded here.

## Synthetic fixtures (all through the real parser)

The existing CFB fixture builder was extended in place
(`tests/unit/test_analyzers/test_msi_database.py`): `file_rows`
(`(filename, size, component)` triples, `None` = null FileSize) and
`component_rows` interning into the same shared string pool, with
File/Component `_Columns` metadata, per-column widths and streams below
/ above the 4 KiB mini cutoff (both allocation systems). Coverage
(31 new tests; fixture count 58 total):

happy mixed-type decode with exact per-entry values and aggregates;
short/long filenames; unicode; control-character sanitization with
inert `<script>`-like text; oversized names capped; duplicate rows
deterministic; XOR-debiased i4 sizes including `2**31-1` and nulls;
extension case-folding; empty/absent table (`file_table_absent`,
distinguishing absent from undecodable); stream-without-metadata
(`schema_unsupported`); misaligned stream; unsupported column width
(`file:column_type:0x8107`); integer-typed FileName/column refusal;
out-of-range and null refs → invalid rows; row-cap and entry-cap
truncation flags with complete aggregates; distinct-extension overflow;
declared-size saturation; shared pool failures mirroring the property
status; component resolution/missing/absent/malformed/schema/cap
cases; serialization allowlist (entry keys and payload keys fixed,
component names/GUIDs/identifiers never serialized); feature-vector
keys; CFB v4 4096-byte sectors and plain stream-name layouts; FAT-
chained 300-row table; cyclic allocation chain refusal (Property still
decodes); summary wiring with `table_contents_decoded` unchanged.

## Tests (exact counts)

- `tests/unit/test_analyzers/test_msi_database.py`: **58 passed**
  (27 pre-existing + 31 new).
- Real-file gated suite `tests/integration/test_msi_real_file_acceptance.py`:
  **18 passed, 0 skipped** (14 pre-existing + 4 new inventory tests).
- Regression: MSI analyzer unit + MSI integration validation
  (`test_msi_analyzer.py`, `test_msi_validation.py`): **44 passed**.
- Regression: file-type validation bounds **14 passed**; file-type
  detector + analyzer router **24 passed**.
- Analyzer unit package total (17 files): **317 passed**.
- Ruff on all touched files: **All checks passed!**
- FastAPI workflow: exercised by the real-file suite's API tests (upload →
  verdict `inconclusive`, `risk_score 0.0`, ML-refusal message, inference
  spy showing no scored call) — unchanged by the inventory.

## Risk / ML / privacy confirmations

- No descriptor of extensions, sizes, component names, reference counts
  or File/Property contents was added to the risk engine; verdicts and
  thresholds untouched.
- No models trained, activated, promoted or modified; `models/*.joblib`
  hashes byte-identical to the sprint start (see experiments JSON);
  feature schema extended only for the static analyzer; MSI remains
  `static_heuristic` with no possible inference; the no-training
  compatibility guard still records refusals distinctly from real
  inference.
- Property-table semantics unchanged; results identical.
- No unrelated property values, table rows or string-pool contents are
  exposed; the property allowlist is untouched.
- No MSI was installed or executed, no `msiexec` called, no CustomAction
  or payload run; only `_StringPool`, `_StringData`, `_Columns`,
  `Property`, `File` and `Component` stream bodies are ever read; no
  cabinet or embedded payload body was read, extracted or decompressed;
  no network request was made.
- No installer binaries, raw sample data, scratch paths or credentials
  were committed; nothing was pushed to any remote.
