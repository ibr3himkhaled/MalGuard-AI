# MSI Media Table & Cabinet Mapping — Validated

**Decision:** `MSI_MEDIA_CABINET_MAPPING_IMPLEMENTED`
**Date:** 2026-10-19
**Base commit:** `72f7f4f` (`MSI_FILE_TABLE_STATIC_INVENTORY_IMPLEMENTED`)
**Scope:** bounded, read-only decoding of the MSI `Media` table from the
package's actual database records — validated `DiskId`/`LastSequence`
boundaries, cabinet-reference classification, and a `File.Sequence` →
`Media.LastSequence` sequence mapping built on the existing File-table
decoder. Not a general MSI database engine; **no cabinet payload was ever
read, extracted, decompressed or validated**; nothing here is a verdict.

## What the decoder now does

`decode_database_inventory(window) -> DatabaseInventory` now returns a
third result, `MediaInventory`, next to the untouched
`PackageProperties` and `FileTableInventory`:

- The `Media` table is identified by its *real* `_Columns` metadata rows
  (matched by the decoded logical table name), never by byte-string
  scans or hard-coded stream names.
- The schema is validated with the same `_table_schema` helper the
  Property/File decoders proved: required columns `DiskId` and
  `LastSequence` must be integer-typed and `Cabinet` string-typed, or
  the inventory reports `schema_unsupported`
  (`media:diskid_column_missing_or_not_type` /
  `media:lastsequence_column_missing_or_not_type` /
  `media:cabinet_column_missing_or_not_type`) — never a guess.
- Real observed schema (all three genuine packages, identical):
  `(DiskId i2, LastSequence i4, DiskPrompt str, Cabinet str,
  VolumeLabel str, Source str)`, 14-byte rows.

### Fields decoded — and fields deliberately excluded

- Decoded: `DiskId`, `LastSequence`, `Cabinet`. That is all.
- **Never exposed:** `DiskPrompt`, `VolumeLabel`, `Source`
  (source paths and unrelated media properties), any other Media
  column, any unrelated table row, or any string-pool content. A
  `DiskPrompt` like `"CD-ROM #1"` from the real Mercurial package was
  observed during prototyping and deliberately dropped on the floor.

### Boundary validation before any mapping

Contradictions are reported, never sorted away with a silent sort:

- Duplicate `DiskId` values → `mapping_detail "media_diskid_duplicate"`.
- Null `LastSequence` → `"media_lastsequence_null"`.
- Non-positive boundaries → `"media_lastsequence_not_positive"`.
- Boundaries not strictly increasing in `DiskId` order →
  `"media_sequence_not_increasing"` / `"media_sequence_duplicate"`.

Any of these leaves the mapping honestly `unavailable` with every
decoded file row reported unassigned.

### Cabinet-reference classification (declaration, not proof)

The database's own convention classifies the reference:

- leading `#` → `embedded` declaration; the name after the marker is
  stored as inert, sanitized, 128-char-capped metadata.
- no marker → `external` metadata; never resolved against any
  filesystem, URL or network; a missing unusual reference is not, by
  itself, a malware signal.
- null cell → `absent` (a valid Media row may have no cabinet).
- out-of-range/unparseable pool reference → `unknown` (row stays
  decoded, the reference is reported honestly).

For embedded declarations only, a bounded structural observation runs:
the declared name is compared, case-insensitively, against the decoded
**names** of the CFB directory's stream entries (one pass over the
already-cached directory). The reported `cabinet_stream_entry` is
`present` / `absent` / `unknown` — a *structural observation*, never
proof that a cabinet payload exists, is valid or was inspected. An
`empty` `#` marker reports `unknown` rather than guessing.

### File.Sequence → Media.LastSequence mapping

The File-table decoder already reads validated `Sequence` cells
integer-typed; the mapping reuses them internally without exposing
Sequence in the file inventory (product contract unchanged):

- A file belongs to the first Media record (in validated ascending
  boundary order) whose `LastSequence` >= the file's `Sequence` — the
  range is `(previous boundary, this boundary]`; the first usable
  boundary starts at sequence 1. Boundaries validated before use; a
  lookup is a `bisect` over the ascending boundary list (no nested
  loops, no row-position matching).
- Sequence values at a boundary map to that boundary's record; values
  beyond the final boundary, null or non-positive sequences are
  reported **unassigned**, not guessed onto a cabinet.
- `mapping_status`: `mapped` (validated over the whole decoded File
  table), `partial` (File table or Media table was truncated —
  coverage can never be complete), `unavailable` (Media absent,
  schema/streams refused, boundaries contradictory, or the File
  table's `Sequence` column missing/not integer →
  `"file:sequence_column_missing_or_not_integer"` /
  `"file_rows_unavailable"` / `"file_table_absent"`).
- `mapped_file_count` + `unmapped_file_count` == the File table's
  `rows_decoded` whenever a mapping state exists; per-record
  `MappedFileCount` and derived `sequence_start` are patched into each
  allowlisted entry when the mapping validated.
- Existing File→Component relationship data is untouched.

### Limits and partial results

Reuse of every established cap, plus: Media stream cap 1 MiB
(`limit_exceeded` over budget), 4096 Media rows
(`rows_truncated`), 128 returned Media entries (`entries_truncated`),
128-char cabinet names. Zero re-decoding: the media decode reuses the
shared `_open_database` streams, string pool and `_Columns` blocks.

### Statuses

`MEDIA_STATUSES`: `not_attempted`, `decoded`, `streams_absent`,
`media_table_absent`, `unreadable`, `refs_too_wide`,
`codepage_unsupported`, `limit_exceeded`, `schema_unsupported`.
`MAPPING_STATUSES`: `unavailable`, `mapped`, `partial`.
`CABINET_ENTRY_STATES`: `present`, `absent`, `unknown`, `None`.

## Structure reused, not duplicated

Same bounded CFB reader, stream-name codec, string-pool parser, decoder
helpers and `_Columns` schema validation as the Property/File sprints.
Media decoding runs *before* the File-table fate; every File outcome —
absent, unreadable, over-budget, truncated — still reports the Media
status honestly, and file-table failures never lose media results.

## Genuine-package results (static only; nothing installed)

| Package | Media stream | Rows decoded | Cabinet declaration | Stream entry | LastSequence | Mapped / unassigned |
|---|---|---|---|---|---|---|
| WiX `wix-cli-x64.msi` | present | 1/1 | embedded `#cab1.cab` | present | 56 | 56 / 0 |
| Node `node-v22.23.3-x64.msi` | present | 1/1 | embedded `#media1.cab` | present | 2030 | 2030 / 0 |
| Mercurial `mercurial-1.6.2.msi` | present | 1/1 | embedded `#mercurial.cab` | present | 202 | 202 / 0 |

All three: single Media record, `DiskId 1`, boundaries strictly
validated, `mapping_status "mapped"`, `mapping_complete true`, and the
declared cabinet names matched a real CFB directory stream name — a
structural observation only; *no CAB body was read, extracted or
decompressed, and no embedded-file count was derived from the
reference*. `DiskPrompt` in the Mercurial package (`"CD-ROM #1"`) is
observed but never serialized. Only values decoded from the MSIs were
recorded here; no publisher-site data was substituted.

## Synthetic fixtures (all through the real parser)

The existing CFB fixture builder was extended in place:
`media_rows` (`(disk_id, last_sequence, cabinet)` triples interning
into the same shared string pool), `media_columns` for schema-modifying
tests, `media_override` for raw-cell corruption, and a
`cabinet_streams` option emitting plain-named (non-table-encoded) CFB
directory entries carrying harmless, clearly-labelled placeholder
bodies so the structural name comparison is exercised end-to-end.
Coverage (27 new tests; 85 total in the file):

happy multi-row decode with exact per-entry values, starts and mapped
counts over three boundary ranges; a File table without an integer
`Sequence` column decodes fine while the mapping alone reports
`unavailable` (File inventory intact);
absent-table distinction (`media_table_absent` with every
decoded file honestly unassigned); embedded-with-no-matching-entry →
`absent`; empty `#` marker → `unknown`; boundary semantics
(at-boundary inclusion, beyond-final unassignment); contradictory
boundaries (`not_increasing`), duplicate DiskIds and duplicate
boundaries; null LastSequence; missing `DiskId` column and
integer-typed `Cabinet` column → `schema_unsupported` with the File
inventory unaffected; misaligned Media stream → `unreadable`;
out-of-range Cabinet ref → `unknown` row-classification; null DiskId →
invalid row; Media row cap (partial mapping with honest unassignment);
cabinet-name length cap; Media over-budget `limit_exceeded` via its own
cap; File-table truncation → `mapping_status "partial"` with
`mapping_complete false`; CFB v4 and plain-name layouts; FAT-chained
2000-row Media table; cyclic Media allocation chain refusal with File
decoding unaffected; serialization allowlist (exact entry/payload
keys; DiskPrompt/VolumeLabel/Source/component names/GUIDs never
serialized; no risk-shaped key); feature-vector keys
(`media_table_attempted/status/decoded`, `media_inventory`) with
`table_contents_decoded` unchanged; summary wiring; File→Component
relationship unchanged alongside the mapping.

## Tests (exact counts)

- `tests/unit/test_analyzers/test_msi_database.py`: **85 passed**
  (58 pre-existing + 27 new).
- Real-file gated suite `tests/integration/test_msi_real_file_acceptance.py`:
  **22 passed, 0 skipped** (18 pre-existing + 4 new Media tests with
  exact-value entries for WiX/Node/Mercurial plus a no-risk-semantics
  sweep).
- Regression: MSI analyzer unit + MSI integration validation
  (`test_msi_analyzer.py`, `test_msi_validation.py`): **44 passed**.
- Regression: file-type validation bounds **14 passed**; file-type
  detector + analyzer router **24 passed**.
- Analyzer unit package total (18 files): **344 passed**.
- Ruff on all touched files: **All checks passed!**
- FastAPI workflow: exercised by the real-file suite's API tests
  (upload → verdict inconclusive, risk 0.0, ML-refusal message,
  inference spy showing no scored call) — unchanged by the media
  decode; Property and File-table results remain exact.

## Risk / ML / privacy confirmations

- No risk weight or rule was added for Media presence, embedded or
  external cabinet references, cabinet counts, per-record file counts,
  missing mappings or CAB names/extensions; verdicts and thresholds
  untouched.
- No models trained, activated, promoted or modified;
  `models/*.joblib` hashes byte-identical to the sprint start (see
  experiments JSON); MSI remains `static_heuristic` with no possible
  inference; the no-training compatibility guard still records
  refusals distinctly from real inference.
- Property- and File-table semantics unchanged; results identical.
- Cabinet references are untrusted strings, rendered inert by the
  existing UI path (data-level fields like the Property/File decode;
  no UI element consumes them as links or paths).
- No MSI was installed or executed, no `msiexec` called, no CustomAction
  or payload run; only `_StringPool`, `_StringData`, `_Columns`,
  `Property`, `File`, `Component` and `Media` stream bodies, plus
  directory *names*, are ever read; **no cabinet payload was read,
  extracted, decompressed or validated; no external reference was
  resolved against any filesystem or network; no network request was
  made**.
- No installer binaries, raw sample data, scratch paths or credentials
  were committed; nothing was pushed to any remote.

## Limitations

- Boundary mapping requires every decoded Media row to carry a
  non-null, strictly increasing `LastSequence` by `DiskId`; a legitimate
  package mixing null-boundary `Source`-based records with cabinet
  records would report `unavailable` rather than a partial map
  (deliberately conservative; no such package exists in the corpus).
- Multi-record Media tables beyond 128 rows report only the first 128
  entries (full aggregates still computed).
- A declared embedded cabinet matching a directory name is a name
  observation; the claimed payload size or validity is never checked
  (`num_embedded_files` stays deliberately absent).
- Media tables beyond the 1 MiB stream cap report `limit_exceeded`
  rather than a partial parse; no genuine package reached that budget
  (all: 14 bytes).
- Files with sequence values beyond the final boundary are reported
  unassigned (MSI behaviour relies on the publisher's declared
  boundaries; the analyzer does not invent them).
