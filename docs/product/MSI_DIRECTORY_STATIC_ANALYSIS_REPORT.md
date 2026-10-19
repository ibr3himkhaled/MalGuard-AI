# MSI Directory Static Analysis — Validated

**Decision:** `MSI_DIRECTORY_STATIC_ANALYSIS_IMPLEMENTED`
**Date:** 2026-10-19
**Base commit:** `d3a2811` (`MSI_FEATURE_STATIC_ANALYSIS_IMPLEMENTED`)

## What was implemented

The former minimal Directory-name basis (a decode-only set of folded
`Directory` primary keys used by the Shortcut decoder) is replaced by a
full validated Directory-table inventory: bounded key decode, documented
parent/root convention analysis, documented DefaultDir syntax classes,
and bounded cycle detection — all inside the existing CFB reader,
stream-name decoding, `_Columns` schema validation and string-pool
infrastructure (no second parser, no database engine).

The same internal casefolded key map now powers Shortcut `Directory_`
and `WkDir` resolution with an explicit `ambiguous` status for
duplicated keys. No filesystem is accessed, no property is evaluated,
no path is constructed, nothing is joined or resolved.

## Documented semantics implemented

Sourced from Microsoft Learn (`directory-table`,
`using-the-directory-table`, `defaultdir` data type, `identifier`):

- **Roots**: a null `Directory_Parent` or a `Directory_Parent` equal to
  the row's own `Directory` value marks a root; self-parent declarations
  are counted, never silently rewritten as null, and never treated as
  cycle edges. The documented convention of a single `TARGETDIR` root
  with `SourceDir` defaults is observed as `roots_targetdir_shaped`
  without resolving or evaluating the property.
- **Parents**: resolved casefolded against the *complete* decoded key
  set (forward references resolve). Distinct outcomes: resolved,
  unresolved (dangling FK in a complete inventory), ambiguous
  (duplicate key), invalid (bad string-pool reference).
- **DefaultDir grammar**: a single specification shared by target and
  source, or one documented colon (`targetname:sourcename`); each side
  may be a `short|long` filename pair, the documented period marker
  (`.`, placement in the parent without a subdirectory), or a
  property-shaped token (`SourceDir`/`TARGETDIR` counted, never
  evaluated). Extra colons, empty sides, malformed pairs and control
  characters are `unsupported` — the parser never guesses.
- **Duplicates**: casefolded duplicates are counted and never silently
  deduplicated to a unique hit.
- **Key limit**: `_MAX_DIRECTORY_KEY_LENGTH = 128` is an analyzer bound,
  deliberately above documented merge-module-style dotted identifiers
  (the genuine Mercurial package carries 14 CRT/SxS merge-module
  Directory identifiers up to 98 chars — all valid MSI content; a
  64-char bound would have wrongly invalidated them).

## Inventory method and privacy boundaries

`DirectoryInventory.as_payload()` exposes aggregate counts and
statuses only — 26 fields covering rows, keys, duplicates, invalid
keys, roots (null/self/TARGETDIR-shaped), parent resolution outcomes,
DefaultDir syntax-class counts, cycle count and completeness.

**Directory keys, parent identifiers, DefaultDir text and every other
column value are never serialized.** The internal `_key_counts` map is
excluded from the payload and handed to the Shortcut decoder only.
Payload predicates assert no path characters (`\`, `/`) appear in any
serialized directory payload, synthetic or real.

Cycle detection is an iterative gray/black walk (`_count_directory_cycles`):
each node is colored at most once, work is linear in processed rows, a
step guard bounds traversal, and roots/self-parents are outside the
graph by construction. Cycle members are counted; self-parent roots are
never falsely reported as cycles.

## Shortcut integration (before → after)

| Aspect | Before (`837b037`–`d3a2811`) | Now |
| --- | --- | --- |
| Basis | decode-only folded name set | validated casesfolded count map of the full inventory |
| `Directory_` resolution | resolved/unresolved/unavailable | plus **ambiguous** on duplicate keys |
| `WkDir` resolution | resolved/unresolved/unavailable | plus **ambiguous**; absent stays distinct |
| Truncated Directory tables | shortcut basis unavailable | unchanged, plus `relationships_complete: False` |
| Target classifications | preserved | preserved verbatim (`[#filekey]`, formatted, advertised-feature) |

A directory-decode failure never destroys target classification:
schema/misalignment/truncation degrade only directory-derived statuses.

## Resource limits

`_READER_CAPS["directory"]` = 256 KiB stream window (unchanged),
`_MAX_DIRECTORY_ROWS = 4096` (unchanged), key length 128, DefaultDir
length 256. Truncated coverage sets `rows_truncated`, drops the
resolution basis (shortcut refs degrade to `unavailable`, never
fabricated as missing), and marks `relationships_complete: False`
while preserving already-decoded shortcut results.

## Real-package results (decode-level)

| Package | Rows | Keys | Dup | Invalid | Roots (null/self/TDIR) | Parents res/unres | Cycles | DefaultDir (valid/missing/unsup) | Sides: period / distinct / pair / property |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| WiX `wix-cli-x64.msi` | 53/53/0 | 53 | 0 | 0 | 1/0/1 | 52/0 | 0 | 53/0/0 | 0/0/62/2 |
| Node `node-v22.23.3-x64.msi` | 512/512/0 | 512 | 0 | 0 | 1/0/1 | 511/0 | 0 | 512/0/0 | 0/0/336/2 |
| Mercurial `mercurial-1.6.2.msi` | 56/56/0 | 56 | 0 | 0 | 1/0/1 | 55/0 | 0 | 56/0/0 | 0/4/38/2 |

All three packages report exactly one null-parent TARGETDIR-shaped
root, every parent resolving against the complete key set (52/511/55),
no cycles, and every DefaultDir parsing to a documented class — Node
(WiX-like) pair-heavy, Mercurial with 4 target:source-distinct sides.
Shortcut `Directory_`/`WkDir` outcomes on Node (4 resolved) and
Mercurial (4 resolved, `directory_names_known` 512/56) are unchanged
from the previous sprint, now backed by the validated inventory.

## Tests

- `tests/unit/test_analyzers/test_msi_database.py`: **179 passed**
  (170 prior + 9 new: full hierarchy/DefaultDir classes, cycle
  detection with self-parent exclusion, duplicate-key ambiguity into
  shortcut resolution, schema refusals/malformed columns/misalignment/
  absent-table cases, truncated basis degradation via monkeypatched
  row cap, CFB v4 mirror + no-leak, `_parse_defaultdir` grammar unit
  cases, features/summary wiring).
- `tests/integration/test_msi_real_file_acceptance.py`: **45 passed**
  (43 prior + 2 new `TestRealDirectoryInventory` tests: aggregate
  hierarchy claims for all three packages incl. cross-checks against
  the exact decoded counts, and a cycle/truncated-basis degradation
  test proving target classifications survive intact).
- Regressions: MSI analyzer + `tests/integration/test_msi_validation.py`
  + ML gate (`test_compatibility_matrix.py`, `test_capability_routing.py`)
  = **144 passed**; FastAPI upload/workflow subset = **23 passed**.
- Ruff: clean on all five touched files (auto-fixes: 2 I001 sorts).
- Model artifacts byte-identical post-sprint:
  - xgboost `a763c06f3bc03798d6916c335422baa17e650c7a3889a110cf706e7fc58c7ab8`
  - lightgbm `71cea658cb6f875882965f107915a1be33e2d88c6aaeccdb636f75a091ded5fe`
  - random_forest `9925e613ed71f1e01e8462af0d953597afaf3410d9034e0f0d1cee28e0d19ebd`

## Exposure policy

- `MsiSummary` gains four fields: `directory_attempted`,
  `directory_status`, `directory_detail`, `directory_inventory`.
- The features dict gains the established four keys
  (`directory_attempted` / `directory_status` / `directory_decoded` /
  `directory_inventory`). Shortcut inventory gains
  `directory_references_ambiguous`. Every rendered string is inert
  text; no clickable paths, no open-directory controls.

## Confirmations

- Static/structural inspection only; no package installation, no
  directory creation/enumeration/verification, no filesystem or
  Registry access of any kind, no CAB extraction, no network.
- No Windows Installer property (TARGETDIR, SourceDir, folder
  identifiers) was evaluated or resolved; no absolute path was
  constructed, stored or displayed.
- No directory existence claim is made about the host machine.
- No risk weights added for directory presence, row counts, roots,
  parent outcomes, cycles, DefaultDir classes or shortcut resolution
  outcomes; the features dict contains no risk/verdict keys (asserted);
  MSI remains `static_heuristic` with actual inference refused by the
  compatibility gate (regression-verified).
- Raw table contents, directory keys, parent identifiers and
  DefaultDir values remain undisclosed everywhere.
- No MSI binaries, credentials, scratch paths or samples committed;
  the genuine samples remain in the out-of-repository corpus.
- Nothing pushed: local changes only, in sync with origin only as of
  the user's previous explicit push request; this sprint adds no push.

## Known limitations

- A valid-but-empty Directory table is indistinguishable from absence
  under the established zero-size-stream convention (as documented for
  Registry, service and Feature tables); untestable in fixtures.
- The `Component.Directory_` / `Feature.Directory_` aggregate
  cross-statuses suggested as optional were **deferred** to keep the
  sprint inside its budget; the same key map would back them later.
- `defaultdir_short_long_pairs` and `defaultdir_property_tokens`
  count *specification sides*, not rows (a single-spec value counts
  both sides identically); documented in the payload semantics.
- The 128-char key bound is an analyzer limit, not a documented MSI
  maximum (the Identifier data type documents no length ceiling);
  chosen above legitimate merge-module identifier lengths.
- Truncated Directory inventories cannot support definite parent or
  shortcut-ref claims beyond the processed rows, by design.
