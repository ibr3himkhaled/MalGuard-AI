# MSI LaunchCondition & Upgrade Static Analysis — Validated

**Decision:** `MSI_LAUNCHCONDITION_UPGRADE_STATIC_ANALYSIS_IMPLEMENTED`
**Date:** 2026-10-19
**Base commit:** `5b2d17c` (`MSI_CUSTOM_ACTION_STATIC_ANALYSIS_IMPLEMENTED`)

## What was implemented

Bounded, static-only decoding of two further logical tables, sharing the
existing CFB reader, stream-name decoding, `_Columns` schema validation,
string-pool and row-decoding infrastructure (no new architecture):

| Logical table | Real schema validated (all 3 packages) | Row width |
| --- | --- | --- |
| `LaunchCondition` | `(Condition str, Description str)` | 4 B |
| `Upgrade` | `(UpgradeCode str, VersionMin str, VersionMax str, Language str, Attributes i4, Remove str, ActionProperty str)` | 12 B |

Column names/types come from each package's actual `_Columns` rows; weaker
or oddly-typed schemas are refused as `schema_unsupported` with the exact
column detail, following the established vocabulary
(`launch_condition_table_absent` / `upgrade_table_absent` /
`unreadable` / `limit_exceeded` / `refs_too_wide` / `codepage_unsupported` /
`schema_unsupported`), plus the shared-`_Columns` corruption mirror used by
every other inventory.

## LaunchCondition — exposed vs withheld

Per decoded row (condition `Condition` is the primary key; it is the only
required cell):

- `condition_status`: `present` / `empty` / (schema absent → `None`);
  `condition_length`: sanitized bounded length (capped at 65535).
  **The expression itself is never exposed, parsed, expanded, evaluated or
  simulated — internally it stays local to the decoder.**
- `description_status` (`decoded` / `absent` / `unavailable`) and
  `description`: the user-facing launch-failure message, sanitized through
  the shared `_sanitize_text` (control characters U+0000–U+001F/U+007F/
  C1 range stripped; legitimate Unicode preserved; ≤256 chars; serialized
  as inert data — HTML/script-like text stays inert by the existing
  serialization contract).
- Row-level aggregate counts: `rows_read/decoded/invalid`,
  `duplicate_condition_rows` (casefolded Condition repeats),
  `descriptions_valid/absent/unavailable`, `rows_truncated`,
  `entries_truncated` (sample cap 128).

## Upgrade — exposed vs withheld

Per decoded row (`UpgradeCode` string + `Attributes` integer are the
required cells; either missing → `rows_invalid`):

- `upgrade_code`: returned **only** when the declared text matches the
  documented GUID shape (`{8-4-4-4-12}` hex in braces); otherwise
  `upgrade_code_status "invalid"` and the value stays undisclosed.
  Treated as package-declared metadata — never matched against installed
  products, the registry, the filesystem or a publisher identity.
- `version_min` / `version_max`: sanitized (≤64 chars) declared text with
  explicit `version_min_status` / `version_max_status`
  (`absent` / `decoded` / `unavailable`) — absence is never conflated with
  an undecodable string and no value is invented or normalized. A row
  violating the documented "both null" rule increments
  `rows_missing_both_version_bounds` while staying decoded.
- `attributes_value` (raw integer, width per schema) plus
  `attributes_decomposed` — exactly the six flags Microsoft Learn's
  Upgrade-table page documents:
  `0x0001 migrate_features`, `0x0002 only_detect`,
  `0x0004 ignore_remove_failure`, `0x0100 version_min_inclusive`,
  `0x0200 version_max_inclusive`, `0x0400 languages_exclusive`;
  `unknown_attribute_bits` flags anything outside that mask (reported,
  never interpreted — e.g. `0x800`).
- `language_status` (`absent` [null or the documented empty-string
  meaning] / `present` / `malformed` / `unavailable`) with validated
  numeric LANGIDs as `languages` (each 0–65535, list capped at 32 with
  `languages_truncated`, `language_count`); commas only, whitespace
  tolerated; `>65` tokens or any non-numeric/out-of-range token →
  `malformed`, never guessed.
- `remove_status` (`all_products` [documented null field → REMOVE=ALL] /
  `empty` [declared empty string] / `present` / `unavailable`) plus a
  bounded `remove_entry_count` (comma-separated non-empty tokens, capped
  at 128 with `remove_entries_truncated`). **Feature names are never
  exposed** and nothing is removed anywhere.
- `action_property` returned only when it matches the documented MSI
  Identifier shape (letter/underscore lead, letters/digits/underscore/
  period); otherwise `invalid` with the value withheld; `absent` /
  `unavailable` when null/undecodable; duplicate casefolded values flagged
  by `duplicate_action_property_rows`. The property is never read, set or
  expanded.

## Resource limits

| Limit | Value |
| --- | --- |
| LaunchCondition stream budget | 512 KiB |
| Upgrade stream budget | 1 MiB |
| Rows processed per table | 4096 (flagged beyond) |
| Serialized entries per table | 128 (flagged beyond) |
| Description / version / upgrade-code / action-property lengths | 256 / 64 / 64 / 128 |
| Language entries | 32 retained of ≤65 tokens (both flagged) |
| Remove entries | 128 counted (flagged beyond) |
| MSI inspection window | unchanged, 50 MiB |

Every failure path preserves all previously decoded inventories
(Property / File / Media / CustomAction / sequences).

## Results — three genuine packages (static decode only)

| Package | LaunchCondition | Upgrade |
| --- | --- | --- |
| WiX Toolset 7.0.0 | 1 row decoded, condition length 26, description decoded; 0 dup | 2 rows; 2 valid GUID codes; 1 min/1 max bound; attrs 1 (`migrate_features`) & 2 (`only_detect`); languages absent; Remove null → `all_products`; ActionProperty `WIX_UPGRADE_DETECTED` / `WIX_DOWNGRADE_DETECTED` |
| Node.js 22.23.3 | 2 rows (lengths 79/26); 0 dup | 4 rows; 4 valid GUIDs; 2 min/2 max; attrs 513 = `migrate_features`+`version_max_inclusive`, 2, 256, 256; Language `1033` → `[1033]` on 2 rows; all `all_products`; properties `WIX_UPGRADE_DETECTED`/`WIX_DOWNGRADE_DETECTED`/`NODE_0X_DETECTED`/`EARLY_IO_DETECTED` |
| Mercurial 1.6.2 | 1 row (length 16) | 1 row; valid GUID `{A1CC6134-…}`; min `0.0.0`, max absent; attrs 256 (`version_min_inclusive`); ActionProperty `INSTALLEDMERCURIALPRODUCTS` |

All three: `decoded`, zero invalid rows, zero duplicates, zero unknown
attribute bits, zero both-null-bound inconsistencies, inventory complete
(`rows_truncated`/`entries_truncated` false).

## Tests

- `tests/unit/test_analyzers/test_msi_database.py`: **130 tests** (108
  prior + 22 new): happy path with exact entry/decomposition checks,
  absent tables, 3+3 schema refusals, misaligned streams, invalid/null
  primary keys, empty-string condition rows, row/entry caps (both flags),
  Unicode + control-character + HTML/script-like description sanitization,
  raw condition never serialized, GUID shape validation, absent vs
  unavailable version bounds, i2/i4 Attributes width honored, unknown bit
  flags, language parsing (whitespace, malformed, out-of-range, empty,
  token + retained caps), Remove counts/caps, ActionProperty validation
  and casefold duplicates, FAT-loop refusal, shared-`_Columns` mirror,
  features/summary allowlist wiring.
- `tests/integration/test_msi_real_file_acceptance.py`: **30 tests**
  (26 prior + 4 new `TestRealLaunchUpgradeInventory`) — exact-value checks
  on the three genuine packages plus a no-risk-semantics sweep (includes
  the real FastAPI upload→analyze workflow with the inference spy).
- Regressions: `test_msi_analyzer.py` + `test_validation_bounds.py` +
  `test_file_type_detector.py` + `test_analyzer_router.py` — 69 passed.
- ML gate: `test_compatibility_matrix.py` + `test_capability_routing.py` —
  100 passed (MSI stays `static_heuristic`, no inference).
- Ruff: clean on all five touched files.

## Safety confirmations

- Never executed anything: no `msiexec`, no Windows Installer API, no
  condition evaluated, no registry query, no installed-product check, no
  feature removed, no upgrade performed, no payload extracted or
  decompressed, no path or URL resolved, no network request made.
- Raw condition expressions never appeared in any API result, log or test
  output.
- No risk weight, threshold or verdict rule changed; model artifacts
  remain byte-identical (`xgboost a763c06f…7fc58c7ab8`,
  `lightgbm 71cea658…a091ded5fe`, `random_forest 9925e613…e28e0d19eb`);
  no candidate activated; the compatibility gate still refuses inference
  for MSI (verified: refusal, not execution).
- No MSI binary, sample, credential or scratch artifact committed;
  nothing pushed to any remote.
- No frontend change was needed: both inventories are data-level payloads
  riding the existing inert-text serialization like Property/File/Media/
  CustomAction.

## Known limitations

- LaunchCondition condition *expressions* are intentionally opaque: only
  presence/length. Property references inside a condition are therefore
  neither detected nor resolved (by design).
- Upgrade `VersionMin`/`VersionMax` are returned as declared strings; no
  version comparison engine was introduced and no value is normalized.
- Remove entry counting is a plain comma-token count of declared text;
  Formatted-field runtime evaluation is out of scope.
- Language `malformed` is entire-row honest refusal (no partial token
  salvage).
- Tables beyond resource caps are truncated and flagged; nothing claims
  complete coverage then.
- Tables beyond Property/File/Component/Media/CustomAction/sequences/
  LaunchCondition/Upgrade remain undecoded by design.
