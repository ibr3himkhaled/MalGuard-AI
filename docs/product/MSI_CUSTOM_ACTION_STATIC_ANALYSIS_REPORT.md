# MSI CustomAction & Installation-Sequence Static Analysis — Validated

**Decision:** `MSI_CUSTOM_ACTION_STATIC_ANALYSIS_IMPLEMENTED`
**Date:** 2026-10-19
**Base commit:** `41e2402` (`MSI_MEDIA_CABINET_MAPPING_IMPLEMENTED`)

## What was implemented

Bounded, static-only decoding of three additional logical tables from the
already-validated MSI database structures, sharing the existing CFB reader,
stream-name decoding, `_Columns` schema validation, string-pool and
row-decoding infrastructure (no new reader architecture):

| Logical table | Real schema validated (all 3 packages) | Row width |
| --- | --- | --- |
| `CustomAction` | `(Action strpk, Type i2, Source str, Target str, ExtendedType i4)` | 12 B |
| `InstallExecuteSequence` | `(Action strpk, Condition str, Sequence i2)` | 6 B |
| `InstallUISequence` | `(Action strpk, Condition str, Sequence i2)` | 6 B |

Column *names and types come from each package's actual `_Columns` rows* — no
layout is hard-coded; weaker/stronger schemas are handled honestly (see below).

## What is decoded — and what is never decoded

Per decoded CustomAction row (allowlisted only):

- `action_id` — the Action primary key, sanitized (control chars), capped at
  128 chars; inert text only.
- `type_value` — the raw numeric `Type`, decoded with its **declared column
  width** (the observed packages declare i2; an i4-declared schema decodes
  with full 4-byte debiasing — never a blanket 32-bit interpretation).
- `source_category` / `target_category` — only where Microsoft Learn's
  CustomAction-table summary establishes them for the 6-bit basic type
  (see mapping below); otherwise literally `"unknown"`.
- `source_status` / `target_status` — `absent` / `present_not_exposed` /
  `unavailable` plus bounded lengths (`source_length` / `target_length`).
  **`Source` and `Target` values themselves are never serialized, hashed,
  logged, resolved or executed.**
- `decoded_semantics` — the documented Type-bit readings only (see below).
- `execute_sequence` / `ui_sequence` — the fact that a *database row
  declares* a reference, plus the referenced sequence numbers (capped at 8
  per action with a truncation flag). **A declared reference is not proof
  that anything runs in a real installation session.**

Per decoded sequence row (allowlisted only): capped sanitized `action`
reference, `sequence` number (may be null), and `condition_status`
(`present_not_evaluated` / `absent` / `unavailable`). **Condition
expressions are never decoded, exposed or evaluated.**

Intentionally excluded: the `ExtendedType` column (left undecoded), all other
CustomAction/sequence columns, all string-pool contents, all raw payload
values, all condition text.

## CustomAction Type semantics actually implemented

Verified against Microsoft Learn (`Custom-action-type-values` summary list,
`custom-action-in-script-execution-options`, `custom-action-return-processing-options`,
`custom-action-hidden-target-option`) **plus the `msidefs.h` enumeration**,
and cross-checked against the real packages:

- Basic type (low 6 bits) → source/target categories:
  binary→entry_point (1), binary→command_arguments (2), binary/script→
  script_function_or_text (5, 6), installed_file→entry_point /
  command_arguments / script_function_or_text (17, 18, 21, 22),
  declared_absent→formatted_error_text (19), directory→command_arguments /
  formatted_directory_value (34, 35), declared_absent→script_text (37, 38),
  property→command_arguments / formatted_property_value / script (50, 51, 53, 54).
  Basic types 7/23/39 (concurrent installs) and anything else → `"unknown"`.
- Option bits: `0x40` Continue, `0x80` Async (return processing; reported
  only for non-script CAs), `0x100`/`0x200` dual-purpose (Rollback/Commit
  *within* an in-script action; FirstSequence/OncePerProcess otherwise —
  both readings documented; contradictory → `"unknown"` scheduling),
  `0x400` InScript (deferred), `0x800` NoImpersonate + `0x4000` TSAware
  (reported only for in-script actions), `0x1000` 64-bit script (script
  base types only), `0x2000` HideTarget, `0x8000` PatchUninstall.
- `unknown_option_bits: true` marks any undocumented bit — reported, never
  interpreted.

A `Type` value, a source/target category, a scheduling label or a sequence
reference is never a risk input and never a verdict.

## Status vocabularies

- CustomAction table: `not_attempted`, `decoded`, `custom_action_table_absent`,
  `unreadable`, `refs_too_wide`, `codepage_unsupported`, `limit_exceeded`,
  `schema_unsupported`.
- Sequence tables: same shape with `sequence_table_absent` (field names
  disambiguate which table).
- `resolution_status`: `mapped` / `partial` (any relevant row truncation) /
  `unavailable` (CustomAction table not decoded — all sequence rows stay
  unclassified: `not_found_in_decoded_custom_actions`, never "malware").
- Schema refusals name the exact column
  (`customaction:action_column_missing_or_not_string`,
  `customaction:type_column_missing_or_not_integer`,
  `customaction:source_column_not_string`,
  `customaction:target_column_not_string`,
  `installexecutesequence:sequence_column_missing_or_not_integer`,
  `installexecutesequence:condition_column_not_string`, and the
  `installuisequence:` equivalents).

## Resource limits

| Limit | Value |
| --- | --- |
| CustomAction stream budget | 2 MiB |
| Sequence-table stream budget | 2 MiB each |
| Rows processed per table | 4096 (truncation flagged) |
| Serialized CustomAction entries | 128 (flagged) |
| Serialized sequence rows per table | 128 (flagged) |
| Action identifier length | 128 chars (sanitized) |
| Sequence references per action | 8 (flagged) |
| MSI inspection window | unchanged, 50 MiB |

Every failure path (absent, unreadable, over budget, schema-refused) still
reports the other two tables' outcomes; a decoded CustomAction row set is
preserved even when a sequence table is malformed, and vice versa.

## Results — three genuine packages (static decode only)

| Package | CA table | ExecuteSequence | UISequence |
| --- | --- | --- | --- |
| WiX Toolset 7.0.0 | decoded 1/1 (`SetARPINSTALLLOCATION`, type 51 → property/formatted_property_value, immediate, referenced at 1001 in both schedules) | 24 rows, 1 resolved / 23 `not_found_in_decoded_custom_actions` | 19 rows, 1 resolved / 18 |
| Node.js 22.23.3 | decoded 9/9 (types 1×5, 257, 3073, 3329: rollback+system_context / deferred+system_context / first_sequence exactly per the documented combos) | 35 rows, 7 resolved / 28 | 19 rows, 2 resolved / 17 |
| Mercurial 1.6.2 | decoded 6/6 (types 65→continue=1+0x40 ✓, 51×3, 1×2) | 33 rows, 5 resolved / 28 | 19 rows, 3 resolved / 16 |

All three: `resolution_status "mapped"`, zero duplicate references, zero
invalid rows, no truncation. Unresolved references are overwhelmingly
standard installer actions (CostInitialize, InstallValidate, …) — reported
neutrally, exactly as required. Two Node custom actions (LaunchApplication,
PrintEula) are declared but referenced by neither decoded sequence table —
they are most likely invoked from ControlEvent/advt tables, which remain
undecoded; they are honestly reported as not referenced rather than guessed.

## Tests

- `tests/unit/test_analyzers/test_msi_database.py`: **108 tests** (85 prior
  + 23 new) — synthetic-fixture decoding of the real table code: happy path
  with exact entry/semantics checks, absent tables, 4+3 schema refusals,
  misaligned streams, out-of-range refs, null Type, unknown base type never
  guessed, i4 `Type` width honored, long identifiers capped yet resolved,
  HTML/script-like Target and condition text provably absent from output,
  row/entry/sample caps (all combinations still resolve), duplicate and
  null-sequence integrity, CFB v3+v4+plain+FAT-layout support, cyclic FAT
  chain refusal, shared `_Columns` failure mirroring, features/summary
  allowlist wiring.
- `tests/integration/test_msi_real_file_acceptance.py`: **26 tests**
  (22 prior + 4 new `TestRealCustomActionAnalysis`) — exact value checks on
  the three genuine packages plus a no-risk-semantics sweep.
- Regressions: `test_msi_analyzer.py` + `test_validation_bounds.py` +
  `test_file_type_detector.py` + `test_analyzer_router.py` — 69 passed.
- ML gate: `test_compatibility_matrix.py` + `test_capability_routing.py` —
  100 passed (MSI stays `static_heuristic`, no inference).
- Ruff: clean on all five touched files.

## Safety confirmations

- Never executed anything: no `msiexec`, no Windows Installer API, no
  CustomAction run, no Source/Target expansion, no condition evaluation, no
  embedded binary/EXE/DLL/script launched, no cabinet or embedded file
  extracted, no filesystem path or URL resolved, no network request made
  from decoded metadata, no shell built from package contents.
- Conditions are only ever `present_not_evaluated`.
- The FastAPI upload→analyze workflow was exercised through the existing
  real-file acceptance tests (detection → analyzer → features → result, with
  the inference spy proving no model execution).
- No risk weight, threshold or verdict rule changed; model artifacts remain
  byte-identical (`xgboost a763c06f…7fc58c7ab8`, `lightgbm 71cea658…a091ded5fe`,
  `random_forest 9925e613…e28e0d19eb`); no candidate activated.
- No MSI binary, sample, credential or scratch artifact committed; nothing
  pushed to any remote.

## Known limitations

- The `ExtendedType` column is excluded from the allowlist (its optional
  semantics are undocumented for this scope); recorded nowhere.
- Concurrent-install basic types (7/23/39) and any undocumented Type bit are
  reported as `unknown`, never guessed.
- Tables beyond the resource caps are truncated and flagged; resolution then
  says `partial`.
- Standard-action classification is intentionally *not* attempted: every
  unresolved reference gets the neutral
  `not_found_in_decoded_custom_actions` label, so no maintained
  action-name list can be gamed by naming a custom action like a standard one.
- ControlEvent / AdvtExecuteSequence tables and the directory/type tables
  CustomActions can reference (Binary, Directory, Control tables) remain
  undecoded by design.
- CustomAction rows beyond the 128-entry sample cap are still resolved
  internally but not serialized (flagged via `entries_truncated`).
