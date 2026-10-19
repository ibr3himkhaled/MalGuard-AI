# MSI Registry Static Analysis — Validated

**Decision:** `MSI_REGISTRY_STATIC_ANALYSIS_IMPLEMENTED`
**Date:** 2026-10-19
**Base commit:** `7b2a842` (`MSI_LAUNCHCONDITION_UPGRADE_STATIC_ANALYSIS_IMPLEMENTED`)

## What was implemented

Bounded, static-only decoding of the logical `Registry` table, sharing the
existing CFB reader, stream-name decoding, `_Columns` schema validation,
string-pool/row-decoding and Component-name infrastructure
(`_decode_component_table` is reused verbatim for relationship status; no
second parser was introduced).

**Real schema validated (both packages that carry the table):**

`Registry (Registry str, Root i2, Key str, Name str, Value str, Component_ str)`
— 12-byte rows (five 2-byte string references + one 2-byte integer).
Column names/types come from each package's actual `_Columns` rows. The
required-column policy: `Registry` string (primary key), `Root` integer,
`Key` string, `Component_` string; `Name`/`Value` must be string-typed
when present. Weaker or oddly typed schemas are refused as
`schema_unsupported` with the exact column detail, following the
established status vocabulary (`registry_table_absent`, `unreadable`,
`limit_exceeded`, `refs_too_wide`, `codepage_unsupported`,
`schema_unsupported`, plus the shared-`_Columns` corruption mirror).

## Root interpretation (documented only)

Microsoft Learn's "Registry Table" page establishes exactly five values;
the decoder re-signs the XOR-debiased integer (`0xFFFF` → `-1`) and maps:

| Value | Label |
| --- | --- |
| `-1` | `installation_context_dependent` (HKCU per-user / HKLM per-machine) |
| `0` | `hkey_classes_root` |
| `1` | `hkey_current_user` |
| `2` | `hkey_local_machine` |
| `3` | `hkey_users` |

Any other value decodes but is labeled `unknown` (`root_status:
"unknown"`), both the signed value (`root_value`) and the label being
reported. A decoded Root value is never used to access a hive.

## Name / Value semantics (documented only)

- Null `Name` → `name_status "default_value"` (documented: "the data
  entered into the Value column are written to the default registry
  key"). A null name is never silently replaced with an arbitrary string.
- Present `Name` → `name_status "present"` (the name text itself is
  **not** exposed — only its presence per the allowlist).
- Undecodable name reference → `unavailable` (Name is nullable, so the
  row still decodes).
- `Value` payload contents are **never exposed** — presence only
  (`present_not_exposed` / `absent` / `unavailable`), a bounded length
  (capped 65535) and the documented prefix category:
  `#x`+hex → `hex_binary`; `#%` → `expandable_string`; `#`+digits →
  `integer`; contained `[~]` → `multi_string`; a leading `##` is
  documented as an escaped hash and stays a `string`; everything else is
  `string`. Any representation failing the documented shape is reported
  `malformed`, never guessed.
- Declared-operation classification, conservative and documented:
  `+`/`-`/`*` **with null Value** (and only then) →
  `key_create_on_install` / `key_delete_on_uninstall` /
  `key_create_and_delete_on_uninstall`; null Name with Value data →
  `default_value_declared`; otherwise `value_declared`;
  everything not established by the table (both null, unavailable
  name text, etc.) → `unknown`. Nothing is claimed to be written,
  removed or executed — these are database declarations only.

## Component_ resolution

Reuses the existing bounded Component-table name set. Per row:
`resolved` / `unresolved` (when the Component inventory decoded) or
`unknown` (when the Component table is absent or undecodable — never
fabricated). Only the status is reported; component identifiers are
never exposed. A missing/null/bad `Component_` reference invalidates the
row (documented non-nullable), counted under `rows_invalid`.

## Output allowlist

Per row (`entries`, ≤128 with `entries_truncated`): `root_value`,
`root_label`, `root_status`, `key` (sanitized inert text, ≤256 chars,
Unicode preserved, control characters stripped), `name_status`,
`value_data_status`, `value_data_length`, `value_category`,
`declared_operation`, `component_status`. Aggregates: `rows_read`
/`rows_decoded`/`rows_invalid`/`rows_truncated`, `distinct_roots`,
`root_counts`, `default_value_rows`, `key_operation_rows`,
`value_declared_rows`, `component_names_known`, `references_resolved`,
`references_missing`, `references_unknown`, `duplicate_registry_rows`
(casefolded Registry primary key repeats). The Registry primary-key
identifier, Name text and Value payloads are intentionally **not** part
of the allowlist.

## Resource limits

| Limit | Value |
| --- | --- |
| Registry stream budget | 2 MiB |
| Rows processed | 4096 (flagged beyond) |
| Serialized entries | 128 (flagged beyond) |
| Key length | 256 (control chars stripped) |
| Value-data length report | 65535 |
| Inspection window | unchanged, 50 MiB |

Every failure path preserves all previously decoded inventories
(Property / File / Media / CustomAction / LaunchCondition / Upgrade).

## Results — three genuine packages (static decode only)

| Package | Registry result |
| --- | --- |
| WiX Toolset 7.0.0 | **No Registry table** → honestly `registry_table_absent`; no rows fabricated; all other inventories intact |
| Node.js 22.23.3 | 6/6 rows decoded, 0 invalid; roots HKLM 3 / HKCU 3; 6 value declarations (2 strings, 4 integer `#` declarations); all 6 Component_ references resolved against the decoded inventory; complete |
| Mercurial 1.6.2 | 5/5 rows decoded, 0 invalid; roots HKCU 1 / HKLM 4; 1 default-value declaration; 4 rows declaring neither name text nor value data (SideBySide entries) → honestly `unknown`; all 5 Component_ references resolved; complete |

All validated packages: zero duplicates, zero unknown Root values,
`rows_truncated`/`entries_truncated` false.

## Tests

- `tests/unit/test_analyzers/test_msi_database.py`: **142 tests** (130
  prior + 12 new): full classification fixture (8 rows covering all five
  documented Roots incl. re-signed `-1`, integer/string/hex/expandable
  prefixes, multi-string, escaped hash, default-value, key-create,
  unresolved component, duplicate PK, unknown Root); Root-0 encodeability
  via the documented `0x8000` raw encoding and i2/i4 width fidelity;
  schema refusals (5 exact details); invalid/null required cells; bad vs
  null Name; misaligned stream, FAT cycle, shared-`_Columns` mirror;
  row/entry caps; sanitization (Unicode kept, control char stripped) and
  secret/script-like value text provably absent from serialization;
  features/summary allowlist wiring with exact per-entry key sets.
- `tests/integration/test_msi_real_file_acceptance.py`: **34 tests**
  (30 prior + 4 new `TestRealRegistryInventory`) — exact-value checks on
  the three genuine packages (including WiX's honest absence), the
  no-payload/no-risk sweep, and the real FastAPI upload→analyze workflow
  with the inference spy.
- Regressions: `test_msi_analyzer.py` + `test_validation_bounds.py` +
  `test_file_type_detector.py` + `test_analyzer_router.py` — 69 passed.
- ML gate: `test_compatibility_matrix.py` + `test_capability_routing.py`
  — 100 passed (MSI stays `static_heuristic`; inference remains
  *refused*, not executed; no experimental candidate selected).
- Ruff: clean on all five touched files.

## Safety confirmations

- No Windows Registry was read, enumerated, written, modified or
  resolved; no installer was installed or executed; no condition was
  evaluated; no CustomAction ran; no registry path was opened on the
  local system; the decoder makes no network calls and spawns no
  subprocesses.
- Raw Registry Value payloads, Name text and Registry identifiers never
  appeared in any API result, log or test output.
- No risk weight, threshold or verdict rule was added; model artifacts
  remain byte-identical (`xgboost a763c06f…7fc58c7ab8`,
  `lightgbm 71cea658…a091ded5fe`, `random_forest 9925e613…e28e0d19eb`);
  no candidate activated; the compatibility gate still refuses
  inference for MSI (refusal ≠ execution).
- No MSI binary, sample, credential or scratch artifact committed;
  nothing pushed to any remote.
- No frontend change needed: the inventory rides the existing inert-text
  serialization like every other data-level payload.

## Known limitations

- The integer-cell convention "raw 0 = null" means a declared Root `-1`
  surfaces as `root_value -1` only for i2/i4 widths via re-signing; the
  refine-into-signed step is width-generic but exercised for i2/i4 only.
- A zero-row Registry table is reported as `registry_table_absent` under
  the established convention (a zero-size stream is absence); the
  synthetic CFB writer cannot represent a zero-size stream, so the
  empty-but-present case is untestable in fixtures and unobserved in the
  real corpus.
- Key sanitization strips control characters and caps length; RegPath
  absorption (prefix-less key paths) is not otherwise normalized.
- Value prefix categories are presence/shape checks; the data itself is
  never interpreted beyond the documented prefix.
- RemoveRegistry functionality and the `RemoveRegistry` tables remain
  out of scope (undecoded by design).
- Tables beyond Property/File/Component/Media/CustomAction/sequences/
  LaunchCondition/Upgrade/Registry remain undecoded by design.
