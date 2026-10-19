# MSI Shortcut Static Analysis — Validated

**Decision:** `MSI_SHORTCUT_STATIC_ANALYSIS_IMPLEMENTED`
**Date:** 2026-10-19
**Base commit:** `49c6b25` (`MSI_SERVICE_INSTALL_CONTROL_STATIC_ANALYSIS_IMPLEMENTED`)

## What was implemented

Bounded, static-only decoding of the logical `Shortcut` table, sharing
the existing CFB reader, stream-name decoding, `_Columns` schema
validation, string-pool/row-decoding and Component-name infrastructure
(`_decode_component_table` is reused verbatim; no second parser, no
shortcut creation, no target execution, no filesystem access, no icon
payload reading).

**Real schema validated** (Node.js and Mercurial carry the table with
the documented 12 common columns; the four MUI columns appear as null
string/integer references and are tolerated-and-not-exposed):

```
Shortcut (Shortcut str PK, Directory_ str, Name str, Component_ str,
          Target str, Arguments str, Description str, Hotkey i2,
          Icon_ str, IconIndex i2, ShowCmd i2, WkDir str)
```

Column names/types come from each package's actual `_Columns` rows;
integer widths are honored generically. Required-column policy:
`shortcut`/`directory_`/`name`/`component_`/`target` all string.
Optional-string (`arguments`, `description`, `icon_`, `wkdir`,
`displayresourcedll`, `descriptionresourcedll`) and optional-integer
(`hotkey`, `iconindex`, `showcmd`, `displayresourceid`,
`descriptionresourceid`) columns must be correctly typed when present
and are otherwise simply absent from the per-row payload (value `None`
in the vocabulary). Failures follow the established
`schema_unsupported`-with-exact-detail convention; a valid but absent
table is `shortcut_table_absent`, never malformed.

## Target classification (documented only)

Microsoft Learn's "Shortcut Table" page documents the Target column as
type *Shortcut*: an **advertised** shortcut's Target must be an external
key into the Feature table (Feature table not decoded in this module),
while a **non-advertised** shortcut's Target evaluates as a Formatted
string that "should contain a property identifier enclosed by square
brackets". The decoder therefore reports exactly three honest
categories, with **raw Target text never exposed in any of them**:

| Category | Rule | Resolution |
| --- | --- | --- |
| `file_table_reference` | whole value matches documented `[#filekey]` | inner key casefold-resolved against a bounded File-PK basis: `resolved` / `unresolved` / `unavailable` (basis missing or truncated) |
| `formatted_property_reference` | contains a bracketed Formatted identifier (e.g. `[%ComSpec]`, `[INSTALLDIR]node.exe`, `[ARPHELPLINK]`) | presence only; nothing expanded or resolved |
| `unknown` | bare identifier (advertised-Feature-key-or-literal ambiguity) or unclassifiable shape | never fabricated |

The inner `[#filekey]` identifier is itself withheld — only the
relationship status is serialized. No property is expanded, no path is
built, no URL is followed.

## Name, Description and the remaining fields

- **Name** (documented *Filename* type `short|long`): `short_and_long`
  rows expose the sanitized long part (≤256 chars); `short_only` rows
  expose the sanitized whole value. The short-name part is not
  serialized and no missing long name is invented.
- **Description**: sanitized inert text ≤256 chars, HTML/script-like
  content stays ordinary text; undecodable references report
  `unavailable`.
- **Arguments**: presence-only via the raw string-pool reference
  (`absent` / `present_not_exposed` / `unavailable`) — never decoded,
  expanded, or displayed. Real evidence: Node's `"/k [INSTALLDIR]
  nodevars.bat"`-style arguments and Mercurial's arguments never pass
  the allowlist.
- **Icon_**: presence-only via the raw string reference; **icon
  payloads are never read, extracted, decoded, rendered or executed**.
  No Icon-table decoder exists, so no icon resolution is claimed
  (`icon_status` is the only field).
- **IconIndex**: documented Integer; bounded decoded value exposed
  (real packages show index `0`).
- **ShowCmd**: exactly the documented ShowWindow values — `1
  normal_window`, `3 maximized_window`, `7 minimized_window` — with
  null ⇒ `absent` and anything else honestly `unknown` (value
  preserved). Nothing is launched; no behavior is reproduced.
- **Hotkey**: presence-only per the task policy
  (`absent` / `present`); the documented virtual-key-plus-modifier
  encoding is deliberately *not* interpreted — no keyboard simulation,
  no modifier decomposition.
- **WkDir**: documented as a directory-property name; resolved only
  against the Directory-name basis: `absent` / `resolved` /
  `unresolved` / `unavailable`; text withheld.

## Cross-table relationships

- **Component_**: resolved against the reused bounded Component
  inventory (`resolved` / `unresolved` / `unknown` when that decode
  fails). A valid reference is not proof a shortcut will be created.
- **Directory_ + WkDir**: resolved against a **minimal internal
  Directory-name basis** (`_decode_directory_names` — a bounded read of
  the Directory table's primary-key column only, validated schema,
  ≤4096 rows). The Directory table is not otherwise decoded or exposed
  by this module; the basis status and `directory_names_known` count
  are reported, identifiers are never serialized, and no local path is
  ever constructed. A truncated basis yields `unavailable`, never a
  fabricated `unresolved`.
- **Target → File**: only through the documented `[#filekey]` rule,
  against a bounded File-PK basis (`_decode_file_keys`, same pattern);
  a plain Formatted text that happens to match a file name is **not**
  misclassified (the bare-target row stays `unknown`).
- **Icon**: presence-only; the Icon table is not decoded, so the
  relationship is honestly never claimed either way beyond presence.

## Caps and partial results

Shortcut stream cap 512 KiB and Directory-basis cap 256 KiB in
`_READER_CAPS`; 4096 rows max (`rows_truncated`), 128 serialized
entries max (`entries_truncated`); 256-char name/description caps. The
File/Directory bases cap at 4096 rows each and refuse themselves
(`unavailable`) when truncated so mapping can never assert a false
"missing". Misaligned rows, corrupt `_Columns`, cyclic FAT chains and
oversized tables land in the established status vocabulary without
affecting the other nine inventories. Duplicates are counted casefolded
(`duplicate_shortcut_rows`).

## Genuine-package results (out-of-repo corpus)

| Package | Shortcut | Rows | Targets | Notes |
| --- | --- | --- | --- | --- |
| WiX Toolset 7.0.0 | `shortcut_table_absent` | — | — | directory table present but shortcut basis not exercised |
| Node.js 22.23.3 | `decoded` | 4/4 | 4× `formatted_property_reference` | `normal_window` ×2; every Directory_/WkDir/Component resolved; 3 `short_and_long` + 1 `short_only`; 512 directory names known |
| Mercurial 1.6.2 | `decoded` | 4/4 | 3× `unknown` (bare `Documentation`-style identifiers), 1× `formatted_property_reference` (`[ARPHELPLINK]`) | icons present ×4 (`present_not_exposed`), IconIndex `0`; all references resolved; 56 directory names known |

No shortcut rows were fabricated; no target opened; no path resolved.
The real-file tests additionally assert that no Target/Arguments text
(`msiexec`, `[INSTALLDIR]`, `[ProductCode]`) appears in any serialized
output.

## Validation results

- `tests/unit/test_analyzers/test_msi_database.py`: **167 passed**
  (156 prior + 11 new Shortcut tests: full documented classification,
  absence, mapping-without-bases, seven schema refusals, required nulls
  and bad references, misalignment/columns mirror/CFB v4, rows+entries
  caps with honest truncation, privacy/sanitization, vocabularies,
  feature/summary allowlists).
- `tests/integration/test_msi_real_file_acceptance.py`: **41 passed**
  (37 prior + 4 new `TestRealShortcutInventory`).
- MSI regression sweep (`test_msi_analyzer.py` +
  `tests/integration/test_msi_validation.py`): **44 passed**.
- ML compatibility gate (`test_compatibility_matrix.py` +
  `test_capability_routing.py`): **100 passed** — MSI remains
  static-only, inference refused and never executed; no candidate is
  selected.
- FastAPI upload/analyze workflow subset: **3 passed**.
- Ruff: **All checks passed!** on all five touched files (2 auto-fixes:
  line splits).

## Safety confirmation

- **No shortcut was created, opened, executed or resolved**; no
  IShellLink or shell API exists in the diff; no subprocess, network
  call or command execution was introduced.
- **No filesystem path was constructed or accessed** from Directory_,
  WkDir or Target values — mapping is identifier-to-identifier against
  in-package tables only.
- **No icon payload was read**; `Icon_` is presence-only.
- **No Target or Arguments text was exposed** — asserted against real
  package data (`[%ComSpec]`, `[INSTALLDIR]node.exe`, `msiexec.exe`,
  `/x [ProductCode]`) and fixture secrets (`-q --flag`, `[#GhostFile]`,
  directory identifiers) in serialized output.
- **No risk keys or weights** exist for shortcut presence, counts,
  names, relationships, target categories, ShowCmd/hotkey values or
  unresolved references; unresolved targets are honestly `unknown`
  (bare identifiers may be legitimate advertised Feature keys or
  literals) and never a malicious verdict.
- **Model artifacts byte-identical** after the sprint: xgboost
  `a763c06f…cf706e7fc58c7ab8`, lightgbm `71cea658…a091ded5fe`,
  random_forest `9925e613…e28e0d19eb` (`models/*_v1.0.joblib`). No
  model was trained, activated, promoted or modified; no inference
  executed for MSI.
- **Nothing was pushed**; no binaries, installers, CABs, icons,
  samples, credentials or scratch paths were committed; genuine
  installers remain outside the repository.

## Known limitations

- The **Feature table is not decoded**: bare-identifier targets
  (advertised Feature keys vs literals) can only be reported `unknown`
  — the documented ambiguity is preserved, never guessed. Classifying
  those against a Feature table is a natural follow-up sprint.
- The Directory table is decoded **only as a minimal internal
  name-basis** (primary-key column) for relationship resolution; no
  Directory inventory is exposed and DefaultDir values are not
  serialized.
- The **Icon table is not decoded**; icon relationships beyond presence
  are unavailable.
- The four documented MUI resource columns (DisplayResourceDLL,
  DisplayResourceId, DescriptionResourceDLL, DescriptionResourceId) are
  schema-tolerated but not exposed.
- A zero-row Shortcut stream is not representable in fixtures
  (zero-size stream = absence convention, carried from the Registry
  sprint); unobserved in the corpus.
- The real packages declare no `[#filekey]` target, so the
  file-reference path is exercise-deeper only in synthetic fixtures.
