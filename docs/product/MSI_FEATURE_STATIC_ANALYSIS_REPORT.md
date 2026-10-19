# MSI Feature Static Analysis — Validated

**Decision:** `MSI_FEATURE_STATIC_ANALYSIS_IMPLEMENTED`
**Date:** 2026-10-19
**Base commit:** `837b037` (`MSI_SHORTCUT_STATIC_ANALYSIS_IMPLEMENTED`)

## What was implemented

The smallest reliable bounded inventory of the logical `Feature` table,
sharing the existing CFB reader, stream-name decoding, `_Columns` schema
validation and string-pool/row-decoding infrastructure. The inventory
exists solely to back the documented advertised-shortcut semantics:
Microsoft Learn's "Shortcut Table" page states that for an **advertised**
shortcut the unbracketed `Target` is interpreted as an *Identifier* that
must be a valid foreign key into the Feature table, while a
**non-advertised** shortcut's Target evaluates as a Formatted string.
The previous sprint's "advertised-Feature-key-or-literal ambiguity" for
bare targets is therefore resolved by evidence instead of uncertainty.

No second parser, no Feature-selection engine, no feature tree, no
`FeatureComponents` table, no condition evaluation, no dynamic
behavior analysis, no installation or advertisement simulation.

## Schema validated

All three genuine packages carry the Feature table with the documented
eight common columns, straight from each database's actual `_Columns`:

```
Feature (Feature str PK, Feature_Parent str, Title str, Description str,
         Display i2, Level i2, Directory_ str, Attributes i2)
```

Policy: the `feature` primary-key column must be present and string
(`feature:feature_column_missing_or_not_string` otherwise); a present
`feature_parent` column must be string
(`feature:featureparent_column_not_string` otherwise); every other
documented column is decoded generically by width and never exposed.
Failures follow the established `schema_unsupported`-with-exact-detail
convention; a valid-but-absent table is `feature_table_absent`, never
malformed.

## Feature-key inventory method and privacy boundaries

- The primary key of each safely decoded row is validated against the
  **documented 38-character maximum Feature identifier length**
  (`_MAX_FEATURE_KEY_LENGTH = 38`); over-length keys are counted in
  `invalid_feature_keys` — the row is not fabricated as valid — and are
  excluded from the lookup set.
- Null or invalid string-pool references for the required PK make the
  row `rows_invalid`; no key is retained.
- Duplicate keys are detected **casefolded**, consistent with the
  module's established MSI identifier-resolution conventions, and
  counted in `duplicate_feature_keys`; the fold map retains occurrence
  counts so a shortcut referencing a duplicated key can be reported as
  explicitly *ambiguous* rather than silently resolved to the first hit.
- `Feature_Parent` is folded into aggregate counts only, resolved
  against the complete decoded key set (so forward references resolve):
  `parent_references_absent` (documented root features, null parent),
  `parent_references_resolved`, `parent_references_unresolved`.
  Self-ICE14-style validation is out of scope and not claimed.
- **No Feature key, title, description, parent identifier, level,
  attribute or any other column value is ever serialized.** The public
  `FeatureTableInventory.as_payload()` is aggregate counts and statuses
  only. The map is an internal resolution basis, handed to the shortcut
  decoder and never exposed.

## Shortcut.Target semantics implemented

The bare-target branch of `_decode_shortcuts` now follows the documented
Shortcut data-type rule. New category `advertised_feature_reference`
joins the vocabulary (which keeps `unknown` solely for empty/unclassifiable
targets); resolution status is a distinct field, never conflated with
the category:

| Basis state | `target_status` | Aggregate counter |
| --- | --- | --- |
| complete inventory, unique casefolded match | `resolved` | `targets_feature_resolved` |
| complete inventory, key absent | `unresolved` (a dangling documented FK) | `targets_feature_missing` |
| duplicated Feature key | `ambiguous` | `targets_feature_ambiguous` |
| table absent / undecodable / truncated | `unavailable` | `targets_feature_unavailable_basis` |

A truncated decode returns `None` as the basis — coverage partial can
never support a "definitively missing" claim, so all bare targets
degrade to `unavailable` honestly while already-validated
`[#filekey]` and formatted classifications remain untouched. Raw Target
text remains undisclosed in every branch.

## Resource limits

- `_READER_CAPS["feature"] = 512 KiB` stream window;
  `_MAX_FEATURE_ROWS = 4096`; `_MAX_FEATURE_KEY_LENGTH = 38` (documented).
- Row width and alignment are validated from real `_Columns` widths;
  a truncated decode sets `rows_truncated` and nulls the basis.
- `keys_known`, `duplicate_feature_keys` and `invalid_feature_keys`
  are bounded aggregates; no unbounded strings or the full table are
  retained beyond the fold map needed for resolution.

## Real-package results (decode-level, bounded)

| Package | Feature table | Rows | Keys | Dup | Invalid | Parents (absent/res/unres) | Shortcuts | Bare-target outcomes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| WiX 3.14 `wix-cli-x64.msi` | decoded | 1/1 | 1 | 0 | 0 | 1/0/0 | table absent | n/a (no rows to resolve) |
| Node `node-v22.23.3-x64.msi` | decoded | 7/7 | 7 | 0 | 0 | 5/2/0 | 4 formatted | 0 bare targets; basis decoded, nothing fabricated |
| Mercurial `mercurial-1.6.2.msi` | decoded | 5/5 | 5 | 0 | 0 | 1/4/0 | 4 rows | **3 bare targets resolved**, 1 formatted, 0 unknown |

Mercurial's three bare targets (`Documentation`-shaped identifiers,
casefold-matched) now resolve against its validated five-key Feature
inventory; the previous sprint's `targets_unknown: 3` becomes
`targets_feature_resolved: 3` with zero fabrication. No raw feature key
or raw target text appears anywhere in the payloads.

## Exposure policy

- `MsiSummary` gains four fields: `feature_attempted`, `feature_status`,
  `feature_detail`, `feature_inventory` (aggregate payload).
- The features dict gains the established four keys
  (`feature_attempted` / `feature_status` / `feature_decoded` /
  `feature_inventory`); every rendered string is inert text; no
  clickable targets, paths or executable UI actions.
- Shortcut payload additions are aggregate-only: `feature_basis_status`,
  `feature_keys_known`, `targets_feature_resolved/missing/ambiguous/
  unavailable_basis`, plus per-entry `target_status` values `resolved`/
  `unresolved`/`ambiguous`/`unavailable` alongside the existing file-
  reference statuses.

## Tests

- `tests/unit/test_analyzers/test_msi_database.py`: **170 passed**
  (previous 167, re-scoped to the documented semantics + new
  `test_feature_schema_refusals_and_failures`,
  `test_features_expose_allowlists`, `test_summary_wires_feature_inventory`;
  schema refusals, misaligned rows, malformed `_Columns`, null PK,
  duplicate/over-length keys, cyclic FAT chain, CFB v4 mirror, no-leak).
- `tests/integration/test_msi_real_file_acceptance.py`: **43 passed**
  (41 prior, updated to the resolved Mercurial semantics + new
  `TestRealFeatureInventory` with an aggregate-only allowlist test and a
  truncated/absent-basis degradation test against real decoder paths).
- Regressions: MSI analyzer + `tests/integration/test_msi_validation.py`
  + ML gate (`test_compatibility_matrix.py`, `test_capability_routing.py`)
  = **144 passed**; FastAPI upload/workflow subset = **23 passed**.
- Ruff: clean on all five touched files (2 auto-fixes: E501 + I001).
- Model artifacts byte-identical post-sprint:
  - xgboost `a763c06f3bc03798d6916c335422baa17e650c7a3889a110cf706e7fc58c7ab8`
  - lightgbm `71cea658cb6f875882965f107915a1be33e2d88c6aaeccdb636f75a091ded5fe`
  - random_forest `9925e613ed71f1e01e8462af0d953597afaf3410d9034e0f0d1cee28e0d19ebd`

## Safety confirmations

- Static/structural inspection only; no msiexec, no installation
  simulation, no feature selection/level/advertisement evaluation, no
  condition evaluation, no Component/Feature relationship inference, no
  payload extraction, no network, no registry, no SCM access, no
  shortcut creation.
- No risk weights added for Feature presence, row counts, duplicates,
  invalid keys, parents, advertised classification or resolution
  outcomes; features dict contains no risk/verdict keys (asserted);
  MSI remains `static_heuristic` with ML inference refused by the
  compatibility gate (regression-verified).
- Verdict stays inconclusive; absence ≠ malware; resolution never
  implies the Feature is installed, selected, advertised or launched,
  nor that the shortcut will be created.
- Raw Shortcut.Target text and Feature_Parent/Title/Description values
  disclosed: NEVER. Feature primary keys disclosed: NEVER.
- No MSI binaries, credentials, scratch paths or samples committed; the
  genuine samples remain in the out-of-repository corpus.
- Nothing pushed: local changes only, `pushed: false`.

## Known limitations

- `table_contents_decoded` remains `False`; Feature columns other than
  the PK/parent pair are decoded and discarded, never exposed.
- A valid-but-empty Feature table is indistinguishable from absence in
  the current zero-size-stream convention (as established for Registry
  and service tables) — untestable in fixtures, honestly documented.
- Truncated Feature coverage disables positive resolution claims
  entirely (resolved/unresolved/ambiguous → unavailable), by design.
- Self-referential Feature_Parent (ICE14-style) is not validated;
  parents and duplicates are counted, never tree-built.
- FeatureComponents, Condition, Upgrade-related Feature columns and
  public Feature inventories remain out of scope; bare-target
  resolution relies on package-provided rows only.
- Row-cap-limited synthetic coverage: the `_MAX_FEATURE_ROWS` truncation
  path is exercised via monkeypatched cap (real packages decode fully
  within limits; a genuine >4096-feature package is unavailable).
