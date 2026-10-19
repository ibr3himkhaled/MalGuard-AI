# MSI ServiceInstall & ServiceControl Static Analysis — Validated

**Decision:** `MSI_SERVICE_INSTALL_CONTROL_STATIC_ANALYSIS_IMPLEMENTED`
**Date:** 2026-10-19
**Base commit:** `e39d57a` (`MSI_REGISTRY_STATIC_ANALYSIS_IMPLEMENTED`)

## What was implemented

Bounded, static-only decoding of the logical `ServiceInstall` and
`ServiceControl` tables, sharing the existing CFB reader, stream-name
decoding, `_Columns` schema validation, string-pool/row-decoding and
Component-name infrastructure (`_decode_component_table` is reused
verbatim for relationship status; no second parser, no Service Control
Manager access, no registry access, no execution path).

**Fixture-validated schema (the three genuine packages carry neither
table):**

```
ServiceInstall (ServiceInstall str, Name str, DisplayName str,
                ServiceType i4, StartType i4, ErrorControl i4,
                LoadOrderGroup str, Dependencies str, StartName str,
                Password str, Arguments str, Component_ str)
ServiceControl (ServiceControl str, Name str, Event i2,
                Arguments str, Wait i2, Component_ str)
```

Column names/types come from each database's actual `_Columns` rows; the
integer widths are honored generically, not hard-coded.

**Required-column policy (schema validation):**

- `ServiceInstall`: `serviceinstall` string (primary key), `name`
  string, `servicetype`/`starttype`/`errorcontrol` integers,
  `component_` string. The optional `displayname`, `loadordergroup`,
  `dependencies`, `startname`, `password`, `arguments` columns must be
  string-typed when present; the documented trailing `Description`
  column is tolerated and not exposed.
- `ServiceControl`: `servicecontrol` string (primary key), `name`
  string, `event` integer, `component_` string; `arguments`
  string-typed and `wait` integer-typed when present.

Anything weaker or oddly typed is refused as `schema_unsupported` with
the exact column detail. Status vocabulary follows the established
conventions (`service_install_table_absent`,
`service_control_table_absent`, `unreadable`, `limit_exceeded`,
`refs_too_wide`, `codepage_unsupported`, `schema_unsupported`, plus the
shared-`_Columns` corruption mirror to all nine inventories).

## Documented semantics (Microsoft Learn, "ServiceInstall Table" /
## "ServiceControl Table")

### ServiceInstall.ServiceType (decomposed flag bits)

| Bit | Label | Note |
| --- | --- | --- |
| `0x0001` | `kernel_driver` | documented service type the installer cannot install |
| `0x0002` | `file_system_driver` | documented service type the installer cannot install |
| `0x0010` | `win32_own_process` | installable |
| `0x0020` | `win32_shared_process` | installable |
| `0x0100` | `interactive` | installable, combined with `0x0010`/`0x0020` |

Any other bit ⇒ `service_type_status "unknown"` (value preserved). A
zero value (nothing specified, invalid per the table) is also `unknown`.

### ServiceInstall.StartType

| Value | Label |
| --- | --- |
| `0x0002` | `auto_start` |
| `0x0003` | `demand_start` |
| `0x0004` | `disabled` |

Boot/system start (`0x0`/`0x1`) are documented values the installer
cannot use; anything outside the three installable values stays
`unknown`. **A start declaration is package metadata, never evidence
that a service exists on, or is configured for, the current machine.**

### ServiceInstall.ErrorControl

`0x0000 ignore`, `0x0001 normal`, `0x0003 critical`, plus the
`msidbServiceInstallErrorControlVital` composite bit `0x8000` (reported
as `error_control_vital`). Bits outside `0x0003|0x8000` or a base value
of `2` ⇒ `unknown` (value preserved). Not guessed from example data.

### ServiceControl.Event (install-time vs uninstall-time)

| Bit | Label |
| --- | --- |
| `0x0001` / `0x0010` | `start` during installation / uninstallation |
| `0x0002` / `0x0020` | `stop` during installation / uninstallation |
| `0x0008` / `0x0080` | `delete` during installation / uninstallation |

`0x0004`/`0x0040` are documented as **reserved** (no event semantics)
and therefore trip `unknown_event_bits` too, as do any undocumented
bits; the validated numeric value is preserved alongside the lists.
Decoding a bit is not executing an event; nothing was started, stopped
or deleted.

### ServiceControl.Wait

Null ⇒ `absent` (documented: behave like value `1`, wait up to 30 s);
`0` ⇒ decoded (pending-state only); `1` ⇒ decoded (wait). Any other
value stays `unknown` with the value preserved.

## Sensitive fields — withheld by construction

- **Password**: the raw string-pool reference alone decides
  `absent` / `present_not_exposed` / `unavailable`
  (`_service_ref_status`). The referenced content is **never decoded**,
  returned, logged or expanded — presence needs no text.
- **StartName**: same presence-only treatment. No
  system-vs-custom-account classification is attempted, precisely to
  avoid a naive substring guess.
- **Arguments** (both tables): same presence-only treatment; no length
  display that would require decoding sensitive content; no expansion,
  resolution or interpretation.
- **Dependencies**: the documented `[~]`-null-separated representation
  is parsed **for counts only** — `dependency_entry_count` (capped 64,
  `dependencies_truncated` flagged) — while dependency/group names are
  never exposed (`[~]`-counting is the documented syntax; a malformed
  field degrades to counts of the separable tokens, never fabricated
  entries).
- **LoadOrderGroup**: the one optional text field exposed, bounded to
  128 chars, sanitized (`_sanitize_text`), unexpanded and inert.
- Service/display names: bounded to 256 chars, sanitized, serialized as
  inert text (control characters stripped, script-like text kept inert).

## Component and service references

- `Component_` resolves against the reused bounded Component inventory:
  `resolved` / `unresolved` / `unknown` (when the Component decode is
  not `decoded`). Identifiers are not serialized.
- `ServiceControl.Name` maps against the decoded `ServiceInstall`
  names (casefold normalization): `resolved`, `ambiguous` (duplicate
  definitions — `duplicate_service_name_rows` counts them),
  `not_found_in_decoded_service_installs`, or `unavailable` when the
  ServiceInstall decode is missing, failed or **truncated** (rows **or**
  serialized entries — a truncated decode cannot prove a service is
  undefined). An unmatched reference targets a service managed
  elsewhere; it is never a malicious verdict and never queried.

## Caps and partial results

Per-table stream caps 512 KiB each in `_READER_CAPS`; 4096 rows max
(`rows_truncated`), 128 serialized entries max (`entries_truncated`);
25-char/256-char bounded name fields; dependency token cap 64. All rows
beyond the caps are still counted (`rows_decoded`) without allocation
by untrusted counts. Misaligned rows, cyclic FAT chains, corrupt
`_Columns`, bad pool references and oversized tables all fail into the
established status vocabulary without affecting the other eight
inventories or raising.

## Genuine-package results (out-of-repo corpus)

| Package | ServiceInstall | ServiceControl |
| --- | --- | --- |
| WiX Toolset 7.0.0 | `service_install_table_absent` | `service_control_table_absent` |
| Node.js 22.23.3 | `service_install_table_absent` | `service_control_table_absent` |
| Mercurial 1.6.2 | `service_install_table_absent` | `service_control_table_absent` |

None of the three installers declares or controls a service — reported
honestly; no rows were fabricated. Their other inventories (Property,
File, Media, CustomAction, sequences, LaunchCondition, Upgrade,
Registry) remain decoded/intact exactly as before. The decode coverage
therefore rests on synthetic CFB fixtures exercising the real decoder
(not mocks).

## Validation results

- `tests/unit/test_analyzers/test_msi_database.py`: **156 passed**
  (142 prior + 14 new service tests: full documented classification,
  absence, mapping-without-installs, schema refusals for both tables,
  required nulls, sensitive-ref unavailability, misalignment, columns
  mirror, rows/entries caps + honest truncation mapping, CFB v4
  4096-sector path, privacy/sanitization, Description-tolerance,
  feature/service allowlists, summary wiring, vocabularies).
- `tests/integration/test_msi_real_file_acceptance.py`: **37 passed**
  (34 prior + 3 new `TestRealServiceInventories`).
- MSI regression sweep (`test_msi_analyzer.py` +
  `tests/integration/test_msi_validation.py` + decoder tests): **200
  passed**.
- ML compatibility gate (`test_compatibility_matrix.py` +
  `test_capability_routing.py`): **100 passed** — MSI remains
  static-only with inference refused, never executed; no experimental
  candidate is selected.
- FastAPI upload/analyze workflow regression subset: **3 passed**.
- Ruff: **All checks passed!** on all five touched files (2 auto-fixes:
  import sort, line split).

## Safety confirmation

- No service was installed, started, stopped, queried or deleted. No
  Service Control Manager or Windows service API call exists in the
  diff.
- No Windows Registry was read or written by the decoder; the MSI
  *Registry-table* decoder from the prior sprint is unchanged.
- Password, StartName and Arguments contents of both tables were never
  decoded, serialized or logged (raw-pool-reference presence checks
  only); dependency and service-definition texts are withheld
  (`svc1`, `GroupOmega` are asserted absent from output in tests).
- No risk keys or weights were added for any service observation;
  absence ≠ malware, a start declaration is not a configured machine
  state, an unmatched control reference targets a service managed
  elsewhere and is never a malicious verdict.
- Model artifacts remain byte-identical after the sprint: xgboost
  `a763c06f…cf706e7fc58c7ab8`, lightgbm `71cea658…a091ded5fe`,
  random_forest `9925e613…e28e0d19eb` (`models/*_v1.0.joblib`). No
  model was trained, activated, promoted or modified; no inference was
  executed for MSI.
- No binaries, installers, CABs, samples, credentials or scratch paths
  were committed; genuine installers stay outside the repository.
- Nothing was pushed; all changes are local.

## Known limitations

- Fixture integer widths: ServiceType/StartType/ErrorControl declared
  i4 and Event/Wait i2 in the default fixture schema; other declared
  widths are honored by the decoder but less exercised.
- A synthetic `Wait = 0` is indistinguishable from null in the fixture
  encoder's raw representation (raw `0` is the null cell); the decoder
  distinguishes them correctly from real encodings (raw `0x8000`
  debiases to `0`), and the null case is documented as wait-like.
- `ServiceInstall.Description` is tolerated in the schema but not
  exposed.
- Zero-row service tables report `*_table_absent` (the zero-size-stream
  absence convention carried from the Registry sprint).
- The three genuine packages carry neither table; the real-file tests
  therefore assert honest absence plus intact neighboring inventories
  only.
