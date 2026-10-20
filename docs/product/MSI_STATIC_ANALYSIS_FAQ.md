# MSI Static Analysis — FAQ

This FAQ answers the recurring questions about the bounded,
decode-only MSI static analyzer through the COM-declarations batch
(Icon, Class, MIME, TypeLib, AppId, SelfReg) and the extended
cross-table consistency layer. It complements, and never replaces, the
per-sprint reports in this directory.

**Date:** 2026-10-20
**Sprint commits (local only, nothing pushed):** `61c812d`, `f9bd4eb`,
`f2f04cc`, `addd381`, `de2159e`, `2b1b2ef` (`main`)

---

## Questions about scope

**Which MSI tables does the analyzer decode?**
The analyzer is a *declaration* reader over a fixed, bounded set of
tables: Property, File, Media, CustomAction, LaunchCondition, Upgrade,
Registry, ServiceInstall/ServiceControl, Shortcut, Feature, FeatureComponents,
Directory, CreateFolder, RemoveFile, RemoveFolder, IniFile, RemoveIniFile,
Environment, ProgId, Extension, Verb, MsiFileHash, Icon, Class, MIME,
TypeLib, AppId and SelfReg. Every row is decoded through the same
validated CFB / string-pool / `_Columns` infrastructure.

**What does it produce from these tables?**
Aggregate counters and fixed classification labels only. You get row
counts, unique/duplicate key counts, presence classifications (null
/ empty / marker shapes / operations), documented-action counts and
foreign-key resolution outcomes. You never get identifiers, titles,
file names, section or key text, paths, URLs, variable names, values,
CLSIDs, content types, hashes or command text.

**Does an inventory prove anything dangerous about the package?**
No. The inventories describe what a package *declares* it would do.
Nothing is executed, simulated or evaluated. No verdict, risk weight or
score reads any of these counters; the structural verdict stays
inconclusive on structure alone.

## Questions about classifications

**How is the Environment table classified?**
Per row, the documented leading `Name` prefix characters (`=`, `+`,
`-`, `!`, `*`, combinable) are counted into fixed operation labels
(`set`, `create_if_absent`, `remove_on_uninstall`,
`remove_on_install_match`, `machine_scope`) and the documented
mutually-invalid combinations (`=+`, `!+`, `!=`) are counted as
`documented_invalid_combinations`. A `Value` cell is classified
`null`, `empty` (the documented removal form), `append_marker` /
`prepend_marker` (`[~]` at one end), `formatted_marker`, `plain` or
`unknown_syntax` (both ends). Counts only — nothing is resolved,
expanded or changed.

**What does IniFile/RemoveIniFile report?**
The two tables each carry their own documented `Action` enum and are
counted separately; null `DirProperty` is the documented Windows-folder
default and classified as its own label; Formatted syntax presence
(brackets) is counted as opaque presence; `Section`/`Key`/`Value` text
is never serialized.

**How are file associations (ProgId/Extension/Verb) handled?**
The triangle is decoded with cross-reference validation:
`Extension.Component_`/`Extension.Feature_` resolve against the
complete Component and Feature inventories, `Extension.ProgId_`
against the ProgId key inventory, `Verb.Extension_` against the
Extension key inventory, and `ProgId.ProgId_Parent` against the
ProgId's own key set in a two-pass decode. Null `ProgId_Parent` is a
valid documented row shape, counted separately. The documented
invariant that `Class_`, `Icon_` and `IconIndex` must be Null on
version-independent entries is counted as
`documented_invalid_rows`. Null `ProgId.Class_`/`Icon_`/`IconIndex` on
version-independent entries is the documented valid shape; present
cells are presence-counted only (the Class and Icon inventories decode
in later passes and are not basisses for these cells), as is
`Extension.MIME_`. Nothing is registered, advertised or simulated.

**What is `ordered_verb_rows`?**
The count of Verb rows whose nullable `Sequence` cell is non-null —
the documented default-shell-verb ordering candidates. It is a
presence count, not an evaluation of any shell behavior.

## Questions about missing and broken table states

**Absence is never decoded as data?**
Correct. Absent, declared-empty, malformed, unreadable, unsupported and
truncated are distinct honest statuses. A table absent from the
trustworthy `_Tables` catalog is `*_table_absent` with zero rows
guessed; declared-empty is `empty` and vacuously complete; null or
unreadable required cells make a row `rows_invalid` (never silently
dropped); a truncated decode sets `rows_truncated` and
`inventory_complete=False`.

**How do partial bases affect reference resolution?**
A reference is only ever labelled `unresolved` against a *complete*
basis. When the target inventory is absent, truncated or unusable,
references are `unavailable` — a partial view can never fabricate a
dangling claim. Duplicate target keys make matching references
`ambiguous`; no first-match choice is ever made.

## Questions about MsiFileHash

**Does a MsiFileHash row verify file contents?**
No. The table stores documented 128-bit *source-file* hash
declarations published at packaging time. The analyzer counts rows,
duplicate `File_` keys, foreign-key resolution outcomes and hash-cell
presence only. It never reads a file from any volume, never
recomputes or compares any hash, and a declared row never implies any
existing file matches it. A nonzero `Options` cell (the documentation
requires 0) is counted as a documentation deviation, never a risk
weight.

**What does `hash_parts_present` mean?**
The number of specifically present `HashPart1-4` cells across
processed rows; `hash_parts_null` counts the rest. The 32-bit values
themselves never leave the module.

## Questions about the Class table

**Does a Class row mean a COM server was registered or is malicious?**
No — and it never will be either claim. The Class table is a
*declaration*: each row says what the installer may write during
advertising if that feature is ever installed. The analyzer decodes
the documented columns statically: the compound `(CLSID, Context)`
primary key, the required Component_/Feature_ foreign keys resolved
against complete bases, the nullable ProgId_Default/AppId_/Icon_
references, the four documented Context labels (everything else stays
unknown), the documented DefInprocHandler 1/2/3 handler classes and the
documented inproc-Null invariant (a deviation is counted, never
repaired and never a risk weight). Nothing is registered, activated or
instantiated, no COM state on any machine is inspected, and no CLSID,
ProgId, AppId, handler value or argument text is ever serialized.

**Why is the Class→AppId relationship reported `unavailable`?**
The AppId table is decoded later in the same bounded pass; until its
key basis is usable the reference is reported as unavailable — a
partial view can never fabricate a dangling claim. Once the AppId
inventory decodes, the same counters carry resolved/unresolved outcomes
against its complete basis.

## Questions about the SelfReg table

**Does a SelfReg row mean a file self-registered on the machine?**
No. The table only declares which files the installer *believes*
export a `RegisterServer` entry point — the analyzer never registers
anything, never reads or opens any file and never inspects any
machine. The bounded decode resolves the required `File_` foreign key
against the complete File-key fold inventory (a truncated basis stays
`unavailable`, never a dangling claim) and counts the nullable,
documented non-negative `Cost` at presence level — a negative value is
a counted documentation deviation, never repaired and never a risk
weight. No file key, file name or cost is ever serialized, and a
declared row is never evidence of executed self-registration.

## Questions about the AppId table

**Does an AppId row mean DCOM was configured or a server was started?**
No — and the analyzer never inspects any configuration. The AppId
table declares what the installer *may* configure during advertising.
The bounded decode counts each documented cell honestly: the AppId
GUID is the required primary key (shape-counted, never serialized),
`RemoteServerName`, `LocalService`, `ServiceParameters` and
`DllSurrogate` are counted as null/empty/present/unreadable, and the
`ActivateAtStorage` / `RunAsInteractiveUser` flags follow the
documented "empty or 0 writes nothing" rule — counted as
no_value_written versus value_written, always aggregate, never an
evaluated configuration and never a risk weight. Nothing is
registered, activated, started or inspected here.

**Why does the Class inventory become complete only now?**
The Class `AppId_` foreign key resolves against the AppId key basis
decoded in the same bounded pass. Before the AppId decoder existed the
reference was honestly `unavailable` (never a dangling claim); with
the basis in place, resolved/unresolved outcomes are counted against
its complete basis like every other documented foreign key.

## Questions about the TypeLib table

**Does a TypeLib row mean a type library is registered or loaded?**
No. The table declares what the installer may write during
advertising: the `(LibID, Language)` compound primary key, the required
Component_/Feature_ foreign keys resolved against complete bases and
the nullable Directory_ foreign key. `Language` and `Cost` are
documented as non-negative numbers, so a negative value is counted as
a documentation deviation — never repaired, never a risk weight.
`Version` and `Description` are counted as presence only. Nothing is
registered or loaded and no LibID, description or path fragment is
ever serialized.

## Questions about the MIME table

**A MIME row with an unknown CLSID does not mean the reference is
dangling — why?**
The documented MIME table states the `CLSID` column "can be a CLSID
that already exists on the user's machine". A miss against even a
complete Class-table basis is therefore never a proven dangling
reference: it is counted as `class_references_outside_table`, a
neutral structural observation, and the MIME→Class relationship is
deliberately excluded from the cross-table consistency layer for
exactly this documented reason (the same exclusion logic applied to
every DirProperty relationship). The `Extension_` foreign key, by
contrast, is genuinely constrained to the Extension table and is
resolved against the complete Extension basis like every other
documented foreign key.

## Questions about the Icon table

**Does a decoded Icon row prove the icon payload is valid?**
No — and it never will. The Icon table declares icon assets: `Name`
is the required primary key and `Data` is a documented *object/binary*
column. The `Data` cell carries no decoder-readable content, so it is
classified by raw presence only: `data_cells_declared` (an object
value is declared) versus `data_cells_null` (the raw null cell). The
actual icon payload lives in a separately named CFB stream that the
analyzer's reader never opens, so an icon row is never proof that
usable, valid or renderable icon data exists.

**What do the `object_streams_*` counters mean?**
Real installers store each icon row's payload in a stream named after
the row's `Name` value. The reader compares each declared row's
internal name against the case-folded `icon.`-prefixed entries visible
in the CFB *directory* — a naming-level structural observation only.
`object_streams_matched` counts rows whose declared name has such an
entry; `object_streams_unmatched` counts declared rows without one (a
naming deviation, never a validity claim); `object_streams_name_unreadable`
counts declared rows whose name cell was null, empty or unreadable, so
no association is representable. Stream bodies are never opened, and
`icon_data_stream_entries` counts visible `icon.`-prefixed directory
entries without asserting any row correspondence.

## Questions about the cross-table consistency layer

**What is the consistency report?**
A bounded, deterministic report computed *after* all bounded
inventories are decoded, purely from their own aggregate counters.
Each finding is one fixed relationship label (e.g.
`extension_feature`) paired with one fixed category label
(`reference_not_in_complete_basis`, `target_key_duplicated`,
`reference_cell_malformed`, `basis_unavailable`) and a count.
Zero-count findings are omitted; finding order is fixed; the report
is byte-deterministic for a given package.

**Why is the RemoveFile/IniFile DirProperty relationship missing from
the consistency report?**
Deliberately. `DirProperty` is documented as a *property* reference
resolvable from the Directory table, AppSearch properties or any
other full-path property, so a miss against the Directory inventory
is not a proven dangling reference. The inventories still carry the
raw `dirproperty_*` counters; the consistency layer simply refuses to
mislabel them.

**Why is the MIME→Class relationship missing from the consistency
report?**
For the same documented reason. The MIME table's `CLSID` column "can
be a CLSID that already exists on the user's machine", so a miss
against even a complete Class-table basis is counted
`class_references_outside_table` in the MIME inventory — a neutral
structural observation, never a dangling reference. The MIME→
`Extension_` foreign key, which *is* constrained to the Extension
table, is included as `mime_extension`. The six new inventories
(Class, MIME, TypeLib, AppId, SelfReg, Icon) contribute their
genuinely-constrained foreign-key relationships
(`class_component`, `class_feature`, `class_progid_default`,
`class_appid`, `class_icon`, `mime_extension`, `typelib_component`,
`typelib_feature`, `typelib_directory`, `selfreg_file`) and their
truncation vectors; documented nullable shapes (`*_null` counters)
are valid rows and never findings.

**Is the consistency layer a risk signal?**
No. It is structural metadata, computed with no ML, thresholds or
score inputs. A count describes declared relationships; it never
judges the package.

## Questions about safety

**Does any of this touch the machine?**
No. No file is created, opened, removed or hashed; no path, URL,
registry key, environment variable or service is resolved, read,
written, created or modified; no MSI is installed, executed,
launched, applied or upgraded; no Custom Action is run; no stream,
manifest or cabinet is decompressed or extracted; no network request
is made; no real-world corpus is analyzed here — the real packages in
the acceptance suites stay in the out-of-repo validation folder and
are never committed.

**What about models?**
No model is trained, activated, promoted, or modified; no threshold,
feature schema or compatibility rule changed in this sprint; the
model artifacts remain byte-identical. Routing and compatibility
suites pass with no actual prediction executing.

## Questions about limitations

- Real-package acceptance covers only the three packages actually
  tested — a WiX Toolset CLI x64 MSI, a Node.js x64 MSI and a
  Mercurial MSI. Some decoders are exercised only through synthetic
  fixtures; real samples do not declare every table or every documented
  shape. No other packages were downloaded for this release.
- The row/byte caps (e.g. 4096 or 8192 rows, 128–256 KiB streams) are
  analyzer limits, not documented MSI maxima; oversized genuine tables
  truncate honestly.
- Databases without a readable `_Tables` catalog fall back to the
  legacy stream-presence convention (absent, never empty).
- `_Columns` carries no key/nullability metadata, so nullability is
  never claimed; documented-nullable cells are classified, documented
  required cells report malformed when null.
- MSI detection still rests on directory-name evidence; a container
  crafted to mimic the system/table stream names would pass detection
  (detection is not adversarial hardening).
- A structure verdict is never a malware verdict: no malicious or
  benign claim can arise from this analyzer, with or without a model.
