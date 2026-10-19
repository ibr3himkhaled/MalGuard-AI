# MSI Property Static Decoding — Sprint Report

**Decision: `MSI_PROPERTY_STATIC_DECODING_IMPLEMENTED`** · 2026-10-19 · base `aa09cf8`

## What this sprint adds

For five sprints the MSI analyzer proved a package *is* an installer database
while refusing to read a single stream body. This sprint goes exactly one
bounded step further: five allowlisted property rows — `ProductName`,
`Manufacturer`, `ProductVersion`, `ProductCode`, `UpgradeCode` — are decoded
from the *actual database structures* (`_StringPool` + `_StringData` string
table, `_Columns` schema, the `Property` data stream), never from a byte scan
of the file. Everything else about the analyzer's honesty stays as it was:
no other table is row-decoded, no embedded cabinet is read, no verdict or
risk rule moves.

## How the decode works (all validated against genuine packages)

1. **Stream names.** Table streams are stored with the in-database name
   encoding (the `\u4840` marker observed since the identity sprint): a
   6-bit alphabet (`0-9A-Za-z._`) packs two characters per UTF-16 unit at
   `0x3800 + (second << 6) + first`, one at `0x4800 + first`; `0x4840` marks
   a table stream, whose payload is the table's own name. The decoder
   handles both the mangled layout (all three genuine packages) and the
   plain layout, from the same generic rules — no publisher hardcoding.
2. **Reading stream bodies.** A narrowly scoped bounded reader
   (`_BoundedCfbReader`) interprets the header/DIFAT/FAT exactly like the
   shared directory walker (sector *N* at `(N+1) × sector_size`, both CFB v3
   512-byte and v4 4096-byte sectors) and adds what bodies need: the mini
   FAT, the root entry's mini-stream pool (the root is always FAT-chained
   regardless of size), and per-entry sizes. Every chain is loop-checked,
   length-guarded and offset-validated; sizes are capped per stream
   (8/4/1/0.25 MiB) inside the existing 50 MiB family window.
3. **String pool.** `_StringPool` is a codepage (with `0x80000000` =
   long-refs flag) plus `(length, refcount)` entries — `(0, nonzero)`
   continues with a uint32 length. `_StringData` is the flat concatenation;
   row refs are 1-based (id 0 = the empty lead entry, refcount 0).
4. **Schema from real metadata.** `_Columns` is column-major
   `(Table, Number, Name, Type)` uint16 rows; numbers arrive XOR-`0x8000`
   flagged, and `Type` carries the attribute bitfield (`0x800` =
   string-typed, matching 0xAD48 = `Str(72)` primary key on real packages).
   The `Property` table must have exactly two string-typed columns named
   `Property`/`Value` numbered (1, 2), or the attempt refuses with
   `schema_unsupported` instead of improvising.
5. **Rows.** `Property` data is column-major `(Property, Value)` string-ref
   rows. Only the five allowlisted names are reported; other rows can hold
   licence keys or secrets and are never even parsed into the result.
   Values are capped at 512 chars, stripped of control characters, and stay
   inert data (serialization and the UI own escaping).

## Honest outcomes, not silent guesses

Every attempt terminates in exactly one status:
`decoded` · `streams_absent` · `unreadable` · `refs_too_wide` (long-refs
databases refused, never mis-parsed) · `codepage_unsupported` ·
`schema_unsupported` · `limit_exceeded` · `not_attempted` (identity unconfirmed
or window truncated). A decode failure can never crash the worker or change
the file's classification; the verifier stays a CFB/MSI/whatever it was.

## Real-package evidence (production code path, no fixture)

| Package | Decoded values |
|---|---|
| WiX 7.0.0 (v4/4096 B) | WiX Toolset Command-Line Tools / WiX Toolset / 7.0.0.0 / `{FEEA287E-…32B8}` / `{3BA538C0-…2FAB}` |
| Node.js 22.23.3 (v4/4096 B, 50 MiB-window package) | Node.js / Node.js Foundation / 22.23.3 / `{8077DB9D-…B734}` / `{47C07A3A-…7C28}` |
| Mercurial 1.6.2 (v3/512 B, 2010 distutils) | Mercurial 1.6.2 / Matt Mackall and others / 1.6.2 / `{66AB41B3-…052D}` / `{A1CC6134-…F7CF}` |

Three publishers, two CFB major versions, spanning 2010–2026 authoring —
the same generic decoder produced all of them, asserted verbatim in the
gated real-file suite (14/14, zero skips).

## Tests

`tests/unit/test_analyzers/test_msi_database.py` — 27 tests over synthetic,
structurally valid CFB database fixtures (real FAT + mini-FAT chains, both
sector sizes, both name layouts): happy decode; per-case refusals (absent
streams, malformed pool, pool overrun, invalid refs, truncated/misaligned
payloads, integer-typed and single-column schema, cyclic FAT and mini
chains, long-refs, unsupported codepage, patched budgets); safety guarantees
(secret-like decoy property never exposed, absent ≠ invented, deterministic
duplicates, control-char sanitization with inert HTML-like text, value cap,
no-hang chain guards); features/summary wiring with
`table_contents_decoded` still `False`.

Regressions: MSI unit + real-file + integration validation 58 · file-type
validation + detector 32 · analyzer unit total 286. Ruff clean on touched
files. Risk/verdict untouched: the real-file workflow still ends in the
`"was not trained on 'msi' files…"` refusal with score 0.0 and no risk
breakdown, and no feature key is risk-shaped.

## Boundaries (unchanged and new-but-narrow)

* Only four database streams are ever read: `_StringPool`, `_StringData`,
  `_Columns`, `Property`. Cabinets, `File` payloads, `CustomAction` targets
  and every other table remain untouched; no reactors, no extraction, no
  execution, no `num_embedded_files`.
* Property values are package text. They are never evidence of publisher
  identity (Authenticode is) and never a risk or verdict input; absence of a
  property is not a suspicion either.

## Limitations

* Long-string-ref databases (pool flag `0x80000000`) are refused honestly;
  none of the three genuine packages uses that mode, so the refusal is
  fixture-tested only.
* The Property allowlist is the entire decodable surface: the rest of the
  database (table contents, embedded-cabinet counts) remains undecoded by
  design and is not silently promised by any schema.
* No real plain-named MSI exists in the corpus; the plain layout is covered
  by synthetic fixtures only.

## Safety

Nothing executed or installed (no `msiexec`, no installer service, no Custom
Action), nothing extracted or followed, no network requests, samples and
scratch paths never committed, no remote push. Model artifacts byte-identical
to the sprint baseline.
