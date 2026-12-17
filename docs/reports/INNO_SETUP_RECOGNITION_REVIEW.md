# Inno Setup Recognition Review

Date: 2026-12-17
Reference case: `LocalSend-1.19.0-windows-x86-64.exe`
(SHA-256 `0df76352124634c8d998867b813cb5ae96613f4a3b6e52d8d3e497dba63c01e0`,
19,907,936 bytes).

## 1. Current recognition architecture (before this change)

The PE evidence path is:

1. `PEAnalyzer.extract_features` calls
   `extract_pe_contract_features(..., context=...)`.
2. `build_pe_raw_record` parses the PE with `pefile` and stores
   `_section_block(pe, data, context=context)` as `raw["section"]`.
3. `PEAnalyzer` forwards that block to the evidence sidecar as
   `pe_indicators["pe_layout"]`.
4. `RiskEngine` renders the measured overlay facts and the recognized
   `overlay.container` in the **High Entropy** finding description.

`_section_block` already measured, from the real bytes:

- overlay `offset` (`pefile.get_overlay_data_start_offset()`),
- overlay `size` and `size_ratio`,
- overlay Shannon entropy,
- `container`, via `_container_signature(tail)`.

`_container_signature` inspected only `tail[:64]` and recognized:

- `7z` (`7z\xbc\xaf\x27\x1c`),
- `rar` (`Rar!\x1a\x07`),
- `zip` (`PK\x03\x04` / `PK\x05\x06` / `PK\x07\x08`),
- `cab` (`MSCF`),
- `msi` (CFB magic),
- `nsis` (`NullsoftInst` anywhere in the first 64 bytes),
- `inno` (`head.startswith(b"Inno Setup")`),
- `installshield` (`InstallShield` anywhere in the first 64 bytes).

Generic overlay detection was **not** misclassifying the installer payload
as malicious. It measured the overlay correctly and reported it as
unexplained because the prefix check returned `None`; the risk wording
`no installer/archive container was recognized` was accurate for that check.

## 2. Root cause of the LocalSend recognition failure

The exact LocalSend installer has:

| Item | Value |
|------|-------|
| PE image sections raw end / overlay offset | 947,712 |
| Overlay size | 18,960,224 bytes (95.24%) |
| Overlay entropy | 7.9999908887 (~8.00) |
| First overlay bytes | `7a 6c 62 1a 5d 00 00 80 ...` |
| First overlay ASCII | `zlb\x1a` + compressed chunk bytes |
| Inno Setup loader offset table | RCDATA resource type `10`, ID `11111`, file offset 944,028 |
| Offset table version | 2 |
| `TotalSize` | 19,892,343 |
| `OffsetEXE` | 18,695,145 |
| `Offset0` | 18,564,233 |
| `Offset1` | 947,712 (= overlay offset) |
| Offset table CRC | valid |
| Setup data ID at `Offset0` | `Inno Setup Setup Data (6.7.0)` (64-byte NUL-padded array) |
| Compressed `setup.e32` header at `OffsetEXE` | CRC32 valid, stored size 1,197,185, compressed=1 |
| Table `TableCRC` | valid (`0xc1ebdaf1`) |

The `Inno Setup Setup Data (6.7.0)` marker is at file offset 18,564,233
(overlay-relative 17,616,521), not at the start of the overlay. The overlay
starts with Inno Setup's `ZLIBID` compressed-chunk marker (`zlb\x1a`). The old
check `head.startswith(b"Inno Setup")` therefore missed modern Inno Setup
layouts; it also only matched a generic string and could not validate an
actual installer structure. This was an incomplete signature catalog /
incorrect assumption about where the Inno marker lives, not a measured
entropy defect.

The PE32 bootstrapper is also an expected Inno Setup shape: the official
LocalSend build uses Inno Setup with `x64compatible` architecture settings;
the 32-bit SetupLdr bootstrapper installs the x64 application payload. PE32
machine type alone is not an architecture-mismatch finding for an installer
stub.

## 3. Structural evidence used by the improved implementation

`malguard/analyzers/pe/raw_record.py` now validates the Inno Setup structure
defined by Inno Setup's `SetupLdr` (`TSetupLdrOffsetTable`,
`TSetupLdrOffsetTableResID = 11111`, `SetupLdrOffsetTableID = rDlPtS...`,
`SetupID = Inno Setup Setup Data (...)`):

- Reads the PE `RT_RCDATA` resource `11111` (bounded 44..64 bytes) through
  `pefile`'s parsed resource tree. A bounded fallback scans only PE bytes
  before the overlay for the exact 12-byte table magic when the resource tree
  is unavailable, and still applies every validation below.
- Parses both table versions: version 1 (44-byte packed record, LongWord
  offsets) and version 2 (64-byte record, Int64 offsets).
- Verifies the table CRC32 (`TableCRC` covers all preceding fields).
- Checks bounds: `TotalSize <= file size`, offsets inside the file.
- Reads `Offset0` as a 64-byte NUL-padded SetupID with the exact
  `Inno Setup Setup Data (<version>)` / optional `(u)` form.
- Verifies the `OffsetEXE` compressed-block header CRC32 and bounds, for both
  the pre-6.7 LongWord `StoredSize` layout and the 6.7 Int64 `StoredSize`
  layout.
- Requires the measured overlay boundary to match the table (`Offset1 ==
  overlay_offset`, with Inno's `zlb\x1a` chunk marker at the overlay start;
  disk-spanning `Offset1 == 0` may instead link to `Offset0` + SetupID).

No decompression, extraction, execution, or payload emulation is performed.
The parser reads only the 44/64-byte table, a 64-byte SetupID, and a 9/13-byte
compressed header; all offsets are range-checked before reading.

The recognized overlay record preserves the original `offset`, `size`,
`size_ratio`, and `entropy` and adds:

```json
{
  "container": "inno",
  "container_confidence": "confirmed",
  "container_evidence": {
    "method": "inno_setup_loader_offset_table",
    "table_version": 2,
    "table_offset": 944028,
    "table_crc_valid": true,
    "bounds_valid": true,
    "setup_data_offset": 18564233,
    "setup_data_version": "6.7.0",
    "setup_data_id_valid": true,
    "compressed_exe_offset": 18695145,
    "compressed_exe_header_valid": true,
    "overlay_offset_matches": true,
    "overlay_starts_with_zlib_id": true,
    "reasons": []
  }
}
```

## 4. Confirmed / probable / unrecognized semantics

- **Confirmed** (`container_confidence: "confirmed"`): valid table magic,
  version, CRC32, bounds, SetupID, compressed-EXE header, and overlay
  boundary/chunk linkage all pass.
- **Probable** (`container_confidence: "probable"`): partial or conflicting
  Inno structural evidence remains visible instead of being silently trusted
  or discarded. Examples: table CRC invalid, offsets out of bounds
  (truncation), missing SetupID/EXE header, overlay chunk marker missing, or
  an exact 64-byte SetupID at the overlay start without the loader table.
  `container_evidence.reasons` names the failed checks.
- **Unrecognized**: no structural chain (for example generic packed or
  high-entropy overlays, arbitrary `Inno Setup` text, or unrelated formats).
  `container` stays `null` and the existing unexplained-context wording is
  used. Existing non-Inno signatures (`7z`, `rar`, `zip`, `cab`, `msi`,
  `nsis`, `installshield`) keep their existing `container` behavior.

The risk explanation distinguishes the states:

- confirmed: `structurally verified inno container (Inno Setup 6.7.0; loader
  offset table CRC and overlay chunk marker verified)`;
- probable: `probable inno installer structure (partial structural evidence;
  context only, no points are subtracted)`;
- neither adds or subtracts risk points, removes entropy, suppresses imports,
  or changes structural validation.

## 5. False-positive controls

- No filename, extension, publisher, signature presence, or sample hash is
  used for recognition.
- The previous `startswith(b"Inno Setup")` signature was removed; a generic
  `Inno Setup` string in an executable is unrecognized.
- A valid-looking table alone is not enough: confirmed requires CRC, bounds,
  SetupID, compressed-EXE header, and overlay linkage.
- A generic packed executable, an unrelated checker, or a high-entropy
  non-Inno overlay remains unrecognized.
- Recognition is context only; the LocalSend static score remains 27.4
  (High Entropy 19.9 + Suspicious API Imports 7.5).

## 6. Regression tests

`tests/unit/test_analyzers/test_pe_inno_recognition.py` covers:

- valid Inno Setup-like structural fixture -> confirmed, evidence populated,
  overlay measurements preserved;
- Inno offset-table version 1 + pre-6.7 `StoredSize` layout -> confirmed;
- malformed table CRC -> probable, `table_crc_invalid`;
- truncated installer -> probable, `offsets_out_of_bounds`, no crash;
- generic executable with large high-entropy overlay -> unrecognized and
  existing risk wording preserved;
- unrelated packed executable -> unrecognized;
- incidental `Inno Setup` string -> unrecognized;
- conflicting overlay marker -> probable, `overlay_chunk_id_missing`;
- legitimate existing CAB overlay -> `cab` preserved;
- overlay offset/size/ratio/entropy equality for confirmed and generic cases;
- risk wording changes for confirmed/probable Inno context with scores
  unchanged;
- Inno context does not zero or suppress independent suspicious-import score.

The structural fixture builder is
`tests/support/inno_setup_fixture.py`; it constructs a PE32 with a real
`.rsrc` resource directory (RCDATA 11111), valid table CRC, SetupID, compressed
EXE header, and `zlb\x1a` overlay chunk. It is not a magic-string stub.

## 7. Exact-sample validation status

The exact LocalSend binary was available locally and its full SHA-256
(`0df763...c01e0`) and size (19,907,936) matched. Static PE extraction and
risk evaluation produced:

- overlay offset 947,712; size 18,960,224; ratio 0.9523952658879353; entropy
  7.9999908886838105 (unchanged from before);
- overlay `container = "inno"`, confidence `"confirmed"`, setup data version
  `"6.7.0"`;
- features 396 (same vector/extensions), file entropy 7.9856;
- static score 27.4, level medium, factors High Entropy 19.9 and Suspicious
  API Imports 7.5.

Other local real Inno installers were also checked structurally (no execution):
CrystalDiskInfo 9.9.5 (`Inno Setup 6.1.0`, table v1) and Free Download Manager
`fdm_x64_setup.exe` (`Inno Setup 6.5.2`, table v2) both confirmed; the Intel
CAB installer remained `cab` and DroidCam NSIS installer remained `nsis`.
