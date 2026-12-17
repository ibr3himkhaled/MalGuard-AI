# LocalSend 1.19.0 Reference Validation

Date: 2026-12-17

## 1. Exact reference identity

| Item | Value |
|------|-------|
| Filename | `LocalSend-1.19.0-windows-x86-64.exe` |
| Local path used (not committed) | `C:\Users\Ibrahim\Downloads\LocalSend-1.19.0-windows-x86-64.exe` |
| Size | 19,907,936 bytes |
| Local SHA-256 | `0df76352124634c8d998867b813cb5ae96613f4a3b6e52d8d3e497dba63c01e0` |
| Official release | https://github.com/localsend/localsend/releases/tag/v1.19.0 |
| Official asset digest (GitHub API) | `sha256:0df76352124634c8d998867b813cb5ae96613f4a3b6e52d8d3e497dba63c01e0` |
| Official asset URL | https://github.com/localsend/localsend/releases/download/v1.19.0/LocalSend-1.19.0-windows-x86-64.exe |

The local file's SHA-256 and byte length exactly matched the digest and size
published for the official v1.19.0 release asset. The official build references
are Inno Setup based:

- https://github.com/localsend/localsend/blob/44f48f1/.github/workflows/build_windows_exe.yml
- https://github.com/localsend/localsend/blob/44f48f1/support/scripts/compile_windows_exe-inno.iss

The Inno Setup build configuration uses LZMA compression and `x64compatible`
architecture settings. The PE32 machine type observed below is the 32-bit
Inno Setup SetupLdr bootstrapper, not evidence that the installed application
payload is 32-bit; no PE architecture mismatch was asserted.

## 2. Static-only validation method

The submitted EXE was never executed or installed. No embedded payload was
extracted or run. Validation used only:

- full-file SHA-256 and size verification;
- `PEAnalyzer.extract_features` / `build_pe_raw_record` (pefile section,
  overlay, Authenticode and PE-contract parsing);
- `detect_pe_subtype` and `validate_pe_structure`;
- `RiskEngine.compute` with the extracted features and PE evidence sidecar;
- `CapaRunner` with the bundled CAPA v10.0.0 binary and capa-rules-master in
  static JSON mode with the production 60-second bound;
- production `SecurityIntelligenceService._run_attack` and
  `ExtendedRiskEngine.assess` to verify dependency skip and coverage behavior
  for the observed timeout verdict.

No model artifacts, thresholds, calibration, risk weights, or feature schema
were changed in this pass. The exact file's PE feature vector was 396 keys
including the existing extension keys; the 373-column PE contract remains
unchanged.

## 3. Before/after comparison (exact LocalSend 1.19.0)

| Field | Before | After |
|-------|--------|-------|
| Installer recognition | Not recognized (`container: null`) | Confirmed Inno Setup container (`container: "inno"`, `container_confidence: "confirmed"`, setup data 6.7.0) |
| PE subtype | Win32 / PE32 | Win32 / PE32 (unchanged; installer bootstrapper) |
| Structural validation | Validated | Validated (unchanged) |
| Overlay size | 18,960,224 bytes | 18,960,224 bytes (unchanged) |
| Overlay ratio | 95.2% | 95.2% (`0.9523952658879353`, unchanged) |
| Overlay entropy | 8.00 | 8.00 (`7.9999908886838105`, unchanged) |
| File entropy | 7.9856 | 7.9856 (unchanged) |
| Static risk score | 27.4 | 27.4 (unchanged) |
| Risk factors | 2 | 2 (High Entropy +19.9; Suspicious API Imports +7.5) |
| CAPA status | Timeout | Timeout (unchanged; explicit honest failure) |
| CAPA runtime | 60.02 s | 60.01 s (`60,013.53 ms`) |
| ATT&CK status | Skipped | Skipped (`skipped_dependency_failed`) |
| Evidence coverage | Partial, 2/4 | Partial, 2/4 (`engines_completed=2`, `engines_configured_total=4`, `engine_execution=partial`, `analysis_complete=false`) |

The risk score remains **Medium / Suspicious** by design: the unchanged
policy still scores measured high entropy (`min((7.9856 - 6.0) / 2 * 20, 20)`
= 19.9) and the three import-table matches (`3 × 2.5` = 7.5). Inno recognition
is contextual evidence and subtracts no points.

## 4. Recognized structural evidence

The exact LocalSend file contains:

- PE `.rsrc` RCDATA resource type `10`, ID `11111`, at file offset 944,028;
- `TSetupLdrOffsetTable` version 2, table CRC valid:
  - `TotalSize` 19,892,343,
  - `Offset1` 947,712 = measured overlay start,
  - `Offset0` 18,564,233,
  - `OffsetEXE` 18,695,145,
  - `UncompressedSizeEXE` 4,463,848,
  - `CRCEXE` `0x88fb25df`;
- at `Offset0`, the 64-byte NUL-padded SetupID
  `Inno Setup Setup Data (6.7.0)`;
- at `OffsetEXE`, a valid compressed-block header CRC (`0xbdb671c4`),
  `StoredSize` 1,197,185 (Int64 layout), compressed flag 1, ending at
  `TotalSize`;
- overlay at 947,712 begins with Inno's `ZLIBID` `zlb\x1a`.

`RiskEngine` now renders the High Entropy factor description as:

> File entropy is 7.99 (threshold: 6.0); highest section entropy is 6.70;
> sections: `.reloc=6.70`, `.text=6.39`, `.itext=6.22`, `.data=5.23`;
> near-maximum entropy is also expected for compressed or encrypted installer
> payloads and is not proof of maliciousness; Authenticode signature verifies
> for this file digest (signer: Tien Do Nam); signature is provenance context,
> not proof of benign behaviour; overlay is 18960224 byte(s) (95.2% of the
> file) at offset 947712 with entropy 8.00 and begins with a structurally
> verified inno container (Inno Setup 6.7.0; loader offset table CRC and
> overlay chunk marker verified); consistent with a compressed installer
> payload; context only, no points are subtracted

The Suspicious API Imports factor is unchanged: import-table keyword matches
carry 7.5 points; exact matches remain `kernel32.dll!GetProcAddress`,
`kernel32.dll!WriteFile`, and `advapi32.dll`.

## 5. CAPA result and engine coverage

The exact reference CAPA run used CAPA v10.0.0 and the rules directory
(fingerprint `sha256:00aa689b703ef4e4a9b27b5cac3f992a384d563118bb1c764f1771ac9a8661e0`)
with the production 60-second timeout:

- status: `timeout`;
- error: `capa timed out after 60.0s`;
- runtime: 60,013.53 ms;
- exit code: 15;
- matches: 0;
- diagnostics include bounded `stderr_excerpt` with CAPA's own warning that
  the file appears to be an installer and CAPA cannot handle installers well
  (`(internal) installer file limitation`);
- no CAPA child processes remained after termination.

ATT&CK was skipped with
`ATT&CK mapping has no capability input: capa timeout (capa timed out after 60.0s)`
and no ATT&CK mappings. Coverage remained:

- YARA completed, no findings (reference engine state);
- IOC completed, no findings (reference engine state);
- CAPA timeout;
- ATT&CK skipped dependency failed;
- MISP not configured (excluded from configured denominator);
- engines completed 2 of 4 configured (5 total), `engine_execution=partial`,
  `overall_evidence_completeness=partial`, `analysis_complete=false`.

The exact LocalSend CAPA execution did **not** complete in 240 seconds during
the diagnostic benchmark either; the timeout is a real CAPA v10.0.0
limitation for this installer (see `CAPA_TIMEOUT_ROOT_CAUSE.md`). It was not
masked as success and the timeout was not raised to force this sample through.

## 6. Limitations and conclusions

- Static PE recognition is now confirmed and truthful: the installer context
  is explained without changing the score, imports, structural validation, or
  any model feature.
- The static verdict remains **Suspicious / Medium (27.4)** under the unchanged
  risk policy. This is the correct result for that policy: the Authenticode
  digest verifies for the file (signer Tien Do Nam), but signature presence is
  provenance context only and does not erase the measured entropy and
  import-table indicators.
- CAPA/ATT&CK remain honestly incomplete (`timeout` /
  `skipped_dependency_failed`; coverage 2/4, `analysis_complete=false`).
- Model inference and the full HTTP/API workflow were not re-executed for this
  pass; the exact file's production PE analyzer, risk engine, CAPA runner,
  ATT&CK dependency path, and coverage calculator were exercised directly and
  the ML schema/governance files were untouched.
