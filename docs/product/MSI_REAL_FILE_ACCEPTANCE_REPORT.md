# MSI Real-File Acceptance — Sprint Validation Report

**Decision:** `MSI_REAL_FILE_ACCEPTANCE_PASSED_WITH_FIX`
**Sprint base:** `e8fb5a4` (MSI static analysis) · **Final commit:** recorded below
**Branch:** `main` — local only, **pushed: false**

---

## 1. The genuine package

| Item | Value |
|---|---|
| Product | **WiX Toolset v7.0.0** Windows Installer database (`wix-cli-x64.msi`) |
| Source | Official WiX Toolset project GitHub release, `wixtoolset/wix`, tag `v7.0.0` (asset `wix-cli-x64.msi`) |
| Publisher identity | Release asset of the official project; uploaded by the project's release manager (FireGiant) |
| Size | 12,365,824 bytes |
| SHA-256 (local) | `16ff3857255e0ffa118d90e6d3a20e47499e55cda109853b5aac4700735f0293` |
| Publisher checksum | **Published on the official release-asset record** (`digest: sha256:16ff3857…`) and **matched byte-exactly** |
| Authenticode | **Valid** — signer `CN=FireGiant, O=FireGiant, L=San Diego, S=California, C=US`, timestamped by `Microsoft Public RSA Time Stamping Authority` |
| CFB magic | `D0 CF 11 E0 A1 B1 1A E1` at offset 0 |
| Provenance limitation | Trust rests on the official project release channel + the publisher's published digest + a valid Authenticode chain; no out-of-band checksum from firegiant.com web pages was cross-checked |
| Staged at | the established out-of-repo real-sample corpus directory (index entry `msi`, `validated_at: 2026-10-19`); **never committed** |
| Validation timestamp | 2026-10-19 |

One genuine package was tested (matching the "one straightforward installer"
guidance; no mirrors or repack sources touched, no scanning service used).

## 2. Genuine structures observed (read-only, directory only)

The bounded CFB walker over the analysis window records **42 directory
streams, 0 storages, 0 duplicate names, no truncation**:

- `\x05SummaryInformation` — the root property set (plain);
- `\x05DigitalSignature` and `\x05MsiDigitalSignatureEx` — the Authenticode
  evidence streams (plain);
- **39 name-mangled table/system streams** (the common authoring-tool
  encoding): the encoded `_StringPool`
  (`\u4840\u3F3F\u4577\u446C\u3E6A\u44B2\u482F`) and encoded `_StringData`
  byte-match the constants the MSI sprint derived from other sources — a
  direct real-package validation of those constants;
- the file uses **CFB v4 with 4 KiB sectors** — see the defect below.

**Table contents were never decoded** by anything in this sprint — the
accepted boundary stands; names support no honest row-level claim, and the
analyzer's recorded table flags correctly show *no plain table names* for
this real layout.

## 3. Defect exposed and fixed (reproducible, focused)

**Bug:** `_ole_directory_inventory` (the single bounded CFB walker, shared by
legacy-Office detection, document features and MSI detection) located sector
`N` at `512 + N·sector_size`. MS-CFB §2.1 puts sector `N` at
`(N+1)·sector_size`; the two formulas coincide only for 512-byte sectors.
The genuine 4 KiB-sector package therefore parsed as **3 garbage streams**,
and the detector honestly-but-wrongly refused a verified installer
("no MSI database evidence") despite 42 real streams and mangled evidence.

**Correction (one formula + one window guard):** `sector_offset` now uses
`(sector_id + 1) * sector_size`; the minimum-window check moved from
`512 + sector_size` to `2·sector_size`. 512-byte files (every fixture, every
Office/RTF/ODF/legacy path) are byte-identical under both formulas —
verified by the unchanged full regression set.

**Regression tests (synthetic, layout only — never a real binary):**
the `build_legacy_office_cfb` builder in `tests/conftest.py` was generalized
with a
`sector_shift` parameter (default 9, output byte-identical), so a 4 KiB-sector
MSI-database layout, a 4 KiB legacy-Office layout and a 4 KiB generic CFB are
all reproducible on any machine
(`tests/unit/test_analyzers/test_msi_analyzer.py::TestNon512SectorCfbLayout`,
4 tests, including a strict 512-byte behavior-unchanged guard).

## 4. Real-file results

| Check | Result |
|---|---|
| Detector family | `msi` from content, `application/x-msi`, no error |
| Misrouted to legacy Office / generic CFB | never (also guarded for a truncated genuine slice) |
| Analyzer selection | the router resolves `msi` → `MSIAnalyzer`; the live record (`file_type` `msi`, completed) can only be produced by it |
| Structural observations | 42 streams, mangled pool + table evidence, SummaryInformation present, 0 duplicates, window fully covered (`in_window_bytes` == file size == 12,365,824) |
| Honesty keys | `table_contents_decoded: False`, `package_properties_decoded: False`; **no** `num_embedded_files`, **no** `network_indicators` |
| API workflow (real endpoint, authenticated) | upload 200 → status `completed`, verdict `inconclusive`, score 0.0 (never-scored), basis "static analysis indicators only…", **empty breakdown** |
| ML isolation | exactly one `InferenceService.predict` call: `target_analyzer "universal"`, refusal `"was not trained on 'msi' files; supported file types: pe, apk, pdf"` — no model executed, no candidate selected |
| Truncated genuine slice (600 B) through the API | 422 with "MSI database evidence", no persisted record, service healthy |
| After-validation state | history row `file_type` `msi`; `/api/v1/health` → `healthy` |

## 5. Exact test and lint results

| Suite | Count | Result |
|---|---|---|
| `tests/unit/test_analyzers/test_msi_analyzer.py` (incl. new 4 KiB layout class) | 29 | green |
| `tests/integration/test_msi_real_file_acceptance.py` (genuine package, 0 skips) | 5 | green |
| `tests/unit/test_analyzers` + document-feature candidate suites (walker shared) | 278 | green |
| MSI synthetic integration + legacy Office + OOXML (incl. real-sample tests) + analysis workflow + ELF + contract + dashboard | 134 | green |

**Ruff** on all touched files: `All checks passed!`

Model artifacts re-verified byte-identical after the sprint:
xgboost `a763c06f…cf706e7fc58c7ab8`, lightgbm `71cea658…a091ded5fe`,
random_forest `9925e613…e28e0d19eb`. No model was trained, activated,
promoted or modified; no schema, threshold or sidecar changed.

## 6. Remaining limitations (stated, not fixed)

- One real package: the result validates *this* layout class (CFB v4 /
  4 KiB sectors / mangled names + plain summary). It does **not** establish
  reliability across all MSI authors (v3 512-byte-database MSIs, msiexec-era
  plain-name layouts, installers with embedded cabinets) — the synthetic
  suites cover those layouts structurally.
- The package's real table names are mangled, so plain-name table evidence
  (`recognized_tables`, `has_*` flags) is legitimately empty for this file;
  identity rests on the encoded system-stream pair plus the property set.
  No name decoding was added to inflate the demonstration.
- The sample directory is machine-local; on machines without it the
  real-file suite skips with `REAL_SAMPLE_NOT_AVAILABLE`, and only the
  synthetic 4 KiB regression runs.

## 7. Safety statement

No MSI package was installed, launched, applied or upgraded; `msiexec` and
the Windows Installer service were never invoked; no Custom Action, script,
DLL or embedded payload was executed or loaded; no stream body or cabinet
was read, extracted, decompressed or dropped to disk; no reference or URL was
followed; no third-party scanning service was used. Verification used only
published digests and Windows Authenticode *metadata* checks. The sample and
all inspection artifacts live outside the repository; no binary, raw
package data or scratch path was committed. **Nothing was pushed to any
remote.**
