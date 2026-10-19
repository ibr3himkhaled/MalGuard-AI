# MSI Cross-Author Acceptance — Sprint Validation Report

**Decision:** `MSI_CROSS_AUTHOR_ACCEPTANCE_PASSED_WITH_FIX`
**Sprint base:** `27ec328` (MSI real-file acceptance) · **Final commit:** `HEAD` of `main`, local only
**Branch:** `main` — **pushed: false**

---

## 1. The second genuine package (different publisher)

| Item | Value |
|---|---|
| Product | **Node.js v22.23.3** (LTS line) Windows Installer database, 64-bit |
| Source | `https://nodejs.org/dist/latest-v22.x/node-v22.23.3-x64.msi` — the official Node.js dist server |
| Publisher / signer | **OpenJS Foundation** (`CN=OpenJS Foundation, O=OpenJS Foundation, L=San Francisco, S=California, C=US`) — **differs from FireGiant**, the first package's signer |
| Size | 31,637,504 bytes |
| SHA-256 (local) | `1c0efc8449987e7da5d184786a0a96da83ffa11d334421201e5c09b93017cb8d` |
| Official checksum | **Published** in the dist server's `SHASUMS256.txt` (a GPG-signable record, `.asc` available beside it) and **matched byte-exactly** |
| Authenticode | **Valid**, timestamped by `Microsoft Public RSA Time Stamping Authority` |
| Limitation | The `SHASUMS256.txt` record itself was matched, but its GPG signature / key chain was not verified in this environment (trusting the record as served by nodejs.org over TLS) |
| Staged at | the out-of-repo real-sample corpus, index entry `msi_cross_author` — **never committed** |

## 2. Genuine structure observed (read-only, directory names only)

- **CFB v4 with 4096-byte sectors** (like the first package; the sector-offset
  fix from the previous sprint handled it correctly — no offset defect
  reappeared);
- **58 directory streams**, 0 storages, **0 duplicate names**;
- the database's directory sits **~20+ MiB into the file** — beyond the
  shared 16 MiB analysis window (see the fix below);
- **name-mangled layout**: the encoded `_StringPool`/`_StringData`
  authoring-tool names (same `\u4840`-prefix encoding family as the WiX
  package) plus the plain `\x05SummaryInformation` property-set stream;
- no plain system-table or user-table names — `recognized_tables` honestly
  empty, absence recorded as observations, never as a guess.
- Table contents, product properties and CustomAction records were **not
  decoded** (unchanged intentional boundary).

## 3. Defect exposed and fixed (reproducible, focused)

**Bug:** the MSI detector confirm and the analyzer read the *shared*
16 MiB analysis window. The genuine Node installer (31.6 MB — an entirely
ordinary size for an official installer) embeds its payload before the
database directory, so the directory lies beyond the window: the walker
honestly reported `cfb_directory_unreadable` with `window_truncated: true`
and the detector refused a verified, ordinary installer as "no MSI database
evidence".

**Correction:** `msi_streams.MSI_INSPECTION_WINDOW = 50 MiB` — aligned with
the family's existing 50 MiB upload cap in `malguard.security.limits` —
used by `_confirm_msi` and `inspect_msi_file` only. The read stays bounded
by an already-accepted body and still reads **directory-entry names only**,
never stream bodies. The legacy-Office confirm and all other families keep
the shared 16 MiB window.

**Regression tests (synthetic, layout only — never a real binary):**
`build_legacy_office_cfb` gained a `directory_pad_sectors` knob (default 0,
byte-identical output) that pushes the directory chain deeper into a 4 KiB-
sector fixture with free padding reproducing this exact condition
(`TestDirectoryBeyondTheSharedWindow`: deep-directory MSI confirmed and
fully inventoried through bytes- and path-based detection, deep-directory
generic CFB still refused). The honesty flag itself stays covered
(`test_window_truncation_flag_stays_honest_for_api_users`).

## 4. Real-file results for the second package

| Check | Result |
|---|---|
| Detector family | `msi` from content, `application/x-msi`, no error |
| Misrouted | never legacy Office / generic CFB |
| Analyzer inventory | readable, confirmed; 58 streams (count complete), names recorded under the 48-name bounded-recording cap; 0 duplicates; `in_window_bytes` == file size == 31,637,504, not truncated |
| Honesty keys | `table_contents_decoded: False`, `package_properties_decoded: False`; no `num_embedded_files`, no `network_indicators` |
| Real API workflow | upload 200 → `completed`, verdict `inconclusive`, risk 0.0 (never scored), basis "static analysis indicators only…", **empty breakdown** |
| ML isolation (spy) | exactly one `InferenceService.predict` call: `target_analyzer "universal"`, refusal `"was not trained on 'msi' files; supported file types: pe, apk, pdf"` — no model executed, no candidate selected |
| History / health | history row `file_type` `msi`; service `healthy` after analysis |

## 5. First vs second package (metadata comparison)

| Attribute | WiX `wix-cli-x64.msi` | Node `node-v22.23.3-x64.msi` |
|---|---|---|
| Publisher | WiX Toolset project (FireGiant signer) | Node.js project (OpenJS Foundation signer) |
| Size | 12,365,824 B | 31,637,504 B |
| CFB version / sectors | v4 / 4096 B | v4 / 4096 B |
| Streams / duplicates | 42 / 0 | 58 / 0 |
| Directory position | inside the 16 MiB window | ~20+ MiB in — **beyond the shared window** |
| Name mangling | yes (encoded pool pair matched) | yes (same encoding family, plain summary) |
| Detected | `msi` | `msi` (only after the window fix) |

Both packages were confirmed through the same identity rule with no
publisher- or package-specific code — the fix is generic (a family window
size), not a sample exception.

## 6. Exact test and lint results

| Suite | Count | Result |
|---|---|---|
| `tests/unit/test_analyzers/test_msi_analyzer.py` (incl. new deep-directory class) | 31 | green |
| `tests/integration/test_msi_real_file_acceptance.py` (genuine packages, 0 skips) | 10 | green |
| `tests/unit/test_analyzers` + document-feature candidate suites (shared walker/builder) | 281 | green |
| MSI/legacy/OOXML/ELF/workflow/contract/dashboard integration + file-type validation | 148 | green |
| capability routing + inference service + compatibility matrix | 110 | green |

**Ruff** on all six touched files: `All checks passed!`

Model artifacts re-verified byte-identical after the sprint:
xgboost `a763c06f…cf706e7fc58c7ab8`, lightgbm `71cea658…a091ded5fe`,
random_forest `9925e613…e28e0d19eb`. No model was trained, activated,
promoted or modified; no schema, threshold or compatibility entry changed.

## 7. Remaining limitations

- Two packages now, but both happen to use CFB v4 / 4 KiB sectors and the
  mangled-name convention; a plain-name 512-byte-sector real installer
  (legacy authoring) is still validated only by synthetic fixtures.
- Node installers this size relied on the family window being aligned with
  the upload cap; packages carrying a directory deeper than 50 MiB would
  exceed the accepted size anyway (refused at upload, honest refusal).
- `SHASUMS256.txt`'s GPG key chain was not verified locally (recorded above).
- Cross-author acceptance does **not** establish universal MSI reliability.

## 8. Safety statement

No MSI package was installed, launched, applied or upgraded; `msiexec` and
the Windows Installer service were never invoked; no Custom Action, script,
DLL or embedded payload was executed or loaded; no stream body, cabinet or
package payload was read, extracted, decompressed or dropped to disk; no
package URL or reference was followed; no third-party scanning service was
used. Verification used only the officially published checksum record and
Windows Authenticode **metadata** checks. The package and all inspection
artifacts live outside the repository; no binary, raw package data or
scratch path was committed. **Nothing was pushed to any remote.**
