# MSI Cross-Layout Acceptance — Sprint Validation Report

**Decision:** `MSI_CROSS_LAYOUT_ACCEPTANCE_PASSED`
**Sprint base:** `e857cad` (MSI cross-author acceptance) · **Final commit:** `HEAD` of `main`, local only
**Branch:** `main` — **pushed: false** · **Production code changed: no** (tests, corpus record, documentation only)

---

## 1. The third genuine package (materially different layout)

| Item | Value |
|---|---|
| Product | **Mercurial 1.6.2** Windows Installer database, win32 |
| Source | `https://www.mercurial-scm.org/release/windows/mercurial-1.6.2.msi` — the Mercurial project's original release server (2010 build, packaged with Python distutils `bdist_msi`) |
| Publisher / signer | **Steven Borho (TortoiseHg / Mercurial release maintainer)** — `CN=Steven Borho, OU=Open Source Developer, O=TortoiseHg, C=US` — **differs from both FireGiant and the OpenJS Foundation** |
| Size | 5,726,208 bytes |
| SHA-256 (local) | `9b53e47345ac689d7e82ce600384b7b02c4700272c36e1480f4d6b9a3825889d` |
| Official checksum | **None exists** for this 2010 release — the recorded digest is locally computed; not cryptographically authenticated provenance |
| Authenticode | **Valid** (individual open-source developer signature; no timestamp-authority chain recorded) |
| Provenance limitation | Trust rests on the official project server over TLS plus a valid (unaudited, individual) Authenticode signature; no official digest, no GPG-signed record |
| Staged at | out-of-repo corpus, index entry `msi_cross_layout` — **never committed** |

Two additional candidates were inspected and honestly **rejected as same-class**
before this one: Microsoft **IIS URL Rewrite 2.1** (`rewrite_amd64_en-US.msi`,
6,078,464 B, signed Microsoft Corporation) turned out again to be CFB v4 /
4096-byte sectors / mangled names, and Python 3.4.4 (2015) likewise — modern
MSI tooling produces v4/mangled regardless of publisher. The 2008-era
`rewrite_2.0_rtw_x64.msi` link is dead (404).

## 2. Actual CFB layout observed (read-only, header + directory names only)

- **CFB major version 3** (`u16@26 = 0x0003`) — unlike both previous packages;
- **512-byte sectors** (`1 << header[30]` = 512) — unlike both previous packages;
- directory near the file head, **fully inside the shared 16 MiB window**
  (the opposite corner from the Node.js sample);
- **59 directory streams, 0 storages, 0 duplicate names**, no warnings,
  `window_truncated: false`;
- `\x05SummaryInformation` plain property set present;
- **table streams carry the same `\u4840` name-mangling** — a notable finding:
  the encoding is in-database naming, not a modern-tooling artifact, so it
  spans CFB v3 and v4 alike. The same multi-indicator identity rule confirms
  this package with **no publisher- or layout-specific code**;
- encoded `_StringPool`/`_StringData` names match the project constants.

**No table contents, product properties, or CustomAction fields were
decoded** (unchanged intentional boundary). Table-presence flags honestly
show no plain-name matches (`recognized_tables: []`).

## 3. Defects found: none

The existing generic implementation (sector-offset formula, identity rule,
family inspection window) handled the v3/512-byte package correctly with
**zero production-code changes**. Detection relied on the same structural
indicators as before; no fixture was weakened and no exception added.

## 4. Real-file results for the third package

| Check | Result |
|---|---|
| Detector family | `msi` from content, `application/x-msi`, no error |
| Misrouted | never legacy Office / generic CFB |
| Analyzer inventory | readable, confirmed; stream count 59 complete; names under the 48-name bounded-recording cap; 0 duplicates; not truncated |
| Honesty keys | `table_contents_decoded: False`, `package_properties_decoded: False`; no `num_embedded_files`, no `network_indicators` |
| Real API workflow | upload 200 → `completed`, verdict `inconclusive`, risk 0.0 (never scored), basis "static analysis indicators only…", empty breakdown |
| ML isolation (spy) | exactly one `InferenceService.predict` call: `target_analyzer "universal"`, refused `"was not trained on 'msi' files; supported file types: pe, apk, pdf"` — no model executed, no candidate selected |
| History / health | history row `file_type` `msi`; service `healthy` after analysis |

## 5. Cross-layout comparison across all three genuine packages

| Attribute | WiX v7 (FireGiant) | Node v22 (OpenJS) | **Mercurial 1.6.2 (2010)** |
|---|---|---|---|
| CFB major version | 4 | 4 | **3** |
| Sector size | 4096 B | 4096 B | **512 B** |
| Directory position | inside 16 MiB window | ~20+ MiB in (needs 50 MiB family window) | **near head, inside even the shared window** |
| Name representation | mangled + plain summary | mangled + plain summary | **mangled + plain summary (v3)** |
| Streams / duplicates | 42 / 0 | 58 / 0 | **59 / 0** |
| Detected | `msi` | `msi` (after window fix) | `msi` (no fix needed) |

The new package exercised the walker's 512-byte/v3 path on a genuine file
for the first time (previously only synthetic fixtures covered it) and
confirms the identity rule holds across both CFB versions independently of
publisher, tooling era, and packaging framework.

## 6. Exact test and lint results

| Suite | Count | Result |
|---|---|---|
| `tests/integration/test_msi_real_file_acceptance.py` (all three genuine packages, 0 skips) | 14 | green |
| `tests/unit/test_analyzers/test_msi_analyzer.py` + `test_msi_validation.py` + `test_file_type_validation.py` | 58 | green |

**Ruff** on the touched file: `All checks passed!`. Model artifacts
re-verified byte-identical after the sprint: xgboost `a763c06f…cf706e7fc58c7ab8`,
lightgbm `71cea658…a091ded5fe`, random_forest `9925e613…e28e0d19eb`. No
model trained, activated, promoted or modified; no schema, threshold or
compatibility entry changed.

## 7. Remaining limitations

- Three genuine packages still share one *name-representation* class: every
  observed real MSI so far uses the in-database mangled table names. A
  real, plain-named MSI has not been obtained (the plain-name layout
  remains covered by synthetic fixtures only).
- The Mercurial package's provenance has no publisher-published digest and
  the signer is an individual developer certificate (recorded above).
- Cross-package counts (42/58/59 streams) do not establish universal MSI
  reliability; no claim of malware-detection accuracy is made anywhere.

## 8. Safety statement

No MSI package was installed, launched, applied or upgraded; `msiexec` and
the Windows Installer service were never invoked; no Custom Action, script,
DLL or embedded payload was executed or loaded; no stream body, cabinet or
package payload was read, extracted, decompressed or dropped to disk; no
package URL or reference was followed; no third-party scanning service was
used. Verification used only the official source served over TLS and
Windows Authenticode **metadata** checks. The package and all inspection
artifacts live outside the repository; no binary, raw package data or
scratch path was committed. **Nothing was pushed to any remote.**
