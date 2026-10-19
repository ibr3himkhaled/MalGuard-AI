# MSI Static Analysis — Sprint Validation Report

**Decision:** `MSI_STATIC_ANALYSIS_IMPLEMENTED`
**Sprint base:** `0278573` (ELF static analysis) · **Branch:** `main` — local only, **pushed: false**
**Scope:** Windows Installer database packages (`.msi`) — static, bounded, directory-level inspection only.

---

## 1. What was implemented

Content-first MSI detection plus a bounded directory-inventory analyzer. The CFB
magic (`D0 CF 11 E0 A1 B1 1A E1`) and the `.msi` extension alone never claim the
family; identity requires multiple structural indicators read from the
*directory* of the compound file with the project's single bounded CFB walker
(`_ole_directory_inventory`, shared 16 MiB window). Nothing reads a stream body.

- `malguard/ml/msi_streams.py` — MSI identity from directory names. Two real
  layouts are recognised without assuming one fixed naming convention:
  - **plain layout:** the database's system streams (`_Tables`, `_Columns`,
    `_StringPool`, `_StringData`, `_Streams`, `_Validations`) sit at the root
    with literal names — requires ≥2 system streams **and** ≥1 known table
    stream (`Property`, `File`, `Component`, `Directory`, `Media`, `Binary`,
    `CustomAction`, `InstallExecuteSequence`, `InstallUISequence`, `Upgrade`,
    `Condition`, `LaunchCondition`, `Registry`, `Environment`, `Icon`,
    `Shortcut`, `MsiFileHash`, `Validation`);
  - **mangled layout:** common authoring tools encode those same names into
    high-code-point form (the `\u4840` prefix); the encoded `_StringPool`/
    `_StringData` pair is a fixed pattern and needs corroborating evidence
    (the root `\x05SummaryInformation` property set or a mangled table name);
  - **fallback:** ≥2 known table streams **and** the SummaryInformation stream.
  Single misleading names (one `CustomAction` stream) can never confirm.
- `malguard/core/file_type_detector.py` — `FileType.MSI`, `_confirm_msi`
  (names only, never stream contents), confirm hooks after the legacy-Office
  confirm for `.msi` **and** legacy extensions (so a genuine MSI named `.doc`
  routes to MSI, never to the document analyzer), and a dedicated refusal
  reason ("no MSI database evidence") replacing the old PE-only wording for
  `.msi`.

**Routing precedences preserved (all under tests):** ELF/PDF/PE magic still win
first; a PE named `.msi` still routes as PE; a legacy Office document named
`.msi` is refused (UNKNOWN, MSI-specific reason); a generic CFB named `.msi` is
refused; a ZIP named `.msi` stays an archive; text/corrupt/truncated `.msi`
bodies are refused with no records created.

- `malguard/analyzers/msi/` — `package.py` (`MsiSummary`,
  `inspect_msi_file`/`inspect_msi_bytes`), `features.py` (static-heuristic
  feature vector), `analyzer.py`, `__init__.py`. Reports: inventory
  readability, confirmation, SummaryInformation presence, system-stream names
  and count, recognized table names and count, per-table presence flags for the
  eight headline tables, mangled layout flags, stream/storage counts,
  duplicate-stream names (bounded recording, 48 names / 16 tables / 8 system
  names), structural warnings, and window honesty (`in_window_bytes`,
  `window_truncated`).
- Router, 50 MiB per-analyzer limit (`"msi"`), compatibility (`KNOWN_FILE_TYPES
  += "msi"`, universal-matrix refusal unchanged), and Supported File Types UI:
  new group **"Windows Installer (static analysis)"** (`.msi`); the planned
  group is now empty and no longer rendered, so `PLANNED_UPLOADS == ()`.

## 2. What was parsed vs. only inventoried (stated honestly)

- **Inventoried (directory-level only):** stream/storage names, system-stream
  identification, table-name recognition, SummaryInformation presence,
  duplicates, mangled-layout markers.
- **Never parsed:** table rows, the string pool, `_Columns` schemas, property
  values (`ProductName`, `Manufacturer`, `ProductVersion`, `ProductCode`,
  `UpgradeCode`), Custom Action records, Type/Source/Target fields, immediate/
  deferred metadata. Decoding a single table requires the string pool,
  sector-chain stream reads and the row schema — a Windows Installer database
  engine in miniature, explicitly out of sprint scope and time budget.
  `table_contents_decoded` is permanently `False` and
  `package_properties_decoded` is `False`; no property value is ever reported.
- **CustomAction:** presence-only (`has_customaction_table`). No record count,
  no field content, no immediate/deferred inference, never executed. It is as
  ordinary in legitimate installers as in malicious ones.
- **Embedded cabinets:** **not detected and not counted.** Cabinets live in
  stream bodies (and are referenced from `File`-table rows, undecoded), so no
  honest count exists without stream reads. No `num_embedded_files` key is
  emitted, nothing is extracted, decompressed, or recursively analyzed.
- **External references / URLs:** not scanned. No stream body is read, so no
  URL-like count exists honestly; no network requests, nothing followed.

## 3. Disclosed correctness fix (touched by this sprint's flow)

`_confirm_legacy_office` crashed with `AttributeError` when handed a `Path`
(`source.read(...)` — path-based `detect()` never worked for the legacy-ext
confirm; only the bytes path exercised it). Fixed with the same dual handling
`_confirm_elf` already had (`hasattr(source, "read")`). No semantic change;
exposed by the new `.doc`-renamed MSI routing test.

## 4. Exact test results

| Suite | Count | Result |
|---|---|---|
| `tests/unit/test_analyzers/test_msi_analyzer.py` | 24 | green |
| `tests/integration/test_msi_validation.py` | 13 | green |
| `tests/unit/test_analyzers` (incl. MSI, ELF, RTF, ODF, Office, OOXML, detector, risk) | 252 | green |
| `tests/unit/test_analyzers/test_file_type_detector.py` + `test_risk_engine.py` + `tests/integration/test_file_type_validation.py` | 40 | green |
| `tests/integration/test_supported_types_contract.py` + `test_dashboard_rendering.py` | 66 | green |
| `tests/unit/test_ml/test_compatibility_matrix.py` | 9 | green |
| `tests/unit/test_ml/test_capability_routing.py` + `test_inference_service.py` | 101 | green |
| `tests/integration/test_analysis_workflow.py` + `test_elf_validation.py` + legacy/Office/ODF acceptance + `test_ooxml_real_file_acceptance.py` | 41 | green |
| `tests/unit/test_security` | 6 | green |

**Ruff** on all 17 touched files: `All checks passed!`

Fixtures are synthetic, deterministic, harmless CFB containers
(`build_msi_bytes` in `tests/conftest.py`, over the shared legacy-Office CFB
writer). **No real installer package was available or used**; nothing was
installed, executed, launched (`msiexec`/Windows Installer service), upgraded,
extracted, decompressed or fetched. Every negative variant (legacy
`.doc/.xls/.ppt` renamed `.msi`, generic CFB, single misleading stream, mangled
corruption, truncated, empty, text) is tested at unit and API level.

## 5. ML isolation

- No model was trained, retrained, promoted, activated, replaced or modified.
- Artifacts re-verified byte-identical after the sprint:
  `xgboost_v1.0.joblib` `a763c06f…cf706e7fc58c7ab8`, `xgboost_v1.0.json`
  `77ada6cbeb4d92f0…538a3a61f4780769`, `lightgbm_v1.0.joblib`
  `71cea658…a091ded5fe`, `random_forest_v1.0.joblib`
  `9925e613…e28e0d19eb`.
- Compatibility matrix refuses `msi` for `universal` (refusal text verbatim:
  `"was not trained on 'msi' files; supported file types: pe, apk, pdf"`).
- The integration spy (`InferenceService.predict`) shows **exactly one refused
  call** per MSI analysis (`target_analyzer: "universal"`, `scored: False`);
  422 refusals produce zero spy calls and no records. The selection of the
  MSI analyzer is proven against the real router (the analysis worker is a
  child process, so the analyzer path itself is not spyable in-process; the
  `file_type == "msi"` completed record can only be produced by it).
- No MSI candidate sidecar was created; experiments contains no active MSI
  model.

## 6. Risk engine

No risk rule is applied. No existing rule's semantics genuinely transfer to
directory-level presence observations, and none was invented: the MSi feature
vector emits no `num_embedded_files`, no `network_indicators`, and no new keys
the engine scores. Valid MSI uploads therefore complete **static-only**:
score `0.0` (never scored zero), basis "static analysis indicators only; no
model prediction was available", verdict `inconclusive`, empty breakdown —
asserted end-to-end. The tests explicitly assert that a `CustomAction` table
changes no scored key.

## 7. Real workflow

The real FastAPI workflow was tested: authenticated upload → detection →
child-worker analysis → persistence → API status/detail/history/dashboard
pages, for a valid `.msi` and for a mislabelled `mislabelled.doc` carrying MSI
content; refused variants follow the established no-record 422 contract and
the service stays healthy afterwards. No CDP browser run this sprint (the
dashboard rendering suite covers the upload page; the CDP harness from the
OOXML/legacy sprints was not re-run).

## 8. Honesty statement

- All MSI fixtures are **synthetic**; they are labelled as fixtures and are
  never described as real installers. **No real-world MSI corpus (benign or
  malicious) was analyzed**; malware-classification accuracy, precision or
  recall is **not established** for any format by any sprint to date.
- A structure verdict is never a malware verdict: no malicious or benign
  claim can arise from this analyzer, with or without a model.
- Limitations remain: table contents, properties, Custom Action records and
  embedded cabinets are not decoded (out of scope); extensionless MSI naming
  (no suffix) stays refused by the extension-based upload gate; MSI identity
  rests on directory-name evidence only, so a container crafted to mimic the
  system/table stream names would pass detection (detection is not
  adversarial hardening).

## 9. Safety statement

No MSI package was installed, executed, launched, applied or upgraded. No
Custom Action, script, DLL, EXE or command was run. No stream body, manifest
or cabinet was read, extracted, decompressed or dropped to disk. No external
reference, URL or cabinet path was visited. No network request was made. No
model was trained, activated, promoted or modified. No sample, credential or
scratch artifact was committed. Nothing was pushed to any remote.
