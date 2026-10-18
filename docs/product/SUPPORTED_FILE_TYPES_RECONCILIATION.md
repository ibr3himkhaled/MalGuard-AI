# Supported File Types Reconciliation

**Date:** 2026-10-18
**Scope:** product correctness — the upload page's "Supported File Types" panel vs. the backend's real acceptance, detection, dispatch and model capability.
**Decision:** `SUPPORTED_TYPES_RECONCILED`
**Bounded by:** no model training/tuning/activation, no dataset work, no new analyzers, no upload allow-list change, no signature-first weakening, no Docker/CI change, no push.

---

## 1. Method — inspection and empirical probe, not documentation

Every listed type was driven through the four seams that actually decide its fate, in the order the product uses them (probe run in-process against the real modules; no model loaded, no dataset touched):

1. **Upload gate** — `malguard.security.upload_sanitizer.sanitize_upload` (extension membership in `ALL_EXTENSIONS`).
2. **Signature-first detection** — `malguard.core.file_type_detector.FileTypeDetector.detect_from_bytes` (content decides; extensions cannot override).
3. **Analyzer dispatch** — `malguard.core.analyzer_router.analyzer_router.get_analyzer`.
4. **Model honesty** — `malguard.ml.compatibility.MODEL_COMPATIBILITY`, the active sidecar `models/xgboost_v1.0.json`, and the candidate sidecars in `experiments/` (`is_active`, `target_analyzer`, `supported_pe_subtypes`).

Synthetic, safe payloads were used for every family (minimal `MZ` header, `%PDF`, PK containers, one-line scripts, OLE/ELF magic prefixes). No real sample was executed; nothing was uploaded to the running product for this probe.

## 2. Verified capability matrix (after reconciliation)

| UI group | Type | Gate | Detector | Analyzer | ML status | State |
|---|---|---|---|---|---|---|
| Windows | .exe .dll .sys .scr .cpl .ocx | accepted | requires `MZ`; text/OLE content refused | PEAnalyzer | contract permits `pe`, but **no active PE-capable model** (all PE candidates inactive or not router-eligible) → ML withheld | B + C (static only; ML withheld) |
| Windows | .com | accepted | requires `MZ`; genuine DOS-COM content refused | PEAnalyzer | as PE | B + C (mismatch recorded below) |
| Scripts | .ps1 .bat .cmd .js .jse .vbs .wsf | accepted | extension-based (no signature class) | ScriptAnalyzer | contract refuses `script` | B (static only) |
| Documents | .pdf | accepted | requires `%PDF` | PDFAnalyzer | active production model `xgboost v1.0` serves pdf (per-format metrics recorded) | **A (Production ML)** |
| Archives | .zip .rar .7z .tar .gz | accepted | magic or extension contract | ArchiveAnalyzer | contract refuses `archive` | B (static only) |
| Android | .apk | accepted | ZIP **plus** `AndroidManifest.xml` structural check | APKAnalyzer | active production model serves apk (per-format metrics recorded) | **A (Production ML)** |
| Planned (not analysable yet) | .doc .docx .docm .xls .xlsx .xlsm .ppt .pptx .pptm .rtf .odt .ods .odp | **refused** (`FileTypeNotSupported`) | — | none | none; document feature/schema work exists training-side only | E (planned) |
| Planned (not analysable yet) | .msi | extension accepted | **refused**: genuine MSI content is OLE (`D0 CF 11 E0`), not `MZ` | (PEAnalyzer would not parse OLE) | as PE | D→E (accepted by allow-list, refused pre-analysis; see mismatch M3) |
| Planned (not analysable yet) | ELF | **refused** in every naming (extensionless, `.elf`, `.so` — extensionless files fail the allow-list) | never reached | **none** (no ELF analyzer exists; `elf_features.py`/`elf_schema.py` are training-side) | candidate `elf_malware_candidate v0.1.0` is inactive | E (planned, experimental withheld) |

Support-state definitions used (project terminology): **A** = active, compatible production model serves the format; **B** = accepted with a defined static/heuristic analysis path; **C** = experimental model exists but is withheld (never active); **D** = accepted by one gate but the analysis path cannot complete; **E** = unsupported / planned.

## 3. UI before and after

**Before** (`UPLOAD_TYPE_GROUPS` in `malguard/dashboard/routes.py`):

```
Windows   .exe .dll .sys .scr .cpl .ocx .com .msi
Scripts   .ps1 .bat .cmd .js .jse .vbs .wsf
Documents .pdf .doc .docx .docm .xls .xlsx .xlsm .ppt .pptx .pptm .rtf .odt .ods .odp
Archives  .zip .rar .7z .tar .gz
Android   .apk
Linux     ELF
```

Footer note claimed: *"Office document formats are planned inputs, and not every listed type is backed by a detection model yet"* and *"ELF is matched by file signature"* — the latter was **false**: nothing matches ELF end-to-end because the gate refuses extensionless uploads before the detector ever runs.

**After:**

```
Windows                     .exe .dll .sys .scr .cpl .ocx .com
Scripts                     .ps1 .bat .cmd .js .jse .vbs .wsf
Documents                   .pdf
Archives                    .zip .rar .7z .tar .gz
Android                     .apk
Planned (not analysable yet) .doc .docx .docm .xls .xlsx .xlsm .ppt .pptx .pptm .rtf .odt .ods .odp .msi ELF
```

New footer note (truthful per group): accepted groups are analysed statically; **PDF and APK additionally receive the active production model's score**; the PE model signal is withheld until a PE-capable model is active; a mismatch is inconclusive, never a verdict; and Planned formats are refused at the gate (Office/RTF/ODF/ELF) or only analysed when their content carries a PE header (.msi).

The template (`upload.html`) was not redesigned — same chips, headings and classes; only the group contents, one heading label and the note text changed. Presentation-only: `ALL_EXTENSIONS`, the sanitizer, the detector, the router and every candidate activation state are untouched.

## 4. Mismatches found (and their resolution)

| # | Mismatch | Evidence | Resolution |
|---|---|---|---|
| M1 | 13 Office/RTF/ODF extensions shown inside "Documents" as if accepted; every one is refused by the gate | probe: `FileTypeNotSupported` for all 13; sanitizer derives from `ALL_EXTENSIONS`, which never contained them | moved to an explicitly labelled **Planned** group |
| M2 | "Linux: ELF" presented as recognised; the gate refuses ELF in all namings; no ELF analyzer exists; candidate inactive | probe; `FileType` has no ELF member; `analyzer_router` refuses `"elf"`; `experiments/elf_malware_candidate_v0.1.0.json` `is_active: false` | moved to **Planned**; false "matched by file signature" claim removed from the note |
| M3 | `.msi` shown under Windows as a normal supported type; genuine MSI content is OLE and is refused by signature-first detection (only `MZ`-content `.msi` ships through — as PE) | probe: OLE `.msi` → UNKNOWN/invalid; `MZ` `.msi` → pe | moved to **Planned** with the exact behaviour stated on the note |
| M4 | footer's vague hedge ("some analyses may return an inconclusive result") did not say *which* formats get the model | capability matrix | rewritten to name the served (PDF, APK), the withheld (PE) and the refused (Planned) |

No mismatch was "fixed" by expanding the allow-list or by adding parser code — the secure backend behaviour was preserved in every case.

## 5. What was changed

| File | Change |
|---|---|
| `malguard/dashboard/routes.py` | `PLANNED_UPLOADS` constant + "Planned (not analysable yet)" group; `.msi` removed from Windows; planned Office formats removed from Documents; no `PE_EXTENSIONS \| MSI_EXTENSIONS` union (MSI import dropped); comments record the verified gate behaviour |
| `malguard/dashboard/templates/upload.html` | footer note rewritten (one `<p>`; no structural/design change) |
| `tests/integration/test_supported_types_contract.py` | **new** — 25 focused tests pinning the reconciled contract (below) |

Untouched by design: `malguard/common/constants.py`, `upload_sanitizer.py`, `file_type_detector.py`, `analyzer_router.py`, `compatibility.py`, all analyzers, risk engine, model artifacts/datasets/candidate states, Docker, CI.

## 6. Focused regression tests

`tests/integration/test_supported_types_contract.py` (25 tests):

- accepted-group chips are accepted by the gate (`sanitize_upload`) across Windows/Scripts/Documents/Archives/Android *(5 parametrized)*
- the page's accepted chips equal exactly the documented extension sets; ≥ each accepted family has a registered analyzer *(2)*
- planned Office/ODF extensions and ELF (all namings) are refused by the gate *(2)*
- genuine OLE `.msi` never reaches an analyzer; `MZ`-content `.msi` routes as PE — as documented *(2)*
- signature-first routes unchanged: content decides, extensions cannot override — text/OLE under `.exe`/`.com`/`.msi`/`.pdf`/`.apk` → unknown+invalid; `MZ` → pe; `%PDF` → pdf; manifest-less ZIP named `.apk` → archive; real-structure `.apk` → apk *(10 parametrized)*
- model honesty: universal contract never claims script/archive/unknown; active sidecar (`xgboost v1.0`, `is_active: true`) carries per-format metrics for apk/pdf and **none for pe**; no PE or ELF candidate sidecar is both active and router-eligible; no `elf` family or ELF analyzer exists *(4)*

**Results:**
- `tests/integration/test_supported_types_contract.py` + `tests/integration/test_dashboard_rendering.py`: **52 passed** (rendering tests derive their chip expectations from `UPLOAD_TYPE_GROUPS`, so the regrouping needed no test edits to stay structurally valid).
- Adjacent focused suites re-run after the change: `test_file_type_detector.py`, `test_analyze_endpoint.py`, `test_all_analyzers_api.py`, `test_file_type_validation.py`: **50 passed**.
- Full-suite run deliberately not performed.

**Ruff:** `malguard/dashboard/routes.py` and `tests/integration/test_supported_types_contract.py` — "All checks passed!".

## 7. Remaining limitations (honest, not fixed here)

- PE remains **static-analysis only**: the universal contract names `pe` and PE probes route to `PEAnalyzer`, but no active PE-capable model exists (`win32/win64/dotnet/_candidate v0.1/0.2.0` inactive; `pe_opt_v1` records `is_active: true` yet declares no `supported_pe_subtypes`, so discovery refuses it for routing). Enabling PE ML is a separate, explicitly-gated activation task.
- `.com` is listed with the PE family but genuine DOS-COM content is refused — same contract as `.exe` (content must carry `MZ`); a dedicated COM analyzer is not planned.
- Word/Excel/PowerPoint/RTF/ODF and ELF support requires both gate work (allow-list + signature rules) and analysis paths; document feature/schema code exists as training-side groundwork only, and the ELF candidate is inactive. No dates promised.
- The history filter list (`HISTORY_FILE_TYPES`) is derived from `FileType` families; it says nothing about model capability, so it needed no change.
- The About page's "File types" count (5) counts real `FileType` families and its capability tiles name analysis features, not model claims — reviewed, left unchanged.

## 8. Model artifact integrity

Re-verified unchanged after all changes:

- `models/xgboost_v1.0.joblib` — `a763c06f3bc03798d6916c335422baa17e650c7a3889a110cf706e7fc58c7ab8`
- `models/xgboost_v1.0.json` — `77ada6cbeb4d92f0dd4c21d572f990c38d819a95c3b53f68538a3a61f4780769`
