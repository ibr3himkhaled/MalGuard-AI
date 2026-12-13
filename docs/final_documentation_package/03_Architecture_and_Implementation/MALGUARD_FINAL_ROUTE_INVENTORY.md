# MalGuard — Final Production Route Inventory

**Date:** 2026-11-17, **revised 2026-11-18** for the dedicated Office candidates ·
**Mission:** P5 release engineering + Office dedicated-candidate architecture ·
**Status: authoritative**

Source of truth: the production sidecar registry (`models/*.json`, 23 sidecars after the 2026-11-18
dedicated Office registration; the 19-sidecar P5 freeze remains the historical baseline in
`experiments/final_release_demo/MALGUARD_RELEASE_FREEZE_MANIFEST.json`), the serving implementation
(`malguard/execution/executor.py`, `malguard/ml/inference.py`, `malguard/ml/routing.py`,
`src/mobile/*`), and the P5 end-to-end demonstration (16/16 expected-vs-actual route matches through
the real FastAPI → worker → registry path; `experiments/final_release_demo/demo_results.json`).
The Word/Excel OOXML revision is documented in
`MALGUARD_OFFICE_DEDICATED_ROUTE_INVENTORY.md` (route-level evidence) and
`MALGUARD_OFFICE_DEDICATED_CANDIDATES_REPORT.md` (training, routing, cleanup and regression).

**Terminology used strictly throughout this document:**

- **Format recognition** — the detector names the container family (`file_type`).
- **Static analysis** — measured, bounded observation of structure; always present for a recognized format.
- **ML eligibility** — the format/subtype is inside an active model's declared population.
- **Active inference** — an active model actually scored the upload (`predicted`).
- **Inconclusive** — no verdict exists: ML withheld/refused/unavailable. **A static-only result is not an ML prediction.**
- **Unsupported** — refused before persistence (HTTP 422) or rejected as `UNKNOWN`.

---

## 1. Active serving models (15)

Thirteen registry models plus two experimental candidates discovered outside the registry directory by their central routes (PowerShell and APK).

| # | Model | Version | Target analyzer | Status | Threshold | Schema ID | Features | Serves |
|---|-------|---------|-----------------|--------|-----------|-----------|----------|--------|
| 1 | `win32_candidate` | 0.3.0 | `pe` (subtype `win32`) | active | 0.417382 | `4e90a866324b0758` | 373 | native 32-bit PE |
| 2 | `win64_candidate` | 0.3.0 | `win64` (subtype `win64`) | active | 0.468 | `b3c53a162dfdaeb7` | 2,568 | native 64-bit PE |
| 3 | `dotnet_candidate` | 0.1.0 | `pe` (subtype `dotnet`) | active | 0.055296 | hybrid (373 PE + 96 dotnet_metadata_v1) | 469 | managed .NET assemblies |
| 4 | `word_candidate` | 0.3.0 | `legacy_word` | active | 0.913139 | `21ea8c11811f05a1` | 88 | `.doc` |
| 5 | `excel_candidate` | 0.3.0 | `legacy_office` | active | 0.005328 | `21ea8c11811f05a1` | 88 | `.xls` |
| 6 | `ppt_candidate` | 0.1.0 | `legacy_powerpoint` | active | 0.941010 | `d0d9715316cf790d` | 45 | `.ppt .pps .ppa .ppam .pot` |
| 7 | `pptx_candidate` | 0.6.0 | `powerpoint_ooxml` | active | 0.995888 | `88111e69cad47b76` | 62 | `.pptx .pptm` |
| 8 | `docx_candidate` | 0.1.0 | `docx_ooxml` | active, **report-only** | 0.900782 | `a7d915eca7c007c4` | 43 | WordprocessingML packages (structure, not extension) |
| 9 | `docm_candidate` | 0.1.0 | `docm_ooxml` | active, **report-only** | 0.500000 | `065ea5e99b352ad1` | 43 | macro-enabled WordprocessingML packages |
| 10 | `xlsx_candidate` | 0.1.0 | `xlsx_ooxml` | active, **full enforcement** | 0.493378 | `42d8eb29ef8eab38` | 44 | SpreadsheetML packages |
| 11 | `xlsm_candidate` | 0.1.0 | `xlsm_ooxml` | active, **report-only** | 0.944526 | `50d5fa709f5fd40a` | 44 | macro-enabled SpreadsheetML packages (incl. XLM-only) |
| 12 | `elf_candidate` | 0.2.0 | `elf` | active | 0.436634 | ELF feature schema | ELF | ELF images |
| 13 | `pdf_candidate` | 0.3.0 | `pdf` | active | 0.03 | `d0382dd831d6348a` | 231 | `.pdf` |
| 14 | `powershell_candidate` | 0.1.0 | `powershell` (central route) | active, experimental | 0.4618 | `26869606c400d673` | 55 | PowerShell-eligible scripts |
| 15 | `apk_candidate` | 0.3.0 | `apk` (central route) | active, experimental | 0.25 | LAMDA projection | 4,556 | APK uploads |

Both experimental candidates are staged outside `models/` and served through their central
routes, not as unregistered side channels. `apk_candidate v0.3.0` uses active artifact pair
SHA-256 `fef1fe35…` / sidecar `010107af…` (preserved-original pair `ee9cd1f4…` / `d58b6061…`),
threshold 0.25, 4,556 LAMDA features via the bundled apktool 2.9.3 jar. `powershell_candidate
v0.1.0` uses artifact SHA-256 `c3626088…`, threshold 0.4618, the 55-feature script contract
(`26869606c400d673`), and is served only after content-based PowerShell detection. **Total
serving models: 15 — thirteen registry models plus two experimental central-route candidates.**

Every serving threshold above is read from the model's own sidecar and applied unchanged; none is
modified at serving time.

## 2. Complete registry state (23 sidecars)

| Sidecar | Version | Target | State |
|---|---|---|---|
| `win32_candidate_v0.3.0` | 0.3.0 | pe | **active** (subtypes: win32) |
| `win64_candidate_v0.3.0` | 0.3.0 | win64 | **active** (subtypes: win64) |
| `dotnet_candidate_v0.1.0` | 0.1.0 | pe | **active** (subtypes: dotnet) |
| `word_candidate_v0.3.0` | 0.3.0 | legacy_word | **active** (ext: .doc) |
| `excel_candidate_v0.3.0` | 0.3.0 | legacy_office | **active** (ext: .xls) |
| `ppt_candidate_v0.1.0` | 0.1.0 | legacy_powerpoint | **active** (ext: .ppt .pps .ppa .ppam .pot) |
| `pptx_candidate_v0.6.0` | 0.6.0 | powerpoint_ooxml | **active** (ext: .pptx .pptm) |
| `docx_candidate_v0.1.0` | 0.1.0 | docx_ooxml | **active, report-only** (structural subtype `docx`) |
| `docm_candidate_v0.1.0` | 0.1.0 | docm_ooxml | **active, report-only** (structural subtype `docm`) |
| `xlsx_candidate_v0.1.0` | 0.1.0 | xlsx_ooxml | **active, full enforcement** (structural subtype `xlsx`) |
| `xlsm_candidate_v0.1.0` | 0.1.0 | xlsm_ooxml | **active, report-only** (structural subtype `xlsm`) |
| `elf_candidate_v0.2.0` | 0.2.0 | elf | **active** |
| `pdf_candidate_v0.3.0` | 0.3.0 | pdf | **active** |
| `office_shared_candidate_v0.2.0` | 0.2.0 | powerpoint_ooxml | **retired**, selectable=false, provenance preserved |
| `office_shared_candidate_v0.3.0` | 0.3.0 | powerpoint_ooxml | **retired**, selectable=false, provenance preserved |
| `ember_elf_candidate_v0.1.0` | 0.1.0 | elf | inactive |
| `pptx_candidate_v0.1.0` | 0.1.0 | powerpoint_ooxml | inactive (historical) |
| `pptx_candidate_v0.2.0` | 0.2.0 | powerpoint_ooxml | inactive (historical) |
| `pptx_candidate_v0.3.0` | 0.3.0 | powerpoint_ooxml | inactive, report-only (historical) |
| `pptx_candidate_v0.5.0` | 0.5.0 | powerpoint_ooxml | inactive, report-only (historical) |
| `xgboost v1.0` (universal) | 1.0 | universal | inactive |
| `random_forest v1.0` (universal) | 1.0 | universal | inactive |
| `lightgbm v1.0` (universal) | 1.0 | universal | inactive |

All 23 sidecars are present. The five active OOXML/PowerPoint bindings were re-hash-verified for
this revision (`final_serving_verification.json`); the original 19 P5 bindings remain hash-frozen
with zero drift in the historical P5 manifest.

---

## 3. Route inventory by format family

### 3.1 Native executables (PE)

| Item | Value |
|---|---|
| Identification | MZ/PE signature via `file_type_detector` → `file_type=pe`; subtype recomputed from extracted features (`machine` + `dd_15_size`), never guessed |
| Analyzer | `malguard.analyzers.pe.PEAnalyzer` (pefile + PE contract + EMBER2024 layers, byte-snapshot shared with the structural validator) |
| Static capabilities | 373-name PE contract vector, section/header/import/export/string measurements, structural validation evidence, risk-engine indicators |
| ML | Subtype-gated capability routing: `win32` → `win32_candidate v0.3.0`; `win64` → `win64_candidate v0.3.0` (target `win64`); `dotnet` → `dotnet_candidate v0.1.0` (hybrid PE+CLR-metadata vector; unparseable CLR metadata → fail-closed abstention) |
| Fallback | `UNKNOWN` subtype (no MZ structure) → analysis completes with static evidence only, verdict `inconclusive`; schema mismatch → withheld with reason |
| Verification | Stage A 285 passed/1 skipped (`test_pe_dotnet_routing`, `test_pe_subtype_routing`, `test_win32_model_routing`, `test_win64_candidate`, `test_capability_routing`, `test_schema_contract`); demo scenarios 1–3 exact matches |
| Limitations | Synthetic minimal PEs are scored honestly (demo win32/win64 fixtures received `malicious`); real-world rates come from the documented EMBER2024 validation, not from fixtures |

### 3.2 ELF

| Item | Value |
|---|---|
| Identification | ELF magic → `file_type=elf` |
| Analyzer | `analyzers/elf` (combined analyzer; header/program/section parsing, never executes) |
| Static capabilities | ELF header/segment/section measurements, structural validation evidence |
| ML | `elf_candidate v0.2.0` active (threshold 0.4366) |
| Fallback | Malformed ELF completes safely with static evidence; `ember_elf_candidate v0.1.0` stays inactive |
| Verification | Stage A `test_elf_candidate` + `test_analyzers/test_elf_analyzer.py`; demo scenario 11 |
| Limitations | Six stale integration tests still encode the pre-activation "inconclusive era" (§5 of the readiness report) |

### 3.3 APK

| Item | Value |
|---|---|
| Identification | ZIP with AndroidManifest → `file_type=apk`; persist-time structural validation |
| Analyzer | `analyzers/apk` (safe archive validation; no execution, no installation) |
| Static capabilities | Manifest/entry measurements; LAMDA feature extraction (apktool 2.9.3 bundled jar, subprocess with limits) |
| ML | `apk_candidate v0.3.0` service (experimental, active; threshold 0.25; 4,556 features) |
| Fallback | Extraction/serving failure → honest `unavailable`/`withheld`, verdict `inconclusive` |
| Verification | Stage A `test_apk_analyzer` + `test_apk_candidate_csr_inference`; demo scenario 12 (real benign corpus APK, "Likely Benign" p=0.0219) |
| Limitations | **Experimental**: independent real-world Android-malware validation not completed; recall unknown; serving carries a disclaimer |

### 3.4 Legacy Office (OLE/CFB)

| Item | Value |
|---|---|
| Identification | CFB signature decides container-ness; directory entry streams decide subtype (WordDocument / Workbook / PowerPoint Document) |
| Analyzer | `analyzers/legacy_office` (directory-stream parsing in a bounded window; no execution) |
| Static capabilities | Container structure, macro-storage presence, embedded-object indicators, risk-engine indicators |
| ML | Extension-strict gates: `.doc` → `word_candidate v0.3.0`; `.xls` → `excel_candidate v0.3.0`; `.ppt/.pps/.ppa/.ppam/.pot` → `ppt_candidate v0.1.0`. No format can be routed to the wrong legacy model by extension confusion |
| Fallback | Unsupported extension inside a CFB container → static analysis only, ML withheld with a stated reason |
| Verification | Stage A 96 passed (`test_document_malware_candidate`, `test_document_type_candidate`, `test_legacy_office_analyzer`); demo scenarios 4, 6, 8 |
| Limitations | Legacy templates (`.dot`) intentionally unsupported |

### 3.5 Office Open XML (OOXML)

| Item | Value |
|---|---|
| Identification | ZIP + readable `[Content_Types].xml` → `file_type=ooxml`. The executor then decides the **structural subtype** from the package itself: PresentationML sniff first, otherwise `inspect_package()` classifies WordprocessingML vs SpreadsheetML and macro-free vs macro-enabled (VBA project or XLM macro sheet). Extension is never the selector; contradictory extensions cannot override the package structure |
| Analyzer | `analyzers/ooxml` (bounded OPC walk; macros, embedded objects, ActiveX parts counted, never opened) |
| Static capabilities | Bounded OPC measurements, macro indicators (`has_vba_project`, `macro_part_count`, macrosheet parts), external-relationship and embedded-file counts, structural digest |
| ML | One structural subtype → one dedicated candidate → one route: `docx` → `docx_candidate v0.1.0` (43 features, thr 0.900782, **report-only**); `docm` → `docm_candidate v0.1.0` (43 features, thr 0.5, **report-only**); `xlsx` → `xlsx_candidate v0.1.0` (44 features, thr 0.493378, **full enforcement**); `xlsm` → `xlsm_candidate v0.1.0` (44 features, thr 0.944526, **report-only**); PresentationML → `pptx_candidate v0.6.0` (62 features, thr 0.995888, **Full Enforcement**, unchanged). No shared Office model and no generic OOXML route exist |
| Fallback | None across formats. Unreadable ZIP, missing/unreadable content types, missing declared main part, unknown subtype or no dedicated contract → ML **withheld** with the reason; static evidence is still risk-scored. A `.docx`-named OLE file is withheld by the OOXML branch and never reaches the legacy models; a `.docx/.docm/.xlsx/.xlsm` name cannot reach a legacy `.doc/.xls/.ppt` model |
| Verification | `tests/unit/test_ml/test_ooxml_dedicated_candidates.py` (10 areas: identification, single selection, no cross-format, no shared fallback, no legacy fallback, no PPTX leakage, real inference, malformed handling, PPTX preservation, umbrella-row removal); `test_ooxml_validation.py`, `test_ooxml_real_file_acceptance.py`, `test_powerpoint_serving.py`; live `AnalysisExecutor._predict` evidence in `experiments/office_dedicated_candidates/reports/final_real_inference.json` |
| Limitations | DOCX/XLSX benign pools are template/synthetic-heavy; DOCM has only 3 local benign rows and no measured discrimination (validation MCC 0, fallback threshold 0.5); XLSM has 20 benign rows. The three report-only candidates store `prediction=0` and expose the would-be verdict only as `shadow_prediction`; they are active and scored, but not enforced. `pptx_candidate v0.6.0` retains its documented independent-validation caveats (benign macro holdout 0/17, upper CI ≈ 18.4%, malicious recall 0.830) |

### 3.6 PDF

| Item | Value |
|---|---|
| Identification | `%PDF` header required at persist (a text file named `.pdf` is refused 422) |
| Analyzer | `analyzers/pdf` |
| Static capabilities | 231-feature EMBER2024 PDF contract, structural indicators |
| ML | `pdf_candidate v0.3.0` active (threshold 0.03) |
| Fallback | Invalid/unparseable PDF → safe completion with static evidence or refusal |
| Verification | Stage A schema contract; repo-hygiene invariant (no raw PDFs tracked) re-verified in Stage B |
| Limitations | See the PDF pipeline report; no new limitations introduced in P5 |

### 3.7 Scripts

| Item | Value |
|---|---|
| Identification | Content-based language detection (`.ps1` names do not force PowerShell on weak evidence) |
| Analyzer | `analyzers/script` (static string/structure analysis only; nothing is ever executed or interpreted) |
| Static capabilities | Dangerous-token/structure indicators, entropy and printable-run measurements |
| ML | PowerShell-eligible content only → `powershell_candidate v0.1.0` on the first-class `powershell` route (threshold 0.4618, 55-feature contract `26869606c400d673`, experimental/report-only). `SCRIPT_AI_ELIGIBLE_LANGUAGES = {"powershell"}` — not widened |
| Fallback | JavaScript/Python/Batch/VBScript → ineligible → withheld with the detected language named ("unsupported_language (detected language: javascript)" / "ambiguous_language (detected language: batch)") → verdict `inconclusive` |
| Verification | Stage A 240 passed incl. `test_script_candidate`, `test_script_language_routing`, `test_script_language_quality`, `test_script_javascript_batch_detection`; demo scenarios 13–15 |
| Limitations | Script ML for non-PowerShell languages is deferred post-defense |

### 3.8 Universal / static-only formats (RTF, ODF, MSI, archives, others)

| Item | Value |
|---|---|
| Identification | Format-specific signatures (RTF header, OPC, MSI CFB-mangled layout, archive magics) |
| Analyzers | `analyzers/rtf`, `analyzers/odf`, `analyzers/msi`, `analyzers/archive` |
| Static capabilities | Per-format structural measurement and risk-engine indicators |
| ML | **None active** — universal xgboost/random_forest/lightgbm v1.0 all inactive; ML withheld → verdict `inconclusive`. **Static analysis is not ML coverage** |
| Verification | Stage C `test_analyzers` full suite; supported-types contract 93 passed |
| Limitations | ML for these formats is explicitly deferred post-defense; no ML route may be claimed |

### 3.9 Templates and unsupported inputs

| Item | Value |
|---|---|
| `.dotx/.dotm/.xltx/.xltm/.dot` | Unsupported by design: generic archive analysis or safe rejection; never claimed as validated |
| Malformed / ambiguous content | Refused at persist time (HTTP 422 `file_type_not_supported`) before anything is queued; a stored-but-unrecognizable file falls back to static-only handling with `UNKNOWN` |
| Verification | Demo scenario 16 (422 with the detector's stated reason); Stage C safe-handling tests |

---

## 4. Counts and consistency rules

- Recognized format families: **13** (pe, elf, apk, legacy_office, legacy_word*, legacy_powerpoint*, ooxml, pdf, script, rtf, odf, msi, archive) — `legacy_word` and `legacy_powerpoint` are serving gates within the `legacy_office` detection family.
- Central selection routes: **20**. `apk` and `powershell` are first-class routes, not dedicated overlays.
- Formats with **active ML inference**: pe (3 subtype routes), elf, apk, pdf, legacy doc/xls/ppt, **docx/docm/xlsx/xlsm (one dedicated route each)**, pptx/pptm, PowerShell scripts (`powershell` route) → **15 serving models**.
- Formats deliberately **static-only**: rtf/odf/msi/archives (universal inactive), JS/Python/Batch/VBScript scripts, templates. OpenDocument identification and static analysis remain, but no ODF ML route is claimed.
- OOXML packages with an undetermined or malformed structure are not a serving route: they complete with static evidence and an ML withholding reason.
- This inventory is generated from the registry and serving code — the active-model count is read from sidecar truth, not asserted by hand.

## 5. Evidence index

| Evidence | Location |
|---|---|
| Dedicated Office route inventory (authoritative for Word/Excel) | `docs/reports/MALGUARD_OFFICE_DEDICATED_ROUTE_INVENTORY.md` |
| Dedicated Office training/routing/cleanup/regression report | `docs/reports/MALGUARD_OFFICE_DEDICATED_CANDIDATES_REPORT.md` |
| Dedicated Office training artifacts and per-format reports | `experiments/office_dedicated_candidates/reports/` |
| Registry retirement record for `office_shared_candidate` | `experiments/office_dedicated_candidates/registry_retirement.json` |
| Artifact/configuration freeze (historical P5 baseline, zero drift, 19/19 bindings OK) | `experiments/final_release_demo/MALGUARD_RELEASE_FREEZE_MANIFEST.json` |
| End-to-end demo (16 scenarios, 16/16 route matches) | `experiments/final_release_demo/demo_results.json`, `DEMO_SUMMARY.md` |
| Test campaign (Stages A/B/C with exact commands and failure IDs) | `docs/reports/MALGUARD_P5_FINAL_RELEASE_READINESS_REPORT.md` |
| Docstring corrections proof (comment-only) | `experiments/final_release_demo/docstring_corrections_verification.json`, `docstring_corrections.diff` |
| Historical route audits (P1–P4) | `docs/reports/MALGUARD_{PE_DOTNET_ROUTING_FIX,P2_TEST_BASELINE_CLEANUP,P3_SCRIPT_LANGUAGE_DETECTION,P4_DOCX_XLSX_COVERAGE_AUDIT}*.md` |
