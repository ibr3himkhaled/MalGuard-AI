# ELF Static Analysis — Sprint Validation Report

**Decision: `ELF_STATIC_ANALYSIS_IMPLEMENTED`**
**Base commit:** `2289928` (head of `main` when this sprint started)
**Date:** 2026-10-19
**Scope:** Linux ELF binaries (`.elf`, `.so`) — content-first detection, bounded static structural analysis, static-only risk handling, Supported File Types UI, focused tests. Local commit only; **nothing pushed**.

---

## 1. What was implemented

- **File type family** `elf` (`FileType.ELF`), extension set `ELF_EXTENSIONS = {".elf", ".so"}` in
  `malguard/common/constants.py`. The extension only opens the upload gate; the extensionless
  `probe` naming remains refused exactly as before (the gate is extension-based by contract).
- **Content-first detection** in `malguard/core/file_type_detector.py`: the ELF magic
  (`7F 45 4C 46`) is the first `_classify` branch, so ELF content routes to the ELF family
  wherever it is named (an ELF image named `.pdf` routes as `elf`, like every other
  content-first rule). The four magic bytes alone are **not** the family claim —
  `_confirm_elf` validates the header from the first 64 bytes through the new module-level
  `validate_elf_header`:
  - `EI_CLASS` ∈ {ELF32, ELF64} (both supported),
  - `EI_DATA` ∈ {LE, BE} (both supported),
  - `EI_VERSION == 1`,
  - `e_type` ∈ {ET_REL(1), ET_EXEC(2), ET_DYN(3), ET_CORE(4)} — ET_NONE/OS/processor-specific
    types are refused as unsupported, never guessed,
  - `e_ehsize` within [class minimum, file size].
  Anything failing is refused (`unknown`) with an explicit reason; a truncated valid-looking
  magic never claims the family.
- **Refusal reasons**: separate machine-readable reasons for (a) ELF magic with an invalid
  header and (b) a non-ELF body named `.elf`/`.so`.
- **Analyzer** `malguard/analyzers/elf/` (`ELFAnalyzer`), routed via `analyzer_router`
  (`FileType.ELF.value → ELFAnalyzer`), per-analyzer limit `"elf": 50 MiB` (same ceiling as the
  document families; no shared limit touched).
- **Bounded static inspection** (`package.py`): reuses the shared `struct`-based, spec-written
  parser helpers from `malguard/ml/elf_features.py` (same reuse precedent as the detector's
  `_ole_directory_inventory`), operating on the shared analysis window:
  - header fields (class, byte order, e_type, e_machine, e_version, e_entry, table counts,
    e_phentsize/e_shentsize/e_ehsize consistency, EI_OSABI),
  - program headers (capped at `MAX_PHDRS = 2048`): PT_INTERP path (bounded 512 bytes),
    PT_GNUSTACK flags → executable-stack state (`enabled`/`disabled`/**`undetermined`** when the
    segment is absent), PT_LOAD counts + **writable-and-executable segment count**, PT_DYNAMIC
    presence via the dynamic walk,
  - section headers (capped at `MAX_SECTIONS = 4096`): types/names (≤ 24 recorded, ≤ 64 chars
    each), symtab/dynsym/strtab/dynamic presence, `stripped_no_symbol_table` — an absent table
    (`e_shoff == 0`, `e_shnum == 0`) is recorded as `section_table_absent`, **never** as
    malformity,
  - extended numbering (`PN_XNUM`-style counts) is detected deterministically and reported as
    `extended_program_numbering_not_parsed` with the count recorded undetermined (-1), not
    guessed,
  - dynamic linking metadata (capped at `MAX_DYN_ENTRIES = 4096`): DT_NEEDED count + names
    (≤ 24 recorded) resolved through a bounds-checked `.dynstr`, DT_RPATH/DT_RUNPATH/DT_SONAME/
    DT_TEXTREL/DT_BIND_NOW flags; unresolved string tables get an explicit warning,
  - bounded string observations over the window (`SCAN_LIMIT`, 8 MiB): URL-like references
    (`http(s)://`, `ftp://`), IPv4-dotted-quad presence (regex-free, deterministic), shell
    references (`/bin/sh` family), ASCII run counts — summary observations only.
- **Feature vector** (`features.py`): the same `static_heuristic` convention as OOXML,
  legacy Office, RTF and ODF. Every key observes, none of them alone or together claims a
  malware verdict; unavailable metadata is reported as `undetermined`, never falsely negative.
- **Risk policy**: the only risk-engine-facing key is `network_indicators`
  (URL-like references + IPv4 presence), which maps onto the pre-existing Network Indicators
  rule (4.0 per indicator, capped) — the same semantics this rule already has for OOXML
  external relationships. There is deliberately **no** `num_embedded_files` key (an ELF image
  has no embedded-file specifier with that meaning), and W+X segments, executable stacks,
  entry points, dynamic linking, RPATH/RUNPATH and section names are reported **unscored** —
  no new rule, no new weight, no threshold change.
- **ML compatibility** (`malguard/ml/compatibility.py`): `elf` added to `KNOWN_FILE_TYPES`
  and explicitly **not** in the universal contract's supported list (unchanged: `pe, apk, pdf`);
  the rationale now states the ELF candidate (`elf_malware_candidate`, `is_active: false`,
  `target_analyzer: 'elf'`) stays inactive and that `elf` uploads get static analysis only.
- **UI** (`malguard/dashboard/routes.py` + `templates/upload.html`): new accepted group
  **"Linux ELF (static analysis)"** with `.elf`/`.so` chips; the `ELF` planned chip was removed —
  `PLANNED_UPLOADS = (".msi",)`. The upload-page footer describes the static-only treatment
  truthfully (header validated beyond the magic, bounded table reads, nothing executed, no ML).

## 2. Structural-validation and safety boundaries

- Table offsets/sizes are validated against the analysis window before use; oversized spaces
  are reported as **beyond the analysis window** (real bytes exist, merely unscanned) versus
  **truncated/corrupt** (the window covers the file but the table does not fit) — two distinct,
  honest warning classes tested explicitly.
- Program/section header counts are capped (2048/4096); dynamic entries at 4096; recorded name
  and dependency strings at 24 × 64 chars; interpreter path at 512 bytes.
- Nothing is decompressed, extracted, disassembled, emulated, loaded, linked or executed;
  no subprocess, no URL following, no network access, no cursoring through untrusted offsets
  beyond the buffer.

## 3. Correctness fix in the shared parser (disclosed)

While integrating, a genuine spec bug was found in `malguard/ml/elf_features.py`'s ELF64
header reader: the struct format `HHIIQQI` collapses `e_entry`, `e_phoff` and `e_shoff`
(the ELF64 header needs `HHIQQQI`), which corrupts extracted table offsets for every 64-bit
image. The format string was corrected to `HHIQQQI`. Disclosed limitations of that fix:

- Feature **names** (`ELF_FEATURE_NAMES`), the schema, model artifacts, sidecars
  (`is_active: false`), thresholds and registration state are untouched.
- Any previously extracted ELF64 feature vectors were computed with a misaligned reader; the
  candidate is inactive and was never scored, so no product-facing number ever depended on it.
- No retraining, no activation, no dataset work.

## 4. Exact test results

Focused and regression commands, run with `.\.venv\Scripts\python.exe -m pytest` after the final
lint pass (all counts are final-run counts):

| Command | Result |
| --- | --- |
| `tests\unit\test_analyzers\test_elf_analyzer.py` | **39 passed** (new) |
| `tests\integration\test_elf_validation.py` | **11 passed** (new) |
| `tests\integration\test_supported_types_contract.py` `tests\unit\test_ml\test_compatibility_matrix.py` | 44 passed (incl. updated ELF contract cases) |
| `tests\unit\test_analyzers\test_elf_analyzer.py tests\integration\test_elf_validation.py tests\integration\test_supported_types_contract.py tests\integration\test_dashboard_rendering.py tests\unit\test_analyzers\test_file_type_detector.py tests\integration\test_file_type_validation.py` | 144 passed (final lint-pass rerun) |
| `tests\unit\test_analyzers tests\integration\test_rtf_validation.py tests\integration\test_odf_validation.py` | 247 passed (document-family regression incl. the new ELF suite) |
| `tests\unit\test_ml\test_capability_routing.py tests\integration\test_ml_capability_readiness.py tests\unit\test_analyzers\test_file_type_detector.py tests\unit\test_security\test_upload_sanitizer.py` | 130 passed |
| `tests\unit\test_ml\test_elf_candidate.py tests\integration\test_file_type_validation.py` | 23 passed (ELF candidate tests unaffected by the reader fix) |
| `tests\integration\test_all_analyzers_api.py tests\integration\test_analysis_workflow.py tests\integration\test_analyze_endpoint.py tests\integration\test_upload_progress.py tests\integration\test_end_to_end_flow.py` | 53 passed |
| `tests\unit\test_analyzers\test_analyzer_router.py tests\unit\test_analyzers\test_risk_engine.py tests\unit\test_analyzers\test_ooxml_detector_ordering.py tests\unit\test_ml\test_inference_service.py tests\unit\test_ml\test_schema_contract.py` | 40 passed |
| `tests\integration\test_dashboard_rendering.py` | 27 passed (UI: ELF chips accepted-group, planned group reduced to `.msi`) |

**Lint:** `ruff check` on all touched files — **All checks passed!** (after the fixes listed in
§6).

## 5. Coverage highlights (all synthetic fixtures, never executed)

- Identification: minimal ELF32/ELF64; LE and BE; ET_EXEC/ET_REL/ET_DYN/ET_CORE labels
  (ET_DYN is never labelled a shared object); `.so` naming; extensionless gate refusal; a
  non-ELF body named `.elf`/`.so` refused with the ELF reason; PE named `.elf` still PE and
  PDF named `.elf` still PDF (content-first precedence); a ZIP named `.elf` is an archive;
  an `\x7fELF` string inside a body is not ELF; empty input refused.
- Header validation: truncated magic-only; invalid EI_CLASS/EI_DATA/EI_VERSION; `ET_NONE`;
  `e_ehsize` below the class minimum or above the file — all refused with the magic-present
  reason.
- Malformed safety: program/section table offsets outside the file (warnings, no crash,
  counts 0); PN_XNUM-style extended numbering recorded undetermined; segment ranges beyond
  file bounds parsed and bounded; a real >16 MiB image with a table past the analysis window
  reported as `beyond_analysis_window` and `evidence_beyond_window`, never as corrupt; a
  stripped table-less image recorded as absent/valid.
- Indicators: PT_INTERP recorded; absent interp not falsely negative; GNU stack
  enabled/disabled/undetermined; W+X PT_LOAD counted; DT_NEEDED names resolved
  (`libm.so.6`, `libc.so.6`); DT_RUNPATH recorded as an observation; URL/shell/IPv4 string
  observations and the `network_indicators` mapping.
- Model-isolation: the workflow's spy (`InferenceService.predict`) shows exactly one refused
  call with `target_analyzer == "universal"` and `scored: False` for every ELF upload; the
  refusal text names `'elf'`; the detail page states "No model verdict for this file." and
  "rule-based risk engine only."; history rows carry `file_type == "elf"`; refusals (non-ELF
  body, empty upload, truncated header) produce a 422, no persisted record and zero spy calls;
  a header-valid image with an out-of-range section table **completes** with warnings and the
  service stays `healthy`.
- E2E was exercised through the real FastAPI workflow (`/api/v1/analyze/upload` +
  wait-for-completion), including a Network-Indicators breakdown of exactly 4.0 for a fixture
  carrying one URL-like reference and a shell reference.

## 6. What was *not* implemented / honest limitations

- **Extensionless ELF naming** (`probe`, no suffix) is still refused by the upload gate: the
  gate validates extensions only (documented limitation, unchanged by this sprint by design).
  Multi-suffix library names (`libfoo.so.1`) are not in `ALL_EXTENSIONS` either.
- **No code disassembly, execution, emulation or unpacking** — out of scope, intentionally.
- **No suspicious-section-name or string-list rule** added; no document-rule reuse
  (no Office VBA semantics), and no new numeric weights anywhere.
- **No real-world ELF corpus**: validation rests entirely on synthetic, locally generated,
  structurally real fixtures. No real-world malware-detection accuracy, generalization or
  classification effectiveness was established for ELF or for any other family.
- 32-bit extended numbering beyond EI_CLASS implications, ELF core-note segment parsing
  (PT_NOTE contents), symbol tables' entry decoding, and OS-ABI naming beyond the recorded raw
  byte are left unimplemented (recorded raw / undetermined, documented, not guessed).
- No CDP browser-level acceptance run was needed for this sprint's UI change; the acceptance
  harness exists and was proven in the OOXML/legacy sprints, and the rendering test suite
  covers the actual upload-page chips and footer text.

## 7. Fixtures and safety statement

All tested ELF images were **generated locally** by the deterministic builder
`build_elf_bytes` in `tests/conftest.py` (and harmless in-place patches of its output). The
retired no-op byte sequences in the fixtures were **never executed, loaded, linked or
otherwise run** — not by the product and not by any test. No compiler or toolchain was
installed; no external ELF binary was read; nothing was committed except source, tests and
documentation.
