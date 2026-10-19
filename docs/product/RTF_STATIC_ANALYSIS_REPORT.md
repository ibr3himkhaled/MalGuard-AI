# RTF Static Analysis — Validation Report

**Sprint:** RTF static analysis support (content-first detection → bounded structural analyzer → risk/UI/workflow integration)
**Date:** 2026-10-19
**Decision:** `RTF_STATIC_ANALYSIS_IMPLEMENTED` (implementation validated; browser-level harness not run this sprint — the live workflow was validated through the FastAPI integration tests directly)

## Status

RTF documents (`.rtf`) are now analysable through the real application workflow. Recognition is
content-first: a `.rtf` file must begin with the actual document header `{\rtf1` at offset 0. The
analyzer is a bounded structural scanner; no embedded content, script, macro, object or URL is ever
executed, decoded to disk, or resolved. ML classification is unavailable for RTF and stays
unavailable: no RTF model exists, none is trained, registered, or activated, and inference is
withheld honestly (verdict `inconclusive`).

## Files changed and purpose

| File | Purpose |
| --- | --- |
| `malguard/common/constants.py` | `FileType.RTF`, `RTF_EXTENSIONS = {".rtf"}`, added to `ALL_EXTENSIONS` (upload gate accepts the extension; content still decides the family). |
| `malguard/core/file_type_detector.py` | `MAGIC_RTF = ({\rtf1,)`; RTF branch in `_classify` (header at offset 0 → RTF, otherwise refused with an RTF-specific reason before any extension-based acceptance); refusal-reason text; `application/rtf` MIME. |
| `malguard/analyzers/rtf/` | New analyzer package: `package.py` (bounded structural scanner `inspect_rtf_file` + `RtfSummary`), `features.py` (`extract_rtf_features` → `FeatureVector`), `analyzer.py` (`RTFAnalyzer`, `file_type="rtf"`, validate via the detector), `__init__.py`. |
| `malguard/core/analyzer_router.py` | Routes `FileType.RTF` → `RTFAnalyzer`. |
| `malguard/security/limits.py` | `"rtf": 50 MiB` analyzer limit — same ceiling as the document formats; no global limit changed. |
| `malguard/ml/compatibility.py` | `KNOWN_FILE_TYPES` includes `rtf`; rationale text states RTF is analysed statically only. |
| `malguard/dashboard/routes.py` | New upload group **"Rich Text (static analysis)"** (`.rtf`); `.rtf` removed from `PLANNED_DOCUMENT_EXTENSIONS` (now ODF only); comments updated. |
| `malguard/dashboard/templates/upload.html` | Supported-types footer: RTF static-only description, RTF removed from the "refused" planned list. |
| `tests/unit/test_analyzers/test_rtf_analyzer.py` | 19 focused unit tests (detection contract + indicators + bounded cost + risk proportions). |
| `tests/integration/test_rtf_validation.py` | 9 end-to-end tests incl. the `InferenceService.predict` spy. |
| `tests/integration/test_supported_types_contract.py` | Contract updated: RTF group, `RTF_PAYLOAD`, analyzer assertion. |
| `tests/unit/test_ml/test_compatibility_matrix.py` | `rtf` added to the refused list (regression contract). |

## RTF recognition and content validation

- The header `{\rtf1` must be present at **offset 0**. A body that merely *contains* `{\rtf`
  somewhere is arbitrary text and is refused (`unknown`), regardless of extension.
- Plain text renamed `.rtf` → refused (422, "content does not begin with an RTF document header").
- Content with stronger signatures wins over the extension: `MZ` payload named `.rtf` → `pe`,
  generic ZIP named `.rtf` → `archive` (existing rule-1 behaviour, asserted by tests).
- Empty input is refused by the existing empty-upload check; a header-valid but truncated document
  is accepted into the RTF family and reported with `rtf_structure_complete=false` — recorded, not
  punished, and never turned into a verdict.

## Static indicators implemented

All counts are measured, bounded observations (`RtfSummary` / `FeatureVector`):

- `rtf_header_valid`, `rtf_structure_complete`, `window_truncated`, `in_window_bytes`, `file_size`
- `group_count`, `max_group_depth` (nesting depth capped for reporting at 64)
- `distinct_control_word_count` (inventory capped at 256)
- Object declarations: `has_object_group`, `object_control_total` (`\object \objemb \objdata \objclass \objlink \objupdate`), `embedded_object_count` (one `\object` group = one embedded object)
- Fields: `has_field_group`, `field_control_total` (`\field \fldinst \fldrslt \fldedit`)
- Pictures: `has_pict_group`, `pict_control_total` (`\pict \picw \picg`)
- Binary declarations: `binary_declaration_total`, `binary_declared_bytes_total` (`\binN`)
- URL-like references in **live text only**: `url_reference_total` (`http(s)/ftp/mailto`) — never followed or resolved

### Risk-engine integration

Only the engine's two *pre-existing* rules consume RTF features; no weights changed:

- `num_embedded_files` = one per `\object` group → existing **Embedded Objects** rule (+3.0 each, capped 15.0)
- `network_indicators` = URL-like reference count → existing **Network Indicators** rule (+4.0 each, capped 20.0)

Measured in tests: 1 object → 3.0 low; 2 links → 8.0 low; both stay `inconclusive`. An object,
URL, field or binary declaration is never an automatic malicious verdict.

## Parser and resource limits

- Reads at most the shared 16 MiB `ANALYSIS_WINDOW` prefix; `window_truncated` records truth.
- Single linear left-to-right scan; group nesting tracked with a depth counter (no recursion into
  group content; pathological 2000-deep nesting scans linearly, asserted < 5 s).
- `\binN` payloads are skipped **without interpretation**: control words and URLs inside a binary
  region are not counted (dedicated test: `\bin12` payload containing `\objdata` + `http://evil.x`
  yields zero structural indicators).
- Distinct control-word inventory capped at 256 entries; groups/counts are integers only, so no
  document text is stored in the feature vector.
- No execution, no extraction to disk, no network access anywhere in the path.

## Tests executed and results

- `tests/unit/test_analyzers/test_rtf_analyzer.py` — **19 passed** (detection contract, indicators, binary-region safety, truncation/oversize, pathological nesting, risk proportions).
- `tests/integration/test_rtf_validation.py` — **9 passed** (end-to-end upload→analyze→detail/history; refusal paths with zero inference calls; spy shows exactly one withheld prediction per analysis; PE-named-`.rtf` routing regression).
- `tests/integration/test_supported_types_contract.py` + `tests/unit/test_analyzers/test_rtf_analyzer.py` — **48 passed**.
- Regression batch (legacy Office ×3 files, OOXML analyzer/detector ordering/valition, file detector, compatibility matrix) — **108 passed / 0 failed**.
- `tests/integration/test_dashboard_rendering.py` + OOXML analyzer tests — **50 passed** (upload page groups/footer statements).

Lint: `ruff check` clean on all touched files (after `--fix` for two import-order nits and one escape-sequence warning in test fixtures).

End-to-end verified: yes — through the application's real upload/validation/analysis path in the FastAPI integration suite (`/api/v1/analyze/upload` → completed analysis → risk breakdown → history → detail page). A dedicated CDP browser run was **not** executed this sprint; the browser-level acceptance for the shared harness was proven in the two previous sprints (OOXML, legacy Office).

## ML statement

No model was trained, re-trained, activated, promoted, or modified. No model artifact, registry
state, feature schema or candidate-activation setting was touched: `xgboost_v1.0.joblib`
(`a763c06f…cf706e7fc58c7ab8`) and `xgboost_v1.0.json` (`77ada6cbeb4d92f0…`) verified byte-identical
after the sprint. The compatibility matrix now *refuses* `rtf` explicitly (never silently
unsupported), and the inference spy proves `InferenceService.predict` is called once and refuses.

## Fixture provenance

All test fixtures are harmless locally generated byte strings: plain RTF documents with ordinary
formatting, handcrafted object/field/picture/`\bin` groups, synthetic mislabel/malformation inputs.
**No real-world RTF corpus (benign or malicious) was used**: detection accuracy, generalization and
malware effectiveness are NOT established. Documenting a fixture as "malicious-RTF-tested" would be
fabrication; none was.

## Limitations / unimplemented

- Deeper RTF semantics not implemented within budget: font/color table validation, destination
  groups (`\fonttbl`-list checking), encrypted/redundant-document detection, escaped-hex
  (`\'xx`) content decoding (deliberately — it is content, not structure), `objdata` payload
  interpretation (hex stream inspection would be a future bounded extension).
- URL detection covers scheme-prefixed references only; non-scheme external references are not
  counted (documented gap).
- Binary regions following `\binN` declarations with a truncated declared payload are skipped to
  end-of-window; the declared total is recorded honestly.
- No browser-level (CDP) acceptance run this sprint (see status note above); no real-corpus
  evaluation; macro-bearing RTF equivalents (embedded `\objdata` packages) are counted as objects
  but their payload content is never inspected.
- RTF is dependent on the same honest convention as legacy documents: structural indicators only,
  static heuristic analysis, inconclusive verdict forever unless a non-existent RTF model were
  ever trained and activated (which is out of scope and remains forbidden by standing rules).
