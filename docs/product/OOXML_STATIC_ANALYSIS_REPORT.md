# OOXML Static Analysis — Implementation Report

**Date:** 2026-10-18
**Base HEAD:** `b71f810` ("Reconcile upload-page supported file types with real backend capability")
**Decision:** `OOXML_STATIC_ANALYSIS_ENABLED`
**Bounded by:** no model training, no dataset acquisition, no candidate activation, no push, no Docker/CI/schema changes, no legacy-OLE/RTF/ODF/ELF work.

---

## 1. Implemented formats

`.docx`, `.docm`, `.xlsx`, `.xlsm`, `.pptx`, `.pptm` — all six Office Open XML packages are now accepted by the upload gate, structurally confirmed, and analysed through a new bounded static path.

Deliberately **still planned/unavailable**: `.doc`, `.xls`, `.ppt` (legacy OLE), `.rtf`, `.odt`, `.ods`, `.odp`, `.msi`, ELF.

## 2. Detection rules (`malguard/core/file_type_detector.py`)

Signature-first policy preserved exactly; OOXML rides the same pattern already proven for APK (commit `bd86732`):

1. `MZ`/`%PDF`/`PK`/`Rar!`/`7z`/gzip signatures decide families first, whatever any extension says — unchanged.
2. ZIP content proposed as an Office extension (`.docx` … `.pptm`) is only **OOXML when the package structure confirms it**: `[Content_Types].xml` **and** an Office family root (`word/`, `xl/`, `ppt/`) in the central directory. Verified cases:
   - generic ZIP renamed `.docx` → `archive` (never Office) — test `test_generic_zip_renamed_docx_is_not_office`
   - DOCX renamed `.zip` → `archive` (existing content policy) — test `test_office_content_under_zip_extension_stays_an_archive`
   - text named `.docx` → refused (`unknown`/422) — test `test_text_as_docx_is_refused`
   - empty `.docx` → refused ("empty upload") — test `test_empty_docx_is_refused`
   - malformed/truncated package named `.docx` → `archive`, analysed safely by the archive path — test `test_malformed_package_fails_safely_as_an_archive`
3. Subtype decision (analyzer-side, structure-first): canonical root part → family (`word`/`xl`/`ppt`); macro-free members label `docx/xlsx/pptx`, macro-enabled declarations or a `vbaProject`/`vbaData` part label `docm/xlsm/pptm`. When the package declaration is unreadable (e.g. encrypted) and no macro part is visible, the subtype is honestly recorded as `undetermined`, never guessed — test `test_unreadable_content_types_leaves_subtype_undetermined`.

## 3. Static-analysis architecture

```
analyze API → detector (family=ooxml) → analyzer_router
            → OOXMLAnalyzer (malguard/analyzers/ooxml/)
              ├─ package.py   : bounded OPC inspection (PackageSummary)
              ├─ features.py  : FeatureVector + analysis_mode = static_heuristic
              └─ (BaseAnalyzer.analyze) → risk_engine → explainer → result
executor._predict → InferenceService.check("ooxml") → refuses (universal contract)
```

Established contracts reused end-to-end; nothing new to learn for the caller. One analyzer class (`OOXMLAnalyzer`), one router entry, one `FileType` member (`ooxml`), one compatibility-matrix row marked **unsupported** for `ooxml`.

## 4. Security limits (all bounds, none global-limit raised)

| Limit | Value | Source |
|---|---|---|
| Analyzer max size | 50 MB | `security/limits.py` `PER_ANALYZER_MAX_SIZE["ooxml"]` |
| Member count | `settings.max_archive_entries` (10 000) | reused `ArchiveBudget`, tested at truncation |
| Total uncompressed bytes inspected | `settings.max_total_extracted_bytes` (512 MB) | reused, tested |
| Decompression ratio | `settings.max_decompression_ratio` (100) | reused |
| Time budget | `settings.archive_time_budget_seconds` (15 s) | reused, checked before every XML parse |
| Per-member read cap | 256 KiB | `ooxml/package.py ENTRY_READ_LIMIT` |
| Relationship parts parsed | 32 max | `MAX_RELATIONSHIP_PARTS_PARSED` |

Everything streams from the central directory; members are opened in-memory only and never written to disk (test `test_no_package_member_is_ever_extracted_to_disk`). Nothing is executed, rendered, converted or decrypted (zip decryption is explicitly never attempted).

## 5. XML safety

`.rels` parts (the only parts that need parsing) go through **`defusedxml.ElementTree`** — no entity expansion, no external entity resolution, no DTD fetch, on bytes already capped at 256 KiB. `[Content_Types].xml` is decide-by-text (no parse). Any malformed XML part is recorded as `xml_parse_warning_count` and the analysis **completes** — test `test_malformed_relationship_xml_is_a_recorded_warning` (a corrupt `.rels` → 1 warning, `status=completed`).

## 6. Indicators implemented

| Indicator | Measured how | Key |
|---|---|---|
| VBA macro project | member names (`vbaProject.*`, `vbaData.xml`), never read | `has_vba_project`, `macro_part_count`, `vba_part_names` |
| External relationships | parsed `.rels` `TargetMode="External"` count | `external_relationship_count`, `external_targets` (≤16 recorded) |
| Relationships total | parsed `.rels` `Relationship` elements | `relationship_count`, `relationships_parsed` |
| Embedded OLE objects | `embeddings/` / `oleobject` member names | `embedded_object_count` |
| ActiveX parts | `activeX` member names | `active_x_count` |
| Executable-like members inside package | member extension vs the archive scan's suspicious set | `executable_member_count` |
| Encrypted members | ZIP flag bit | `encrypted_member_count` |
| Unreadable structural members | empty reads on declared non-empty parts | `unreadable_member_count` |
| Unsafe package paths | reused `is_safe_archive_member_name` | `unsafe_path_count` |
| Malformed XML parts | defusedxml parse failures | `xml_parse_warning_count` |
| Package scale | entries/files/dirs/total bytes/max member ratio | several keys |
| Budget truncation | flags + reason | `limits_truncated`, `truncated_reason` |

Honesty rules enforced: macro present **≠ malicious** (the finding's description says exactly that), external targets **≠ malicious**, embedded object **≠ malicious**. No single indicator can produce a malicious outcome; the verdict model is unchanged (no ML → `inconclusive`).

## 7. Risk behaviour (one factor added to the engine, existing conventions)

Only **one** new factor was added to `risk/engine.py`, in the engine's own established pattern (fixed points, fixed severity, explanatory text):

- **Office Macro Project (VBA)** — +12.0, `medium`, description states the macro count observed *and* that macros are never executed/opened/analysed here and that presence is not a verdict.

Existing engine factors that genuinely map to OOXML observations are used **unchanged**: embedded OLE objects/ActiveX parts → `num_embedded_files` ("Embedded Objects", 3 pts each, cap 15); external relationship targets → `network_indicators` ("Network Indicators", 4 pts each, cap 20). Package entropy is deliberately **not** emitted — a ZIP container's byte entropy is the format, not a threat (test `test_analyzer_never_emits_a_model_shaped_vector`).

Verified example (`docm` with a VBA project, an embedded OLE object, an ActiveX part and 2 external relationships): **score 22.0 / level low** — `Network Indicators +4.0 (medium)`, `Embedded Objects +6.0 (medium)`, `Office Macro Project (VBA) +12.0 (medium)`; basis: *"static analysis indicators only; no model prediction was available"*. A clean `docx` measures **4.0/low** from one external relationship — none of which is fabricated significance.

## 8. ML status

- `analysis_mode = "static_heuristic"` on every analysis (feature key; detail-page refusal text shows *"The risk score shown here comes from the rule-based risk engine only"*).
- `InferenceService.check("ooxml")` → refused: *"model 'universal' (schema 1.0.0) was not trained on 'ooxml' files; supported file types: pe, apk, pdf"* — no feature vector is ever built for the model.
- `document_type_candidate v0.1.0` and `document_malware_candidate v0.1.0` remain **inactive** on disk (`is_active: false` asserted by test `test_document_candidates_remain_inactive_on_disk`); no code path references, loads or activates them.
- No Office model is claimed as trained or validated anywhere in the UI or docs.

## 9. UI changes

`upload.html` "Supported File Types": new group **Office documents (static analysis)** with exactly the six chips; they are removed from **Planned (not analysable yet)**, which shrinks to `.doc` `.xls` `.ppt` `.rtf` `.odt` `.ods` `.odp` `.msi` ELF. Footer note now states: static package analysis with macros/embedded objects/ActiveX **counted, never executed**, and *"ML classification is unavailable"* for Office Open XML. No other UI component touched; rendering tests derive their chip expectations from `UPLOAD_TYPE_GROUPS` and pass unchanged.

## 10. Test results

`tests/unit/test_analyzers/test_ooxml_analyzer.py` — **23 passed** — covers all 15 required matrix slots (identification ×3, macro families, generic-zip rename, misleading extension, empty, malformed ZIP, member-count and uncompressed-size truncation, macro/network-relationship/embedded indicators, malformed XML, static-only verdict + inactive candidates, UI claims) plus disk-safety and vector-shape guards.

`tests/integration/test_supported_types_contract.py` updated to the new truthful contract (OOXML chips accepted **and** structurally confirmed; legacy Office still refused): **54 passed** together with `test_dashboard_rendering.py`.

## 11. Existing-format regression

| Suite | Result |
|---|---|
| `tests/unit/test_analyzers` (all 10 files: detector, apk, archive, limits, pdf, pe, script, risk engine, router, ooxml) | **passed** |
| `test_file_type_validation.py` + `test_analyze_endpoint.py` + `test_all_analyzers_api.py` + `test_analysis_workflow.py` + `test_honest_verdicts.py` | **passed** (172 combined with the unit batch) |
| `test_ml_capability_readiness.py`, `test_result_detail_honesty.py`, `test_m6_explainability.py`, `test_history_api.py`, `test_upload_progress.py`, `test_win32_model_routing.py` | **passed** (186 combined) |

Full suite deliberately not run. Notably intact: PDF/APK/PE signature-first refusal cases, script/archive behaviour, unsupported-extension 422s, PE subtype routing refusals.

## 12. Limitations

- Static observations only; **no** malware-classification accuracy is established or claimed for Office formats.
- VBA *contents* are not parsed — presence/counting only (P-code/decompression analysis is its own task).
- `executable_member_count` is an observation without a risk factor; it feeds nothing until someone defines its severity.
- ZIP-level encrypted (WinZip-AES style) members are counted and not read; the subtype falls back to `undetermined` where the declaration is unreadable.
- No Office sample from the wild was used; every test above uses deterministic synthetic packages.

## 13. Recommended next task

1. Parse VBA project streams (`vbaProject.bin` — OLE container of module streams): module inventory, auto-run macro entrypoints (`AutoOpen`/`Document_Open`/`Workbook_Open`/`AutoExec`), suspicious API keywords as **additional static indicators** under the same finding discipline.
2. Design an honest "Office ML readiness" review (separate task): labeled data requirement, candidate gating — the existing inactive candidates stay untouched until then.
3. Legacy OLE (`doc/xls/ppt`) is the remaining *planned* Office family; RTF/ODF later.
