# MalGuard P4 — DOCX/XLSX OOXML Coverage Audit & Graduation Release Decision

**Date:** 2026-11-17 · **Mission:** P4 (read-only audit) · **Defense deadline:** 2026-12-21
**Scope:** DOCX/XLSX (+ macro/template variants) Office format coverage verification and release decision. No production route, model, threshold, or schema was modified.

---

## 0. Executive summary

1. **DOCX/XLSX have no dedicated active ML model in this release.** Verified by design: the serving branch withholds Word/Excel OOXML packages from ML via the PresentationML package sniff, and no active model targets Word/Excel OOXML. Their production verdict is **inconclusive**, backed by measured static evidence.
2. **Static analysis for DOCX/XLSX is real, bounded, and tested** — a 28-key measured feature vector (package structure, content types, relationships, external links, macros, embedded OLE/ActiveX, unsafe paths, compression) feeding the risk engine's existing conventions — but **static analysis is not learned classification** and must not be presented as such at the defense.
3. **All Office ML routes verified intact and unchanged:** `.doc` → `word_candidate v0.3.0`, `.xls` → `excel_candidate v0.3.0`, `.ppt` → `ppt_candidate v0.1.0`, `.pptx`/`.pptm` → `pptx_candidate v0.6.0` (Full Enforcement). `office_shared_candidate v0.3.0` remains registered **inactive** (and targets `powerpoint_ooxml`, so it could not serve docx/xlsx even if activated).
4. **Release decision: option (a)** — docx/xlsx ship as *static-analysis-only, ML inconclusive*; activating the shared Office candidate (option b) is recorded as post-defense future work.
5. **Zero production-code changes.** P4 touched only `docs/reports/*.md` and `experiments/p4_docx_xlsx_audit/*`. All nine production artifact SHA-256 digests re-verified after every edit: **byte-identical** (§11).
6. **Verification performed:** 234 focused Office tests pass (172 + 62), PowerPoint serving 7/7, fallback `LEGACY_PATHS_OK`, plus a live static probe of 6 OOXML subtypes and 3 template extensions through the real detector/analyzer/compatibility stages (synthetic fixtures; nothing executed).
7. **Defects found (all documented, none release-blocking):** two stale code docstrings, the missing M10 structural-validator modules for `ooxml`/`legacy_office` (graceful `NOT_CHECKED` degradation), four stale claims in the graduation report (three Office + one adjacent ELF claim — all corrected in P4), and template extensions unsupported-by-design (safe fail-closed).

### Verification legend (used throughout)

- **[V]** — verified directly in this mission (source read, live static probe, test run, or sidecar read).
- **[R]** — recorded evidence from prior missions (P1–P3 reports and suite runs), not re-executed here.
- **[N]** — not independently verified; labelled explicitly wherever relied upon.

---

## 1. Office format coverage matrix

Identification, static analysis, ML eligibility, active inference, and fallback are deliberately separated. "Static ✓" means a dedicated per-family static analyzer runs; "ML" means a dedicated active model scores the file.

| Format | Identification | Static analysis | Active ML model (target) | Inactive candidates | ML outcome | Fallback behaviour |
|---|---|---|---|---|---|---|
| `.doc` | ✓ CFB signature + directory-stream confirmation (`_confirm_legacy_office`) | ✓ `LegacyOfficeAnalyzer` (CFB streams) | ✓ `word_candidate v0.3.0` (`legacy_word`), `.doc`-strict gate | — | predicted | withheld/unavailable degrade, never raise [V] |
| `.docx` | ✓ ZIP signature + package confirmation (`_confirm_ooxml`) | ✓ `OOXMLAnalyzer` (28-key vector) | **none** (sniff withholds) | `office_shared v0.3.0` (inactive, wrong target); `ooxml_candidate v0.1.0` (never trained) | **inconclusive** | fail-honest static evidence [V] |
| `.docm` | ✓ same as docx | ✓ same + macro evidence | **none** (sniff withholds) | same as docx | **inconclusive** | fail-honest [V] |
| `.dotx` / `.dotm` | → `FileType.ARCHIVE` (ZIP magic, outside OOXML extension set) | ✓ generic `ArchiveAnalyzer` only | none | — | not offered (no Office ML) | safe fail-closed [V probe] |
| `.xls` | ✓ CFB confirmation | ✓ `LegacyOfficeAnalyzer` | ✓ `excel_candidate v0.3.0` (`legacy_office`), `.xls`-only gate | — | predicted | withheld/unavailable degrade [V] |
| `.xlsx` | ✓ ZIP confirmation | ✓ `OOXMLAnalyzer` | **none** (sniff withholds) | same as docx | **inconclusive** | fail-honest [V] |
| `.xlsm` | ✓ same as xlsx | ✓ same + macro evidence | **none** (sniff withholds) | same as docx | **inconclusive** | fail-honest [V] |
| `.xltx` / `.xltm` | → `FileType.ARCHIVE` (same as templates) | ✓ generic archive static only | none | — | not offered | safe fail-closed [V probe] |
| `.ppt` | ✓ CFB confirmation | ✓ `LegacyOfficeAnalyzer` | ✓ `ppt_candidate v0.1.0` (`legacy_powerpoint`), `.ppt`-family gate | — | predicted | withheld/unavailable degrade [V] |
| `.pptx` | ✓ ZIP confirmation | ✓ `OOXMLAnalyzer` | ✓ `pptx_candidate v0.6.0` (`powerpoint_ooxml`), PresentationML sniff | `office_shared v0.3.0` (inactive) | predicted (Full Enforcement) | withheld/unavailable degrade [V] |
| `.pptm` | ✓ same as pptx | ✓ same + macro evidence | ✓ `pptx_candidate v0.6.0` (macro-enabled content type still declares PresentationML) | same | predicted | withheld/unavailable degrade [V] |
| `.dot` (OLE template) | → `FileType.UNKNOWN` (OLE magic, not a confirmed legacy doc) | — | none | — | not offered | safe fail-closed [V probe] |

**Security-relevant structures inspected (per family):**

- **OOXML (`docx/docm/xlsx/xlsm/pptx/pptm`) [V]** — bounded ZIP central-directory walk under `ArchiveBudget`; `[Content_Types].xml` (capped read); `.rels` parts parsed with defusedxml (≤32 parts); family/subtype decided from package structure (root part + content-type override → `docx/docm/xlsx/xlsm/pptx/pptm`, else `undetermined`); VBA macro parts by name (`vbaProject.bin`/`.xml`, `vbaData.xml`) counted, never opened; embedded OLE and ActiveX counts; executable/encrypted/unreadable member counts; unsafe path count; compression ratios; truncation flags. Package byte-entropy is deliberately **not** emitted (compression makes it meaningless).
- **Legacy OLE (`doc/xls/ppt`) [V]** — CFB directory walk (storages/streams, directory-entry count); subtype streams (`WordDocument`, `Workbook`/`Book`, `PowerPoint Document`, `Current User`); `_vba_project` markers; embedded-object counts; 88-key `document_malware` schema (`21ea8c11811f05a1`) shared by the legacy Word/Excel models.
- **Templates (`dotx/dotm/xltx/xltm`) [V]** — generic archive inventory only (no Office subtype recognition, no Office ML).

---

## 2. DOCX static-analysis capability inventory

All capabilities live in the family-agnostic OOXML analyzer (`malguard/analyzers/ooxml/{package,features,analyzer}.py`); classification is per capability, not per format.

| # | Capability | Classification | Evidence |
|---|---|---|---|
| 1 | OOXML ZIP/package structure validation (bounded OPC walk) | **Implemented and tested** | `inspect_package` under `ArchiveBudget`; `test_ooxml_analyzer` suite incl. size-limit truncation; P4 probe all 6 subtypes [V] |
| 2 | Content-type inspection | **Implemented and tested** | `[Content_Types].xml` capped read; subtype from override; unreadable declaration → `undetermined`, never guessed (unit-asserted) [V] |
| 3 | Relationship inspection | **Implemented and tested** | defusedxml `.rels`, ≤32 parts; `relationship_count`, `relationships_parsed`, `xml_parse_warning_count` [V] |
| 4 | External relationship detection | **Implemented and tested** | `external_relationship_count` (unit-asserted == 2 with external targets); mapped to `network_indicators` [V] |
| 5 | Embedded object detection | **Implemented and tested** | `embedded_object_count`/`active_x_count`/`num_embedded_files` (unit-asserted: 1 embedded + 1 ActiveX → 2); counted, never opened [V] |
| 6 | Macro-related indicators | **Implemented and tested** | `has_vba_project`/`macro_part_count` (unit-asserted for docm/xlsm/pptm; probe agrees); finding text asserts "never executed" [V] |
| 7 | Suspicious-structure indicators (unsafe paths, executable members, encrypted members, compression ratios) | **Implemented; insufficiently tested at OOXML level** | Keys are computed and emitted [V source]; direct unit assertions for this machinery exist only in the archive (`unsafe_path_count`) and ODF (`encrypted_member_count`) suites; `executable_member_count` has no direct assertion located. Labelled honestly: implemented in code, not independently re-asserted for OOXML inputs |
| 8 | Dangerous embedded-content indicators | **Implemented (coarse by design) and tested** | Counts and extension-based suspicion only; embedded content is never parsed or executed — this is a deliberate boundary, not a gap [V] |
| 9 | Corrupt / encrypted / malformed / unsupported handling | **Implemented and tested** | Fail-honest degradation (never raises); unreadable content types → `undetermined`; `package_readable`/`unreadable_member_count` kept honest; suite green [V] |
| 10 | Risk scoring & explainability | **Partial** | Exact-mapping keys feed the risk engine (`num_embedded_files`, `network_indicators`) [V]; explainability = measured static evidence (`analysis_mode=static_heuristic`), **not** model attribution — there is no ML probability for docx/xlsx [V] |
| 11 | Safe fallback behaviour | **Implemented and tested** | `withheld`/`unavailable` outcomes with recorded reasons; serving/fallback verified (§7) [V] |
| 12 | Dedicated active ML model for DOCX | **Not implemented in this release (verified design)** | No active `word`-OOXML target; `ooxml_candidate v0.1.0` never trained (`TRAINING_BLOCKED_INSUFFICIENT_DATA`); `office_shared v0.3.0` inactive + wrong target [V] |

**Separate stage note:** the worker's M10 structural-validation stage reports `NOT_CHECKED (m10_uncovered)` for `ooxml` — the referenced module `malguard.validation.ooxml` does not exist (§8, item 3). This is a distinct pipeline stage from capability #1 above, which **is** implemented at the analyzer level.

---

## 3. XLSX static-analysis capability inventory

The OOXML analyzer is family-agnostic: inspection machinery is identical for `word/` and `xl/` packages; only identification differs (`xl/workbook.xml` root part + SpreadsheetML content types → `xlsx`/`xlsm`) [V `package.py::_decide_family`]. The XLSX inventory therefore matches §2 row-for-row, with these XLSX-specific verifications:

| # | Capability (XLSX view) | Classification | XLSX-specific evidence |
|---|---|---|---|
| 1–6, 8–11 | As §2 (same analyzer) | same | Probe: `sample.xlsx` → subtype `xlsx`, family `xl`, sniff `False`; `sample.xlsm` → subtype `xlsm`, `macro_parts 1`, `has_vba_project true` [V] |
| 7 | Suspicious-structure indicators | **Implemented; insufficiently tested at OOXML level** | Same labelling as §2 row 7 — no XLSX-specific direct unit assertion located |
| 12 | Dedicated active ML for XLSX | **Not implemented in this release (verified design)** | No active `xl`-OOXML target; same candidate evidence as §2 row 12 [V] |

Both inventories carry the same bottom line: **identification ✓, static analysis ✓ (tested), ML ✗ (by design), verdict inconclusive, safe fallback ✓.**

---

## 4. Macro-enabled OOXML handling

- **Detection [V]:** macro state is recognised structurally for every family — member names matching `vba`+`project` (`vbaProject.bin`/`.xml`) or `vbadata` (`vbaData.xml`) set `has_vba_project`, `macro_part_count`, and the part-name list. Units assert this for docm/xlsm/pptm; the P4 probe confirms live.
- **Macros are never opened, decompiled, or executed [V]** — enforced at the package-walk level and asserted by `test_macro_indicator_measured_without_execution` (finding description contains "never executed").
- **ML treatment differs by family [V]:**
  - `.docm`/`.xlsm` — macro evidence is surfaced statically; ML is withheld by the sniff (macro-enabled Word/Excel packages are still not PresentationML) → inconclusive.
  - `.pptm` — macro-enabled content types still declare PresentationML, so pptm **is** scored by `pptx_candidate v0.6.0`, whose 62-key PPTX schema includes dedicated macro features (`pptx_vba_project_present`, `pptx_vba_bin_count`, `pptx_macro_enabled_content_type`) [V `powerpoint_features.py`]. `test_office_shared` exercises benign-pptm-below-threshold and malicious-pptx-high behaviour [V suite green].
- **Honest caveat [R/N]:** the readiness audit records a known benign-pptm caveat for the inactive shared candidate, and the pptx v0.6.0 activation reason itself states "validated in shadow with independent benign 0/17 FP and documented statistical limitations" [V sidecar]. A 300-file independent benign macro corpus for a tighter FPR bound remains deferred (readiness audit §3) [R].

---

## 5. Legacy vs OOXML routing distinctions

End-to-end path trace for an Office upload (all code-cited, read-only):

1. **Input** → `malguard/core/file_type_detector.py`: magic-first. ZIP magic + extension in `OOXML_EXTENSIONS` → `_confirm_ooxml` (package structure must confirm); OLE magic + extension in `LEGACY_OFFICE_EXTENSIONS` → `_confirm_legacy_office` (CFB directory streams must confirm). Extension alone proves nothing by design [V].
2. **Analyzer routing** → `malguard/core/analyzer_router.py`: `ooxml` → `OOXMLAnalyzer`, `legacy_office` → `LegacyOfficeAnalyzer` [V].
3. **Worker stage** → M10 structural validation: `_FORMAT_VALIDATORS` maps `ooxml`/`legacy_office` to modules that do not exist → graceful `NOT_CHECKED (m10_uncovered)` [V §8].
4. **ML dispatch** → `executor._predict` (line ~669): `legacy_office` → `_predict_legacy_office`; `ooxml` → `_predict_pptx_ooxml` [V].
5. **Serving gates** [V]:
   - `_predict_legacy_office` re-dispatches strictly by extension: `.doc` → `_predict_legacy_word` (which re-checks `.doc` and withholds anything else), `.xls` → `_score_legacy_document(..., "legacy_office")`, `.ppt`-family (`_LEGACY_PPT_SUFFIXES`) → `_predict_legacy_ppt`. Anything else is withheld with an explicit reason ("outside the legacy Office models' validated populations").
   - `_predict_pptx_ooxml` sniffs the package (`_is_presentationml_package`, line ~96): only packages whose `[Content_Types].xml` or parts declare PresentationML are scored; **Word and Excel OOXML packages are withheld before any vector is built**.
   - Compatibility gates: `check("legacy_office", legacy_word|legacy_office)` and `check("ooxml", "powerpoint_ooxml")`; the matrix (`malguard/ml/compatibility.py`) declares exactly these contracts. The P4 probe confirmed the `ooxml → powerpoint_ooxml` pairing is allowed at matrix level for all six subtypes — the sniff, not the matrix, is what protects docx/xlsx [V].
6. **Verdicts:** legacy + pptx/pptm → ML verdict (frozen sidecar thresholds, applied unchanged); docx/docm/xlsx/xlsm → inconclusive + static evidence.

**Routing regression evidence [V]:** DOCX/XLSX cannot reach legacy models (double extension gates + matrix), DOCM/XLSM are never treated as legacy binaries (detector requires CFB for that), pptx/pptm keep the PowerPoint OOXML route, and the legacy routes are intact — proven by `test_powerpoint_serving` (7/7), `verify_fallback` (`LEGACY_PATHS_OK`), the routing/compatibility suites, and the live probe.

---

## 6. Active and inactive model status

Read from production sidecars this mission [V]; hashes re-verified after all edits (§11):

| Model | Target analyzer | Active | Report-only | Artifact SHA-256 (prefix) | Serving gate |
|---|---|---|---|---|---|
| `win32_candidate v0.3.0` | `pe` (subtype `win32`) | ✓ | — | `2b7faaf7e906d0d9…` | subtype-gated [R P1] |
| `win64_candidate v0.3.0` | `pe` (subtype `win64`) | ✓ | — | `8d9e49f03a5e3c8c…` | subtype-gated [R P1] |
| `dotnet_candidate v0.1.0` | `pe` (subtype `dotnet`) | ✓ | — | `6c1f6f39b9a4888a…` | subtype-gated [R P1] |
| `word_candidate v0.3.0` | `legacy_word` | ✓ | — | `d647b96123f79ce5…` | `.doc` only [V] |
| `excel_candidate v0.3.0` | `legacy_office` | ✓ | — | `a60df075a063f15c…` | `.xls` only [V] |
| `ppt_candidate v0.1.0` | `legacy_powerpoint` | ✓ | False | `ae03033be8b9ad99…` | `.ppt` family [V] |
| `pptx_candidate v0.6.0` | `powerpoint_ooxml` | ✓ | False | `9fd6055a7bf3198f…` | PresentationML sniff [V] |
| `office_shared_candidate v0.3.0` | `powerpoint_ooxml` | **False** | True | `1f08a3756f0d0b46…` | — (unselectable while inactive) |
| `powershell_candidate v0.1.0` | `script` | ✓ | — | `c362608873cf754d…` | PowerShell-eligible [R P3] |
| `elf_candidate v0.2.0` | `elf` | ✓ | — | (recorded in before/after JSONs as context) | ELF uploads [V] |
| `ember_elf_candidate v0.1.0` | `elf` | **False** | — | — | — (experimental, inactive) [V] |

**Schema facts [V]:** legacy Word/Excel both consume the 88-key `document_malware` schema (`21ea8c11811f05a1`); `.ppt` uses PPT schema `0.1.0` / `d0d9715316cf790d` (45 keys); `.pptx/.pptm` uses PPTX schema `88111e69cad47b76` (62 keys, sidecar `n_features: 62`); the OOXML static vector has 28 keys (`OOXML_FEATURE_KEYS`). `pptx_candidate v0.6.0` was activated 2026-11-17 (`full_enforcement`, from `shadow_report_only`, threshold unchanged) with reason "graduation release delivery decision (2026-12-21); validated in shadow with independent benign 0/17 FP and documented statistical limitations" [V sidecar].

**Why no route can select `office_shared_candidate v0.3.0` [V]:** (a) it is inactive and `get_active_for_analyzer` resolves active models only; (b) its target analyzer is `powerpoint_ooxml`, so even activation would serve pptx/pptm — never docx/xlsx; (c) `test_office_shared` asserts registered-inactive status and that specialists are untouched. Metrics on record (test MCC 0.9746 / recall 0.9781 / FPR 0.00525) are evaluation facts, not production behaviour [V sidecar].

**Other Office-adjacent candidates [V]:** `ooxml_candidate v0.1.0` (87-feature schema, exp-014) was **never trained** — readiness gate `TRAINING_BLOCKED_INSUFFICIENT_DATA` ("Critical gaps in all 6 target formats. No source for docm, xlsm, pptm…"). The NapierOne-trained document-*type* candidate (9-class type identification) is not part of the production serving matrix (`MODEL_COMPATIBILITY` targets) and is not a malware-scoring route.

---

## 7. Test evidence

| Verification | Result | Source |
|---|---|---|
| Office ML suites (office shared, powerpoint serving, document malware/type candidates, dataset expansion, compatibility matrix, routing validation, capability routing) | **172 passed** (70.59 s) [V] | `focused_test_evidence.json` run 1 |
| Detector/analyzer suites (file-type detector, legacy office analyzer, ooxml analyzer, ooxml detector ordering) | **62 passed** (13.43 s) [V] | run 2 |
| PowerPoint serving verification | **7/7 passed** [V] | `experiments/powerpoint_model/verify_serving.py` |
| Legacy fallback verification | **LEGACY_PATHS_OK** [V] | `experiments/powerpoint_model/verify_fallback.py` |
| Live routing probe (6 OOXML subtypes + 3 template extensions through real detector/analyzer/sniff/compat stages; synthetic ZIP/OLE fixtures, static bytes only) | all routed as documented in §1 [V] | `probe_results.json`, `probe_office_routing.py` |
| Full `tests/unit/test_ml` suite | **1732 passed / 0 failed / 74 skipped / 1 xfailed** [R — P3, 2026-11-17] | P3 report §P3 |

No implementation or test code changed in P4 (documentation + evidence only), so the full suite was **not** re-run per mission §10; the P3-verified baseline remains the authoritative full-suite result. Probe fixture packages were constructed with `zipfile` and template stubs from raw magic bytes; **no Office file, macro, embedded object, or external content was executed** [V].

Probe highlights [V `probe_results.json`]: all six subtypes → `ooxml` with correct structural subtype/family; `macro_parts 1` + `has_vba_project true` exactly for docm/xlsm/pptm; PresentationML sniff `True` only for pptx/pptm; `ooxml → powerpoint_ooxml` compat check `allowed` at matrix level for all six (docx/xlsx protection is the sniff); `template.dotm`/`template.dotx` → `archive`; `legacy_template.dot` → `unknown`.

---

## 8. Known limitations

1. **No learned classification for DOCX/XLSX in this release [V — verified design].** Static analysis measures structure; it does not provide the generalisation of a trained classifier. This must be stated verbatim at the defense.
2. **Static analysis ≠ behavioural detection [V].** Macros, OLE objects, ActiveX parts and external targets are counted, never opened — no payload inspection, no dynamic analysis (project-wide out of scope).
3. **M10 structural-validator stage not implemented for `ooxml`/`legacy_office` [V].** `malguard/validation/` contains only `apk/extraction/gate_policy/pdf/pe/result`; the worker's validator map references eight absent modules (incl. `ooxml`, `legacy_office`). Impact: structural-validation evidence for Office uploads reads `NOT_CHECKED (m10_uncovered)` — honest, graceful, but a capability gap for the release story. Analyzer-level package inspection (§2 row 1) is unaffected.
4. **Two stale code docstrings [V — documented, deliberately not edited to keep production code byte-identical]:**
   - `executor.py` `_predict_legacy_office` (lines ~944–947) still says "``.ppt`` is withheld (static analysis only)" while the body routes the `.ppt` family to `_predict_legacy_ppt` (lines ~958–959). Comment-only defect; queued for P5.
   - `ooxml/analyzer.py` class docstring says "the compatibility matrix refuses the type" — written before the `ooxml → powerpoint_ooxml` edge existed; the matrix now allows that pairing (probe-verified) and the sniff does the withholding. Comment-only; queued for P5.
5. **Template extensions unsupported by design for Office analysis [V probe].** `.dotx/.dotm/.xltx/.xltm` are outside both Office extension sets → ZIP-magic ones land in generic `ARCHIVE` static analysis; OLE-magic `.dot` → `UNKNOWN`. Safe fail-closed; no Office subtype recognition or Office ML. Adding support is a post-defense product decision, not a P4 fix.
6. **pptm statistical caveats [V sidecar / R audit].** pptx v0.6.0's own activation record discloses "documented statistical limitations" (independent benign FP check: 0/17); the 300-file benign macro corpus for a tighter FPR bound is deferred.
7. **Items not independently verified [N — labelled]:** composition of the NapierOne corpus (cited from `document_schema.py` comments); external dataset availability claims inside exp-014's readiness JSON (read directly [V], but their external-world assertions — e.g. "MalwareBazaar requires API key" — were not re-verified); the exp-014 evaluation JSONs beyond `candidate_readiness.json` were located but not exhaustively re-read.

---

## 9. Final graduation release decision

**Decision (a) — adopted.** DOCX/XLSX ship as **static-analysis-only (ML inconclusive)**; the shared Office candidate stays inactive; no new ML route is introduced for the December 21, 2026 defense.

| Format family | Release strategy | Verified status |
|---|---|---|
| Legacy Word `.doc` | Existing ML + static analysis | ✓ `word_candidate v0.3.0` active, `.doc`-strict [V] |
| OOXML Word `.docx` | **Static analysis only** | ✓ identified + 28-key static vector; ML withheld; inconclusive [V] |
| Macro Word OOXML `.docm` | **Static analysis only** (+ macro indicators) | ✓ macro evidence measured; ML withheld [V] |
| Legacy Excel `.xls` | Existing ML + static analysis | ✓ `excel_candidate v0.3.0` active, `.xls`-only [V] |
| OOXML Excel `.xlsx` | **Static analysis only** | ✓ same as docx [V] |
| Macro Excel OOXML `.xlsm` | **Static analysis only** (+ macro indicators) | ✓ same as docm [V] |
| Legacy PowerPoint `.ppt` | Existing ML + static analysis | ✓ `ppt_candidate v0.1.0` active [V] |
| PowerPoint OOXML `.pptx/.pptm` | Existing ML + static analysis (Full Enforcement) | ✓ `pptx_candidate v0.6.0` active incl. macro features [V] |
| Templates `.dot/.dotx/.dotm/.xltx/.xltm` | Generic static archive analysis / unrecognised (safe) | ✓ documented unsupported-by-design [V] |

**Defense framing (do / don't):**
- **Do** claim: format-accurate identification with magic+structure confirmation; bounded, tested static inspection of DOCX/XLSX packages (relationships, external links, macros, embedded objects, unsafe paths) feeding the risk engine; four active, validated Office ML routes for the legacy binaries and PowerPoint OOXML; honest `inconclusive` verdicts where no model is validated.
- **Don't** claim: ML-based DOCX/XLSX malware detection; macro execution or behavioural analysis; the shared candidate as a production capability (it is registered, evaluated, and inactive by decision).

---

## 10. Future-work recommendations

1. **Post-defense (option b):** re-evaluate `office_shared_candidate v0.3.0` on a benign docx/xlsx holdout and, if it holds the bar, activate in shadow — a separate, evidence-backed decision.
2. **Data collection for Word/Excel OOXML ML:** source docm/xlsm/pptm corpora and malicious docx/xlsx samples (exp-014's named gaps) to unblock `ooxml_candidate v0.1.0` training.
3. **M10 validators:** implement `malguard.validation.ooxml` and `malguard.validation.legacy_office` (and the six other mapped-but-absent modules) so Office uploads get real structural-validation evidence instead of `NOT_CHECKED`.
4. **Comment-only fixes (P5):** the two stale docstrings (§8 item 4).
5. **Template policy:** decide whether template extensions should be recognised as Office packages (analyzer routing) or remain generic-archive — document whichever is chosen.
6. **pptm robustness:** the 300-file independent benign macro corpus for a tighter FPR bound (readiness audit §3).
7. **P5 release engineering (remaining mission):** end-to-end demo pipeline, final route table in the graduation report, artifact-checksum freeze, final full-suite run.

---

## 11. Production-preservation statement

- **Files changed in P4:** `docs/reports/MALGUARD_FINAL_GRADUATION_REPORT.md` (§Abstract clause; §1.4 route split + ELF correction; §4 model-layer example; §5.3.2 verified split-route statement — four stale claims corrected), `docs/reports/MALGUARD_REMAINING_ROUTE_READINESS_AUDIT.md` (status line, three route-inventory rows, P4 → RESOLVED with decision (a), deferred-list refresh), this report, and `experiments/p4_docx_xlsx_audit/` (probe script + fixtures, `probe_results.json`, `artifact_hashes_before.json`, `record_after_state.py`, `artifact_hashes_after.json`, `focused_test_evidence.json`). The graduation report was hand-edited in place — no report-builder script exists in this repository (verified), so its template and formatting were preserved manually.
- **Files NOT changed:** everything under `malguard/`, `tests/`, `models/` — zero production-code, test, model, route, threshold, schema, or activation changes. No Git commits, pushes, or destructive operations. No historical datasets, artifacts, reports, or evidence deleted.
- **Checksum proof:** all nine production artifacts re-hashed after every edit — **byte-identical** to the before-state (`artifact_hashes_after.json`, `all_match: true`): win32 `2b7faaf7…`, win64 `8d9e49f0…`, dotnet `6c1f6f39…`, ppt `ae03033b…`, pptx `9fd6055a…`, office_shared `1f08a375…`, word `d647b961…`, excel `a60df075…`, powershell `c3626088…` [V].

---

## 12. P4 completeness assessment

| Completion criterion | Status |
|---|---|
| 1. DOCX/XLSX production behaviour verified | ✓ live probe + serving gates + tests [V] |
| 2. Static-analysis coverage documented accurately | ✓ §2/§3 with 5-way classifications and honest labelling |
| 3. Legacy vs OOXML routes distinguished | ✓ §5 code-cited trace |
| 4. Macro-enabled OOXML not misrepresented | ✓ §4 (docm/xlsm static-only; pptm scored with macro features) |
| 5. Shared Office candidate remains inactive | ✓ sidecar + tests + wrong-target proof [V] |
| 6. Existing Office ML routes unchanged | ✓ hashes byte-identical; serving/fallback verified [V] |
| 7. No unrelated model or route modified | ✓ zero production-code changes [V] |
| 8. Tests and verification recorded | ✓ 234 focused + serving + fallback + probe persisted [V] |
| 9. Main documentation reflects verified release state | ✓ graduation report corrected (4 claims), audit updated |
| 10. Route-readiness audit updated | ✓ P4 RESOLVED, decision (a), inventory refreshed |

**P4 is complete.** The one deliberate non-action: production docstrings were documented rather than edited, to keep the audit strictly read-only for code (queued for P5). Next: **P5 — release engineering.**
