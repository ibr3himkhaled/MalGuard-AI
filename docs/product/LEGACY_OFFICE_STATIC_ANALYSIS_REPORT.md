# Legacy Office Static Analysis — Implementation Report

**Sprint:** Legacy Microsoft Office OLE/CFB static analysis (.doc / .xls / .ppt)
**Git baseline:** `7b5cacfe0ab68fe6806f734cfe0d5fe259c15c46` (`main`, ahead 1 of `origin/main`, not pushed)
**Date:** 2026-10-19
**Decision:** `LEGACY_OFFICE_STATIC_ANALYSIS_ENABLED`

---

## 1. What was enabled

Legacy Office documents carried in OLE Compound File Binary (CFB) containers
are now recognized, routed and analysed statically end-to-end:

| Format | Extension | Detection | Analysis |
| --- | --- | --- | --- |
| Legacy Word | `.doc` | CFB signature + `WordDocument` root stream | `legacy_office` static analyzer |
| Legacy Excel | `.xls` | CFB signature + `Workbook`/`Book` root stream | `legacy_office` static analyzer |
| Legacy PowerPoint | `.ppt` | CFB signature + `PowerPoint Document`/`Current User` root stream | `legacy_office` static analyzer |

The final analysis mode is `static_heuristic`. **No ML classification is
available** for this family: the universal model compatibility matrix refuses
`legacy_office` exactly as it refuses `ooxml` (`was not trained on
'legacy_office' files; supported file types: pe, apk, pdf`), the verdict stays
`inconclusive`, and no document candidate is active or invoked.

## 2. Signature and subtype-detection policy

Content decides; the extension is a hint that can never win.

1. **Container gate.** The CFB magic `D0 CF 11 E0 A1 B1 1A E1` at offset 0
   marks a compound file — nothing more. A CFB container alone is *not* a
   legacy Office document: other applications ship CFB containers (the
   genuine-`.msi` refusal relies on this).
2. **Subtype confirm (`_confirm_legacy_office`).** The file's own CFB
   directory is walked with the project's single bounded CFB parser and the
   subtype is decided from the root-level *directory entry names* only:
   - `WordDocument` → DOC
   - `Workbook` or `Book` → XLS
   - `PowerPoint Document` or `Current User` → PPT
3. **No guessing.** A valid CFB without any of these markers is refused
   (`unknown`) with an explicit reason, whatever its extension. Embedded
   objects' internal streams are invisible to the outer directory, so a DOC
   embedding a spreadsheet is a DOC, not an XLS.
4. **Conflicts are recorded, not resolved.** A directory carrying markers of
   more than one family yields `subtype = undetermined` with
   `subtype_conflict = true`; the analyzer lands in inconclusive rather than
   picking a winner.
5. **Malformed/truncated CFB** fails safely: the walk returns nothing, and
   the input is refused — the workflow never crashes and the server stays
   healthy.
6. **Empty input** is refused by the established empty-upload contract.

Non-CFB bytes named `.doc`/`.xls`/`.ppt` can never reach the legacy analyzer:
without the magic they are refused by the same excuse branch as today.

## 3. Bounded CFB inspection

`malguard/ml/document_features._ole_directory_streams` was generalised into
`_ole_directory_inventory` (streams **and** storages are collected) with a
thin wrapper preserving the former stream-only contract exactly — this is the
project's **single** bounded CFB walker; `document_features.py` behaviour is
unchanged (its 62 unit/integration statements still pass untouched). The
analyzer never reads stream bodies, only directory entry names.

Explicit limits:

- **Read window:** the shared `ANALYSIS_WINDOW` (16 MiB) — the same prefix the
  document-feature path uses; anything beyond it means
  `window_truncated = true` is recorded, never guessed around.
- **Directory entries:** the walker's existing per-sector guard bounds the
  directory chain to the window's sector count.
- **Per-analyzer upload ceiling:** `legacy_office` sits with the document
  formats at 50 MiB (`PER_ANALYZER_MAX_SIZE`); no global upload limit changed.
- **No execution:** no Office application, VBA engine, OLE/DDE activation,
  Windows automation API or external binary is ever invoked; nothing is
  rendered, decoded beyond names, or written out for later execution.

## 4. Static indicators

Measured observations in the feature vector (`legacy_subtype`,
`cfb_signature_valid`, `directory_readable`, `window_truncated`,
`directory_entry_count`, `stream_count`, `storage_count`,
`root_entry_present`, `has_word_document_stream`, `has_workbook_stream`,
`has_powerpoint_document_stream`, `has_current_user_stream`,
`subtype_conflict`, `subtype_evidence`):

- **VBA project presence** — named directory entries
  (`_VBA_PROJECT_CUR` / `_VBA_PROJECT` / `VBA`), counted by name:
  `has_vba_project`, `vba_name_count`.
- **Embedded objects** — `ObjectPool` storage, `Obj*`/`MBD*` child entries and
  the `Ole10Native` stream, counted by name: `has_object_pool`,
  `has_ole10native`, `embedded_object_count`.
- **Risk-engine mapping (exact existing conventions, no double counting):**
  `has_vba_project` feeds the single pre-existing
  *Office Macro Project (VBA)* factor (+12, medium, "not a verdict of
  malicious behaviour" explanation) and `num_embedded_files` feeds the
  pre-existing *Embedded Objects* factor (3.0 per object, capped 15). No
  entropy, no network-indicator or other keys are emitted for this family:
  absence of a measurement is recorded, not invented.

Every indicator is an observation of structure. VBA presence, embedded
objects, encrypted or unreadable parts, malformed-ness and the legacy format
itself are never presented as proof of malicious intent.

## 5. Analyzer integration

`malguard/analyzers/legacy_office/` (a `BaseAnalyzer`, sibling of the OOXML
analyzer): `package.py` (bounded inspection → `CfbSummary`),
`features.py` (feature layout, all values real), `analyzer.py`
(validate → `legacy_office`, extract features). One router entry
(`analyzer_router`), one limits entry, one compatibility row refusals
(`KNOWN_FILE_TYPES` + rationale), all mirroring the OOXML family.

The executor's existing flow applies: inference is attempted through the one
compatibility-checked path, refused for `legacy_office`, the refusal is
recorded in `ml_error`, and the verdict stays `inconclusive`.

## 6. UI reconciliation

- `.doc`, `.xls`, `.ppt` left the Planned list (`PLANNED_DOCUMENT_EXTENSIONS`
  keeps only `.rtf/.odt/.ods/.odp`).
- New upload-page group **"Legacy Office (static analysis)"** alongside the
  "Office documents (static analysis)" group.
- Footer states the actual capability: static-only, directory inspected by
  name, nothing executed, ML classification unavailable; Planned formats are
  still refused by the gate; `.msi` still only analysed with a PE header.

## 7. Test fixtures and provenance

- **Synthetic CFB builder** (`tests.conftest.build_legacy_office_cfb`): a
  deterministic minimal compound file (header + FAT + directory sectors with
  chained directory capacity), carrying only entry names. Clearly labelled
  synthetic — **not** claimed to be a real-world Office document and never
  executed by anything.
- **Real legacy Office files:** none available on this machine
  (`REAL_SAMPLE_NOT_AVAILABLE` for a real `.doc`/`.xls`/`.ppt` corpus); no
  internet sample search was performed, per sprint rules. DOC/XLS/PPT coverage
  therefore rests on the labelled synthetic fixtures for structure and the
  full live workflow; detection-rule shape was additionally cross-checked
  against real-produced files only insofar as the shared walker is the same
  code the deployed NapierOne-validated document path uses.

## 8. Focused test results

- `tests/unit/test_analyzers/test_legacy_office_analyzer.py` — **16 tests**
  (signature/subtype detection incl. no-guessing rules, MSI/PE/empty/
  truncated/non-CFB refusals; VBA observation, embedded measurement, exact
  factor contributions 12.0/6.0/18.0, walk-failure honesty, 16 MiB window
  bounding, conflict undetermined).
- `tests/integration/test_legacy_office_validation.py` — **11 tests** through
  the real TestClient workflow (end-to-end DOC/XLS/PPT, text masquerades
  refused 422, unknown CFB not guessed, truncated CFB safe with server
  healthy, single VBA factor + ML refusal text, embedded factor, detail-page
  honesty, history family, inactive-candidate non-invocation).
- Adjacent regression batches re-run: contract/detector/compatibility/
  sanitizer/inference batches (98 → 100 after updating the era tuple for
  `legacy_office`), OOXML validation + file-type validation + detail-honesty
  + both document-candidate suites — **188 distinct tests passing, 0
  failed** for the session; last consolidated re-run 64 passed.

## 9. Limitations

- No real legacy Office corpus: subtype-decision rules are validated on
  synthetic fixtures and the shared bounded walker, not on real `.doc`/`.xls`
  /`.ppt` files. A real-sample acceptance run remains the recommended
  follow-up once a trusted corpus exists.
- No stream *content* is parsed: VBA module inventory (`macro_part_count` in
  the existing factor description stays 0 for this family), summary
  information properties and Word/Excel FIB-level encrypted-flag detection
  are out of scope for this sprint.
- The flat directory inventory cannot attribute child entries to their parent
  storage; `embedded_object_count` counts `Obj*`/`MBD*` names wherever they
  appear (documented in code).
- Formats still planned: `.rtf`, `.odt`, `.ods`, `.odp`, `.msi` (except PE
  payloads), ELF.

## 10. Verification checklist

- No Office document was executed; no macro, embedded object or DDE command
  was activated; no external target was fetched. ✓ (static, name-level parsing only)
- Non-CFB files cannot reach the legacy analyzer (detector refuses).
- Subtype detection never relies on extension alone (content-confirmed).
- Inactive document candidates remain inactive and uninvoked (unit + integration
  assertions; `universal` refusal text recorded in `ml_error`).
- PDF/APK/PE behavior intact (regression batches, real-sample cases when present).
- Production model artifacts byte-identical:
  `xgboost_v1.0.joblib` sha256 `a763c06f3bc03798…cf706e7fc58c7ab8`,
  `xgboost_v1.0.json` `77ada6cbeb4d92f0…538a3a61f4780769`.
- No raw Office samples committed; report and evidence JSON consistent.
