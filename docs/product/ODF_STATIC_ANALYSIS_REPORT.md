# OpenDocument (ODF) Static Analysis — Validation Report

**Sprint:** OpenDocument static analysis support (ODT / ODS / ODP)
**Date:** 2026-10-19
**Decision:** `ODF_STATIC_ANALYSIS_IMPLEMENTED` (content-first detection → bounded in-memory package analysis → risk/UI/workflow integration; validated through the FastAPI integration tests)
**Base commit:** `dca7e13` — this sprint's single local commit carries the message "feat(odf): content-first OpenDocument detection and bounded static analysis (ODF_STATIC_ANALYSIS_IMPLEMENTED)" and is recorded in `experiments/odf_static_analysis.json`; not pushed.

## Status

OpenDocument Text (`.odt`), Spreadsheet (`.ods`) and Presentation (`.odp`) packages are now
analysable through the real application workflow as one static-only family (`odf`). Recognition is
content-first: a ZIP package whose own `mimetype` entry declares
`application/vnd.oasis.opendocument.*` (or, without that entry, whose `content.xml` carries the ODF
namespace together with a `META-INF/manifest.xml` member) is accepted; everything else stays an
archive or a refusal, exactly as for OOXML. The analyzer is a bounded in-memory package walk with
`defusedxml` parsing. Scripts, Basic libraries, event listeners, embedded objects, pictures and
external references are **counted — never executed, extracted, rendered or fetched**. ML
classification is unavailable for ODF and stays unavailable: no ODF model exists, none is trained,
registered, or activated, and inference is withheld honestly (verdict `inconclusive`).

## Formats implemented

- `.odt` — OpenDocument Text (mimetype base `text`)
- `.ods` — OpenDocument Spreadsheet (mimetype base `spreadsheet`)
- `.odp` — OpenDocument Presentation (mimetype base `presentation`)
- One analyzer family `odf`; the subtype is whatever the package's own mimetype declares
  (graphics/formula packages are also accepted and labelled by their declared base). A package
  without a readable ODF mimetype is accepted only via content proof and records
  `odf_subtype="undetermined"` — never a guess.

## Important files changed and purpose

| File | Purpose |
| --- | --- |
| `malguard/common/constants.py` | `FileType.ODF`, `ODF_EXTENSIONS = {".odt", ".ods", ".odp"}`, added to `ALL_EXTENSIONS`. |
| `malguard/core/file_type_detector.py` | `_confirm_odf` (mimetype-value decides; content-proof fallback for missing/malformed mimetype; non-ODF declaration and non-ODF ZIP stay archives); confirm hook in `detect`/`detect_from_bytes`; ODF-specific refusal reason; ODF MIME map. |
| `malguard/analyzers/odf/` | New analyzer package: `package.py` (`OdfSummary`, `inspect_odf_package`), `features.py` (`ODF_FEATURE_KEYS`, `extract_odf_features`), `analyzer.py` (`ODFAnalyzer`), `__init__.py`. |
| `malguard/core/analyzer_router.py` | Routes `FileType.ODF` → `ODFAnalyzer`. |
| `malguard/security/limits.py` | `"odf": 50 MiB` per-analyzer limit — same ceiling as the document formats; no global limit changed. |
| `malguard/ml/compatibility.py` | `KNOWN_FILE_TYPES` includes `odf`; rationale text: ODF is analysed statically only. |
| `malguard/dashboard/routes.py` | New upload group **"OpenDocument (static analysis)"**; `PLANNED_DOCUMENT_EXTENSIONS` is now empty (every Office naming has landed); comments updated. |
| `malguard/dashboard/templates/upload.html` | Supported-types footer: ODF static-only description; Planned list now names only ELF and `.msi`. |
| `tests/conftest.py` | `build_odf_package(...)` synthetic package builder + ODF namespace marker constant. |
| `tests/unit/test_analyzers/test_odf_analyzer.py` | 28 focused unit tests (detection contract, indicators, bounded inspection, risk proportions). |
| `tests/integration/test_odf_validation.py` | 10 end-to-end tests incl. the `InferenceService.predict` spy. |
| `tests/integration/test_supported_types_contract.py` | Contract updated: ODF group/payload; planned-empty assertion + "ODF no longer planned, genuinely supported" assertions. |
| `tests/unit/test_ml/test_compatibility_matrix.py` | `odf` added to the refused list (regression contract). |

## Content-detection and subtype-validation rules

`_confirm_odf(source)` runs only when the magic is a ZIP container and the extension is an ODF
extension (mirroring the APK/OOXML confirm chain):

1. **The `mimetype` member's value decides.** A stored value starting with
   `application/vnd.oasis.opendocument.` accepts the package as `odf`; the subtype is the base
   after the prefix (`text`, `spreadsheet`, `presentation`, `graphics`, `formula`).
2. **A non-ODF mimetype declares the package not-ODF** — it stays an archive (the package's own
   declaration wins; the extension never remaps it).
3. **Missing or unreadable (e.g. encrypted) mimetype**: accepted only when `content.xml` exists
   and its 4 KiB prefix carries the ODF namespace (`urn:oasis:names:tc:opendocument`) AND
   `META-INF/manifest.xml` exists — and then `odf_subtype` stays `undetermined`. A generic or
   OOXML ZIP named `.odt` fails both checks and stays an archive, exactly as the documented
   OOXML rule treats a generic ZIP named `.docx`.
4. **Spec conformance is validated and recorded, not gated on**: `mimetype` first member and
   stored uncompressed are recorded (`mimetype_first_member`, `mimetype_stored_uncompressed`) but
   a package with a valid ODF mimetype outside the spec-ordered slot is still accepted —
   generation tools deviate, and refusing real documents over member order trades honesty for
   rigidity. This is a documented compatibility limitation.
5. Corruption routes like a corrupt `.zip` (→ archive family), never as ODF, and never crashes.

Renames are covered by tests: arbitrary ZIP → `.odt` stays archive; OOXML → `.odt` stays archive;
ODS-content named `.odt` keeps family `odf` with the honest `spreadsheet` subtype; ODF-content
named `.pdf` follows the existing content rule (archive, outside its Office names).

## Static indicators implemented

All counts are measured, bounded observations (`OdfSummary` / `ODF_FEATURE_KEYS`):

- Package: `package_readable`, `odf_subtype`, `mimetype_entry_present`,
  `mimetype_first_member`, `mimetype_stored_uncompressed`, `mimetype_declared`,
  `content_fallback_accepted`, `has_content_xml`, `has_styles_xml`, `has_manifest`,
  `manifest_entry_count`, `manifest_script_media_types`
- Script involvement: `script_member_count` and `script_member_names` (members under
  `Basic/`, `Scripts/`, `UserScripts/`), `event_listener_count` and
  `event_listener_languages` (`script:event-listener` elements with `script:language`)
- External references: `external_link_count`, `external_targets` (xlink:href with an external
  scheme; counted, never followed)
- Embedded: `embedded_object_count` (`draw:object` / `draw:object-ole`), `picture_count`
  (`draw:image`)
- Structural health: `entry_count`, `file_count`, `directory_count`, `total_uncompressed_size`,
  `max_member_compression_ratio`, `duplicate_member_count`, `encrypted_member_count`,
  `unreadable_member_count`, `unsafe_path_count`, `executable_member_count`, `xml_part_count`,
  `xml_parse_warning_count`, `limits_truncated`, `truncated_reason`

### Risk-engine integration

Only two pre-existing rules consume ODF features, and both map with the same semantics they carry
for OOXML:

- `num_embedded_files` = `draw:object`/`draw:object-ole` count → existing **Embedded Objects** rule (+3.0 each, capped 15.0)
- `network_indicators` = external `xlink:href` count → existing **Network Indicators** rule (+4.0 each, capped 20.0)

Script involvement is deliberately **not scored**: the only document-macro rule in the engine is
named "Office Macro Project (VBA)" and LibreOffice Basic / script-provider listeners are not VBA,
so the observation is reported unscored (asserted by a test) rather than miscategorised. An event
listener, script member, hyperlink, picture or embedded object is never an automatic malicious
verdict; measured results stayed `low` / `inconclusive` in every test.

## ZIP/XML parsing and resource limits

- In-memory only: `zipfile` over the file/stream; nothing is extracted to disk anywhere in the
  path. Embedded objects are never opened, decrypted, or recursively analyzed.
- The same `ArchiveBudget` as the archive/OOXML analyzers bounds members (settings
  `max_archive_entries`, `max_total_extracted_bytes`, `max_decompression_ratio`, time budget);
  each inspected member is read with a 2 MiB prefix cap (`ENTRY_READ_LIMIT`); reads beyond the
  budget stop and record `limits_truncated` + a machine-readable reason.
- Reads are made by explicit `ZipInfo` (first occurrence) so **duplicate members resolve
  deterministically** and duplicates are counted.
- `defusedxml` only: no entity expansion, no external references, no DTD fetching; every parse
  failure is a recorded `xml_parse_warning`, never a crash. ZIP decryption is never attempted;
  encrypted members are counted via the ZIP flag and read skip-safe via bounded reads.
- `mimetype`/manifest/content.xml reads are prefix-capped (4 KiB for the detection fallback);
  nothing trusts ZIP metadata alone for the bytes it actually parses.

## Focused tests executed and exact results

- `tests/unit/test_analyzers/test_odf_analyzer.py` — **28 passed / 0 failed**
  (all three subtypes; content-decides-subtype; plain-text/empty refusal; generic-ZIP and OOXML
  masquerades; non-ODF mimetype declaration; rename to unrelated extension; missing-mimetype
  content fallback; deflated-mimetype tolerance; duplicate members; corrupt container at
  detection and analysis; scripts/manifest media types; event listeners; external links;
  embedded objects; malformed XML; encrypted member via crafted central-directory flag;
  member-count truncation; decompression-rate truncation; embedded/network/script risk
  proportions incl. the not-VBA assertion).
- `tests/integration/test_odf_validation.py` — **10 passed / 0 failed**
  (all three subtypes end-to-end with risk 0.0, model withheld, `ml_error` naming `'odf'`, one refused spy
  call each; embedded-object analysis → "Embedded Objects": 3.0, `low`, `inconclusive`; detail
  page honest; history records `odf`; refusal matrix 4-2 with no persisted records and zero
  inference calls; corrupt package routed to archive and degraded safely with service healthy).

## Regression results

- Batch over legacy Office (unit + validation + acceptance), OOXML (analyzer, detector ordering,
  validation), file detector, compatibility matrix, RTF (unit + validation), dashboard rendering
  and supported-types contract: **163 passed / 0 failed** (85 s).
- Supported-types contract suite: **31 passed** (gate ↔ router ↔ detector ↔ UI agreement for the
  ODF group included).

## Lint

`ruff check` clean on all touched files (one auto-fix applied: import order).

## Real workflow verification

Real FastAPI upload/analyze flow tested: yes — `/api/v1/analyze/upload` → completed analysis →
risk breakdown → history → detail page, for all three valid synthetic subtypes, plus refusal
persistence-contract checks and a corrupt-package degrade path. A dedicated CDP browser run was
**not** executed this sprint (shared harness correctness was established by the two previous
browser-acceptance sprints).

## Authoring-tool availability

LibreOffice is **not installed** in this environment (checked; no ODF-capable tool was already
installed, and installing tools is out of scope per the rules). No ODT/ODS/ODP from a document
authoring tool was tested. All fixtures are synthetic ZIP/XML packages built by a local test
builder; they are labelled as synthetic.

## Unsupported features and remaining issues

- The mimetype ordering conformance is recorded but not enforced (deliberate compatibility
  trade-off, see above).
- Flat XML ODF (`.fodt` single-XML form) is not recognised — out of scope; the extension gate
  does not accept `.fodt`.
- `objdata`-style sub-package contents of embedded objects (e.g. their inner mimetype) are not
  inspected; embedded objects are counted by element reference only, never opened or recursively
  analysed.
- Script bodies are never read as evidence beyond member names and manifest media types.
- No real-corpus evaluation; the ODF subtype of a mimetype-less valid package remains
  `undetermined` by design.

## UI update

Yes — new "OpenDocument (static analysis)" group listing `.odt/.ods/.odp`, removed from Planned
(the planned Office list is now empty), and the footer describes the static-only treatment and ML
unavailability explicitly. UI updated only after backend workflow verification.

## ML statement

**No model was trained, re-trained, activated, promoted, or modified.** No model artifact,
registry state, feature schema, or candidate-activation setting was touched:
`models/xgboost_v1.0.joblib` (`a763c06f…cf706e7fc58c7ab8`) and `models/xgboost_v1.0.json`
(`77ada6cbeb4d92f0…538a3a61f4780769`) verified byte-identical after the sprint. The compatibility
matrix now refuses `odf` explicitly (never silently unsupported), and the inference spy proves
`InferenceService.predict` is called once per valid analysis and refuses, and zero times on
refusals.

## Synthetic-fixture statement

Synthetic fixtures and generated documents are **not** a substitute for a labelled real-world
malware evaluation. No real ODF corpus (benign or malicious) was downloaded, executed or opened,
so detection accuracy, precision, recall, generalization and malware effectiveness remain
un-established; no claim of the sort is made.
