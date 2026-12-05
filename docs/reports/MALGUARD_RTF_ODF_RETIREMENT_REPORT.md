# MalGuard RTF and ODF Retirement Report

**Date:** 2026-11-20
**Mission:** Completely retire RTF and OpenDocument (ODF) support from MalGuard
**Status:** Complete — all changes uncommitted

---

## 1. Removed Formats and Extensions

| Format | Extensions | Previous Status |
|--------|-----------|-----------------|
| RTF | `.rtf` | Static analysis only, no AI model |
| ODF | `.odt`, `.ods`, `.odp` | Static analysis only, no AI model |

Both formats are no longer treated as supported analyzable file types. Files with these extensions are rejected at the upload gate and classified as unsupported format.

---

## 2. Removed Analyzer Registrations and Dispatch Paths

### Files Modified

| File | Change |
|------|--------|
| `malguard/common/constants.py` | Removed `RTF` and `ODF` from `FileType` enum; removed `RTF_EXTENSIONS` and `ODF_EXTENSIONS` sets; removed both from `ALL_EXTENSIONS` |
| `malguard/core/file_type_detector.py` | Removed `MAGIC_RTF`, `_confirm_odf()` method, all RTF/ODF branches from `detect()`, `detect_from_bytes()`, `_classify()`, `_reason()`, and `_detect_mime()` |
| `malguard/core/analyzer_router.py` | Removed `RTFAnalyzer` and `ODFAnalyzer` imports and registry entries |
| `malguard/execution/worker.py` | Removed `"rtf"` and `"odf"` from `_FORMAT_VALIDATORS` and `_ALL_ANALYZED_TYPES` |
| `malguard/ml/compatibility.py` | Removed RTF/ODF references from `UNIVERSAL_RATIONALE` |
| `malguard/core/capability_registry.py` | Removed RTF and ODF `AnalysisCapability` records |
| `malguard/dashboard/routes.py` | Removed `RTF_EXTENSIONS`/`ODF_EXTENSIONS` imports; removed Rich Text and OpenDocument groups from `UPLOAD_TYPE_GROUPS` |
| `malguard/security/limits.py` | Removed `"rtf"` and `"odf"` entries from `PER_ANALYZER_MAX_SIZE` |
| `_verify_active.py` | Removed `"rtf"` and `"odf"` from target analyzer verification list |

### Files Deleted

| File | Reason |
|------|--------|
| `malguard/analyzers/rtf/` | RTF static analyzer — no longer a supported format |
| `malguard/analyzers/odf/` | ODF static analyzer — no longer a supported format |

### Tests Deleted

| File | Reason |
|------|--------|
| `tests/integration/test_rtf_validation.py` | RTF end-to-end validation — format no longer supported |
| `tests/integration/test_odf_validation.py` | ODF end-to-end validation — format no longer supported |
| `tests/unit/test_analyzers/test_odf_analyzer.py` | ODF analyzer unit tests — analyzer deleted |
| `tests/unit/test_analyzers/test_rtf_analyzer.py` | RTF analyzer unit tests — analyzer deleted |

### Tests Updated

| File | Change |
|------|--------|
| `tests/conftest.py` | Removed ODF test fixtures (`build_odf_package`, `ODF_NAMESPACE_MARKER`, `_ODF_MIMETYPE`, `_MINIMAL_ODF_CONTENT`, `_MINIMAL_ODF_STYLES`, `_odf_manifest`) |
| `tests/integration/test_supported_types_contract.py` | Removed RTF/ODF from accepted groups, payloads, extension sets, and analyzer checks |
| `tests/integration/test_dashboard_rendering.py` | Removed RTF/ODF from dashboard chip test |
| `tests/unit/test_ml/test_ooxml_dedicated_candidates.py` | Removed ODF static analysis assertions from umbrella-row removal tests |
| `tests/unit/test_analyzers/test_provenance_inventory.py` | Removed RTF/ODF inventory entries, imports, `_rtf_sample()`, and extension/sample mappings |
| `tests/unit/test_validation/test_contract.py` | Changed "rtf" sample file_type to "unknown" |
| `tests/unit/test_validation/test_gate_policy.py` | Changed "rtf" sample file_type to "unknown" |

---

## 3. Unsupported-Format Behavior Verification

After removal:

- `.rtf` files are rejected at the upload gate — the extension is no longer in `ALL_EXTENSIONS`, so `validate_file_extension` raises `FileTypeNotSupported`
- `.odt`, `.ods`, `.odp` files are rejected at the upload gate — same mechanism
- Files with RTF/ODF content disguised with another supported extension are handled by content-first detection: strong signatures (PE, PDF, ZIP, etc.) take precedence over extension; a file with PE content named `.rtf` routes as PE, not RTF
- RTF/ODF content cannot reach any analyzer or ML model — no analyzer is registered, no compatibility entry exists, no executor route handles these types
- Unsupported files produce an honest `unsupported` worker failure kind, not a silent misroute

---

## 4. Files Not Modified (Shared Components)

The following shared components were intentionally left unchanged because they are used by other formats:

| File | Reason |
|------|--------|
| `malguard/ml/document_features.py` | `extract_document_features()` is shared by PDF, OLE, and document malware feature extractors; `has_rtf_magic` and `odf_spreadsheet_mimetype` features remain in the schema but will always be 0 for non-RTF/ODF files |
| `malguard/ml/document_malware_features.py` | Shared document-malware feature extractor; RTF-specific features remain in the schema but are never computed for RTF/ODF inputs since those files never reach the pipeline |
| `malguard/ml/document_schema.py` | Shared feature schema; `odf_spreadsheet_mimetype` remains as a schema field |
| `malguard/ml/document_malware_schema.py` | Shared feature schema; `has_rtf_magic` remains as a schema field |
| `malguard/ml/pdf_malware_features.py` | Calls `extract_document_features()` — shared component |

---

## 5. Historical Evidence Preserved

The following historical artifacts were NOT modified or deleted, per the traceability requirement:

- `create_full_report.py` — historical report generation script (contains RTF/ODF references in historical context)
- `correct_final.py` — historical report generation script
- `docs/reports/MALGUARD_MALICIOUS_ARCHIVE_DATASET_EXPANSION_REPORT.md` — prior mission report
- `docs/reports/MALGUARD_ARCHIVE_DATASET_EXPANSION_AND_MODEL_REPORT.md` — prior mission report
- `docs/reports/MALGUARD_ARCHIVE_SOURCE_DIVERSITY_AND_VALIDATION_REPORT.md` — prior mission report
- `experiments/` directory — all experiment records preserved
- `tests/unit/test_ml/test_pdf_malware_schema.py` — contains RTF marker references in PDF malware schema tests (shared schema testing)

---

## 6. Remaining Supported Format Count

| Category | Count |
|----------|-------|
| Active AI/ML-supported formats | 15 |
| Static-Only formats | 0 (RTF and ODF were the only static-only formats without AI/ML) |
| Formats with both static and AI/ML | 15 |
| Total unique supported formats | 15 |

### Active AI/ML-supported formats (15)

ZIP, RAR, 7Z, TAR, GZIP, DOCX, DOCM, XLSX, XLSM, PPTX, PDF, ELF, MSI, PE, Legacy Office

### No longer supported

RTF, ODF

---

## 7. Regression Tests

RTF and ODF tests were removed or updated to confirm the formats are no longer recognized. All remaining supported format tests continue to pass.

No model artifacts, thresholds, feature schemas, registry activation states, or enforcement modes were changed.
