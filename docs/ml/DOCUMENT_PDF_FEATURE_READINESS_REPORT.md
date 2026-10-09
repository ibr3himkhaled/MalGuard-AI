# Document PDF Feature-Readiness Report — Extraction & Structural Coverage

Static validation of whether MalGuard's **existing** document-malware feature
extractor and schema can reliably process the 10,485 malicious PDFs acquired
from Zenodo 3464032, ahead of any future `document_malware_candidate v0.2.0`.

No model was trained or activated. No candidate, schema, extractor, routing
table, risk engine, UI, Docker or CI file was modified. Every PDF was inspected
as untrusted raw bytes — nothing was rendered, opened in a viewer, executed,
evaluated or activated, and no JavaScript, OpenAction, additional action,
embedded file, embedded payload or external application was ever triggered.

**This is not a classification experiment.** The corpus is malicious-only (0
accepted benign), so no claim about benign/malicious separation or classification
accuracy is made or implied anywhere in this report.

Machine-readable results: `experiments/document_pdf_feature_readiness.json`.

## 1. Executive summary

The extractor **works on PDFs**. All 10,485 acquired malicious PDFs resolved
from the manifest, matched their recorded raw SHA-256, were detected as `pdf`,
and produced an 88-value finite feature vector with **zero failures** in 33.29 s
(single-threaded). Repeated extraction of the same file is bit-identical, and
seven malformed/benign-mislabelled fixtures all fail safe (finite,
correct-dimension output, no exception, no abort).

The schema, however, is **not PDF-ready**. The 89-feature contract
(`21ea8c11811f05a1`) was written for a mixed document corpus that is
OLE/OOXML-weighted. On this PDF corpus **41 of 88 measurement features
(46.6 %) are permanently zero** and 42 (47.7 %) are constant — every ZIP/OPC
feature, every OLE/CFB feature, every OOXML part feature and the RTF/XML-DDE
attack markers are structurally dead. Separately, `document_malware_candidate
v0.1.0` was trained on 1,971 Office-document rows with **no PDF sample and no
`pdf` entry in its `document_type_code` mapping**, so it cannot even represent a
PDF row in its own type-attribute encoding.

**Final decision: `PDF_FEATURE_SCHEMA_GAP`.** Extraction-level integrity and
determinism are fully validated (the criteria behind
`PDF_FEATURE_EXTRACTION_VALIDATED` are met at the extractor layer), but the
schema/extractor pair carries material PDF coverage gaps that must be addressed
before v0.2.0 PDF training is attempted.

## 2. Existing dataset baseline

Verified against the committed record before any work (`experiments/document_pdf_acquisition_manifest.json`):

| Field | Value |
|---|---|
| Manifest accepted benign | 0 |
| Manifest accepted malicious | 10,485 |
| Manifest accepted total | 10,485 |
| Manifest dataset digest | `1d0d5537dc7fde438aaa629081975a59afee267f52013e833892f2043b16b479` |
| Source | Zenodo 3464032, `2017-12-05-PDF.7z` |
| Accepted files on disk | 10,485 |

Sample paths were resolved with the project's documented convention
`<extract root>/<archive>/<member>` →
`E:/MalGuard-data/zenodo_3464032/extracted/2017-12-05-PDF.7z/PDF/<sha256-name>`,
**not** by a filesystem glob. The prior benign-acquisition sprint
(`BENIGN_PDF_SOURCE_BLOCKED`, commit `126f4f0`) contributed no benign PDFs.

## 3. Feature schema identity

Read directly from `malguard/ml/document_malware_schema.py` (not assumed):

| Field | Value |
|---|---|
| Schema version | `0.1.0` |
| Schema ID | `21ea8c11811f05a1` |
| Total features | 89 |
| Measurement features (all but the type code) | 88 |
| `reused_base` | 38 |
| `document_malware` | 50 |
| `document_type_code` | 1 |
| Extractor | `malguard.ml.document_malware_features.extract_document_malware_features` |
| Extractor version | `0.1.0` |
| Dtype | `float64` |
| Bounds | `ANALYSIS_WINDOW` 16 MiB, `TEXT_REGION` 1 MiB |
| Duplicate names | 0 |

## 4. Feature implementation inventory

All 88 measurement features are **implemented** (traced to code, not inferred
from names). The extractor emits every key and self-checks for omissions
(`RuntimeError` if any key is missing). Groups and their PDF applicability:

| Group | Count | Applicable to | Traced implementation |
|---|---|---|---|
| `byte_structure` | 10 | format-independent | byte statistics over the 16 MiB window |
| `container_structure` | 15 | format-independent | magic bytes + bounded ZIP entry pass |
| `ole_structure` | 4 | OLE/CFB | CFB directory markers |
| `pdf_structure` | 6 | **PDF** | byte markers over the window |
| `format_specific` | 3 | mixed | macro/OLE/XML markers |
| `blob_obfuscation` | 17 | format-independent | token counts over 1 MiB text region |
| `ole_malware` | 7 | OLE/CFB | CFB directory walk (streams+storages) |
| `ooxml_malware` | 9 | OOXML | ZIP entry-name pass + `.rels` reads |
| `pdf_malware` | 11 | **PDF** | byte/token scans over the window |
| `rtf_malware` | 4 | RTF | byte markers |
| `xml_dde` | 2 | format-independent | byte markers |
| **Total** | **88** | | |

Applicability codes: `A` = PDF, `B` = OLE/CFB, `C` = OOXML, `D` =
format-independent. Malformed/unsupported input never raises — the extractor
returns finite zeros (missing-value policy: an empty input yields 0.0 for every
key rather than an absent key).

## 5. Smoke-test results

Deterministic sample: the first 100 manifest samples by sorted SHA-256.

| Check | Result |
|---|---|
| Selected | 100 |
| Files resolved | 100 |
| Raw SHA-256 matched manifest | 100 |
| Detected type `pdf` | 100 |
| Extraction completed | 100 |
| Vector dimension | 88 (contract-correct) |
| Failed | 0 |
| Elapsed | 0.31 s |

Feature ordering was stable across all rows (the vector is assembled by
`FEATURE_NAMES` order, not by dict order).

## 6. Full-corpus extraction results

Processed under the time budget (33.29 s, single-threaded, bounded batches).

| Metric | Value |
|---|---|
| Manifest sample count | 10,485 |
| Resolved sample count | 10,485 |
| Missing sample count | 0 |
| Raw SHA-256 verification count | 10,485 |
| Valid PDF count (`detect_document_type` = `pdf`) | 10,485 |
| Successful extraction count | 10,485 |
| Failed extraction count | 0 |
| Failure rate | 0.0 |
| Zero-length feature vectors | 0 |
| Non-finite values (NaN/Inf) | 0 |
| Schema mismatches | 0 |
| Feature matrix shape | 10,485 × 88 |
| Matrix storage | `E:/MalGuard-data/pdf_feature_readiness/pdf_feature_matrix.npy` |
| Matrix committed to Git | **No** |

`FULL_CORPUS_NOT_COMPLETED` does **not** apply — the whole corpus finished
inside the budget. Raw PDFs and the derived matrix stay outside the repository.

## 7. Failure analysis

**No sample failed.** There is therefore no failure category to report:

- `failed_extraction_count` = 0
- `failure_reasons` = `{}` (empty)
- No silent skipping occurred: every manifest row produced exactly one
  extraction record with an explicit status.

Failure modes the pipeline is *built* to record (verified via fixtures in §11):
`sample_file_missing`, `read_error`, `empty_file`, `raw_sha256_mismatch`,
`wrong_dimension`, `nonfinite`, `extract_error`. None was observed on the real
corpus.

## 8. Per-feature coverage

All 88 rows are recorded in `document_pdf_feature_readiness.json` →
`per_feature_coverage` with `feature_name`, `feature_group`, `applicability`,
`nonzero_count`, `zero_count`, `nonzero_rate`, `finite_rate`,
`unique_value_count`, `constant_feature` and
`extraction_failure_association` (the last is `NOT MEASURED` because
`failed_count` = 0 — the field is not silently filled). Aggregated by group:

| Group | Features | Non-constant | Any signal | Permanently zero |
|---|---|---|---|---|
| `byte_structure` | 10 | 10 | 10 | 0 |
| `container_structure` | 15 | 0 | 1 | 14 |
| `ole_structure` | 4 | 0 | 0 | 4 |
| `pdf_structure` | 6 | 6 | 6 | 0 |
| `format_specific` | 3 | 1 | 1 | 2 |
| `blob_obfuscation` | 17 | 17 | 17 | 0 |
| `ole_malware` | 7 | 0 | 0 | 7 |
| `ooxml_malware` | 9 | 0 | 0 | 9 |
| `pdf_malware` | 11 | 11 | 11 | 0 |
| `rtf_malware` | 4 | 1 | 1 | 3 |
| `xml_dde` | 2 | 0 | 0 | 2 |
| **Total** | **88** | **46** | **47** | **41** |

**41 features (46.6 %) are permanently zero** and 42 (47.7 %) are constant
across the whole corpus. A zero here means *"this structure is absent from this
PDF"*, never *"this file is benign"*. All 42 constant features are listed
verbatim in the JSON artifact; the single non-zero constant is `has_pdf_magic`
(1.0 on every row, as expected).

## 9. PDF-specific structural coverage

17 PDF-specific features exist in the contract (6 `pdf_structure` reused + 11
`pdf_malware`). **All 17 are informative** at the structural level (non-constant
and non-zero). Only indicators that are actually implemented are reported:

| Indicator | Feature | Non-zero count | Rate | Unique |
|---|---|---|---|---|
| Object count | `pdf_object_count_log1p` | 10,426 | 99.44 % | 135 |
| Stream count | `pdf_stream_count_log1p` | 10,408 | 99.27 % | 93 |
| JavaScript marker | `pdf_javascript_marker` | 8,833 | 84.24 % | 2 |
| JavaScript tokens | `pdf_javascript_token_count_log1p` | 8,833 | 84.24 % | 18 |
| OpenAction marker | `pdf_openaction_marker` | 6,982 | 66.59 % | 2 |
| OpenAction tokens | `pdf_openaction_token_count_log1p` | 6,982 | 66.59 % | 4 |
| Embedded-file marker | `pdf_embedded_file_marker` | 1,516 | 14.46 % | 2 |
| Embedded-file tokens | `pdf_embedded_file_token_count_log1p` | 1,516 | 14.46 % | 14 |
| AcroForm tokens | `pdf_acroform_token_count_log1p` | 2,268 | 21.63 % | 8 |
| XFA tokens | `pdf_xfa_token_count_log1p` | 1,232 | 11.75 % | 3 |
| XRef-stream tokens | `pdf_xref_stream_token_count_log1p` | 533 | 5.08 % | 20 |
| Additional-action tokens | `pdf_aa_token_count_log1p` | 405 | 3.86 % | 12 |
| Object-stream tokens | `pdf_objstm_token_count_log1p` | 316 | 3.01 % | 18 |
| URI tokens | `pdf_uri_token_count_log1p` | 266 | 2.54 % | 34 |
| Launch tokens | `pdf_launch_token_count_log1p` | 186 | 1.77 % | 3 |
| Encrypt marker | `pdf_encrypt_marker` | 33 | 0.31 % | 2 |
| RichMedia tokens | `pdf_richmedia_token_count_log1p` | 32 | 0.31 % | 6 |

Answers to the five questions:

1. **PDF-specific extraction is functioning** — yes; 10,485/10,485 extractions,
   all 17 PDF features populated and non-constant.
2. **Most PDF features are informative at the structural level** — yes; 17/17.
   (Informative ≠ discriminative for malware; no benign comparison exists.)
3. **Are existing features disproportionately tailored to OLE/OOXML** — yes;
   35 of the 41 permanently-zero features are OLE/CFB- or OOXML/OPC-specific
   (14 OLE/CFB + 21 OOXML/OPC), with a further 4 RTF and 2 XML/DDE, so 41/88
   (46.6 %) of the contract is dead weight on PDFs.
4. **Missing / permanently-zero / unavailable features** — 41 permanently zero
   (listed in §8). Also *implemented but not in this contract*:
   `malguard.ml.document_features` computes `pdf_version_minor`,
   `pdf_endstream_count_log1p`, `pdf_xref_count_log1p`,
   `pdf_trailer_count_log1p` and `pdf_metadata_marker`, which the document-type
   schema carries but the malware contract's `PDF_STRUCTURE` subset deliberately
   omits — i.e. five further PDF signals exist in the codebase and are unused.
5. **Is a dedicated PDF feature-schema revision necessary** — **yes**, see §16.

## 10. OLE/OOXML versus PDF applicability

Measured contrast on the same 10,485 PDFs:

| Family (group composition) | Features in contract | Non-constant on PDFs | Permanently zero |
|---|---|---|---|
| PDF (`pdf_structure` + `pdf_malware`) | 17 | 17 (100 %) | 0 |
| OLE/CFB (`ole_structure` + `ole_malware`) | 11 | 0 (0 %) | 11 |
| OOXML/OPC (`ooxml_malware`) | 9 | 0 (0 %) | 9 |
| RTF (`rtf_malware`) | 4 | 1 (25 %) | 3 |
| Cross-format byte/blob (`byte_structure` + `blob_obfuscation` + `xml_dde`) | 29 | 27 (93 %) | 2 |
| Mixed markers (`container_structure` + `format_specific`) | 18 | 1 (6 %) | 16 |
| **Total** | **88** | **46** | **41** |

The only cross-format features that stay zero are `xml_external_entity_token_count_log1p`
and `dde_auto_token_count_log1p`; the only "mixed" feature that moves is
`xml_declaration_present` (plus the constant-1.0 `has_pdf_magic`).

The contract is a genuine multi-format document contract, and that is correct
for a corpus that contains several families. But for a **PDF-only** training
set it means roughly half the input space is a constant column — harmless to
tree models, wasteful to storage and feature-importance reporting, and
misleading if read as "these indicators were checked and are absent".

## 11. Determinism and integrity

| Check | Result |
|---|---|
| Raw SHA-256 verified against manifest | 10,485 / 10,485 |
| Repeat-extraction identical | **Yes** (`max_abs_diff` = 0.0, SHA `0001dcb7…`) |
| Feature vector dimension stable | 88 on every row |
| NaN / Inf | 0 / 0 |
| Zero-length vectors | 0 |

Malformed-input behaviour (7 fixtures, all static):

| Fixture | Status | Dimension | All finite |
|---|---|---|---|
| `empty` | ok | 88 | yes |
| `truncated_header_only` | ok | 88 | yes |
| `garbage_after_header` | ok | 88 | yes |
| `no_eof_no_objects` | ok | 88 | yes |
| `binary_noise` | ok | 88 | yes |
| `zip_bytes_as_pdf` | ok | 88 | yes |
| `ole_bytes_as_pdf` | ok | 88 | yes |

No fixture raised, and none aborted the batch. Isolation test: a sequence of
`good → missing → good` completed with both good files extracted (`ok`) and the
missing file failing safely (`read_error:FileNotFoundError`). One bad file does
not abort the batch.

## 12. Current candidate training-format coverage

Read from `experiments/exp-011-document-malware/provenance.json` (v0.1.0):

| Field | Value |
|---|---|
| Dataset | DikeDataset (document/OLE subset) |
| Rows total | 1,971 |
| `document_type_mapping` | `doc:0, docx:1, ole:2, ppt:3, pptx:4, rtf:5, xls:6, xlsx:7` |
| Schema ID used | `21ea8c11811f05a1` (same contract) |
| PDF rows in training | **0** |
| Occurrences of "pdf" in the provenance | **0** |
| Status | `experimental_candidate`, `activated: false` |

- **Training/validation/test formats:** Office document families only
  (doc/docx/ole/ppt/pptx/rtf/xls/xlsx).
- **Were any PDF samples used for training?** No — zero.
- **Were PDF feature branches exercised during training?** No; every row is
  OLE/OOXML-family, so every PDF feature was a constant-zero column during
  v0.1.0 training.
- **Does the candidate schema include PDF features?** Yes — the contract
  (`21ea8c11811f05a1`) declares 17 PDF features.
- **Evidence of generalization to PDF?** None. There is no PDF row, no PDF
  split and no PDF evaluation in the training record.

## 13. Model compatibility limitations

**Feature-extraction compatibility is established; model classification
validity is not.** The extractor processes PDFs correctly (§5–§6, §11). That
does *not* make `document_malware_candidate v0.1.0` a PDF malware classifier:

- It never saw a PDF during training, so its 17 PDF features contribute no
  learned splits — their importances in the fitted model are unexercised.
- Its `document_type_code` attribute has **no `pdf` encoding**, so a PDF row
  cannot be represented in the type column without inventing a code — and the
  code-to-type mapping lives in the artifact, so inventing one would silently
  change meaning.
- Its 1,971-row training set is 100 % Office-family; there is no held-out PDF
  evidence of any kind.

Accordingly the candidate was **not run** against the PDF corpus in this sprint,
and no PDF classification result is reported. Compatibility of *vectors* (88
values, same schema ID) is a mechanical fact; validity of *predictions* is a
separate claim that requires benign PDFs and a PDF-bearing evaluation.

## 14. License and provenance considerations

Zenodo 3464032 is CC BY 4.0 (verified in the acquisition sprint); the raw PDF
samples are third-party submissions, so raw redistribution remains
`LICENSE_REVIEW_REQUIRED` and raw bytes are never published in Git. Derived
artifacts here are hashes, counts and per-feature coverage statistics. The
derived feature matrix (10,485 × 88 float64) stays in ignored local storage and
is not committed. The candidate artifact and its provenance were read only.

## 15. Future dataset requirements

Minimum requirements for a future combined PDF dataset, derived from the
observed gaps (no universal sample count invented):

1. **Accepted benign PDFs.** Currently 0. Without them no benign/malicious
   separation is measurable — the single largest blocker. Requires a source
   with a documented benign-label methodology (see the blocked benign-acquisition
   sprint).
2. **Accepted malicious PDFs.** 10,485 already available, hash-verified.
3. **Cross-source deduplication** by raw-byte SHA-256, before splitting.
4. **Conflicting labels** quarantined per hash, never silently resolved.
5. **Documented label methodology** per source, recorded per sample.
6. **Source diversity** — the current malicious set is a single Zenodo deposit;
   a second independent source reduces collection bias.
7. **License/provenance** recorded per source, with raw redistribution review.
8. **Feature-schema compatibility** — a PDF-focused contract (see §16) or a
   documented multi-format contract that does not carry 41 dead columns.
9. **Group/source leakage controls** — split by source or crawl, not randomly.
10. **Train/validation/test separation** with a held-out benign class.

Practical recommendation: prioritize acquiring benign PDFs and revising the
schema **before** any v0.2.0 training. Re-running the extractor is cheap
(33 s for the full corpus), so re-extraction after a schema revision costs
almost nothing.

## 16. Recommended next action

**Decision: `PDF_FEATURE_SCHEMA_GAP`.**

The extractor is validated for PDF inputs. The blocker is the contract. Next
steps, in order:

1. **Acquire benign PDFs** with a documented benign-label methodology (unblocks
   any classification claim at all).
2. **Introduce a PDF-focused schema revision** (`document_malware_pdf_v0.x`)
   that (a) keeps the 17 PDF features, (b) keeps the format-independent
   byte/blob features that were informative here, and (c) drops or gates the
   41 permanently-zero OLE/OOXML/RTF columns for PDF-only training.
3. **Add the missing PDF indicators that already exist in the codebase** —
   `pdf_endstream_count_log1p`, `pdf_xref_count_log1p`,
   `pdf_trailer_count_log1p`, `pdf_metadata_marker`, `pdf_version_minor` —
   currently computed by the type extractor but omitted from the malware
   contract, plus document-metadata and entropy-structure indicators.
4. **Add a `pdf` entry to the `document_type_code` mapping** (a schema/artifact
   change, not to be retrofitted onto v0.1.0).
5. Only then train and evaluate a `document_malware_candidate v0.2.0` with a
   benign/malicious split and source-aware leakage control.

None of these changes was made in this sprint. The v0.1.0 candidate artifact,
the document feature schema and the document feature extractor are byte-for-byte
unchanged.
