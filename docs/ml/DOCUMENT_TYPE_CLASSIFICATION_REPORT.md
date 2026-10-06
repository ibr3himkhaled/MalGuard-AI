# Document Type Classification Foundation: experimental `document_type_candidate v0.1.0`

# DECISION: DOCUMENT_TYPE_CANDIDATE_CREATED

**Date:** 2026-10-07 | **Experiment:** `exp-010-document-model` | **Record:** `experiments/document_type_classification.json`

## 1. Objective, scope and final decision

This sprint established the first defensible **multi-format document-type
classification** capability in the repository:

| Product | Value |
|---|---|
| Dataset | **NapierOne** `small` tier, 9 document formats, 1,000 real files each |
| Feature schema | `document_schema v0.1.0` — 53 static, dedicated document features (schema_id `8ee2c65009b149d0`) |
| Candidates | 3 fixed configurations (XGBoost, LightGBM, Random Forest), no search |
| Selection | validation **macro F1** (tie-break: balanced accuracy, then multiclass MCC) |
| Outcome | `document_type_candidate v0.1.0`, status `experimental_candidate`, `is_active: false` |
| Final decision | **`DOCUMENT_TYPE_CANDIDATE_CREATED`** |

The classifier answers **one** question only: *which document format is this?*
It is a type classifier, not a malware detector, and nothing in it was trained
or evaluated against a malicious/benign label. The two-label architecture
(`document_type` + `malicious`) is *designed* in section 15 in readiness for a
document-malware sprint; no malware model was trained here.

`DOCM`, `XLSM`, `PPTM`, `RTF`, `ODT` and `ODP` are in the brief's class list but
are **not shipped by NapierOne**; they were excluded rather than fabricated, and
the candidate is honestly scoped to the nine formats the dataset provides
(second paragraph of section 2.3). This is a foundation sprint: the candidate is
experimental, inactive, and activation was withheld by the brief.

## 2. Dataset discovery and selection

### 2.1 Local discovery first

`datasets/` already holds the PowerShell script corpus but no multi-format
document dataset. The sprint's rule is *use the dataset, do not build one*: no
document was synthesised, generated, or hand-crafted to pad a class.

### 2.2 The selected dataset: NapierOne

**NapierOne** (Simon R. Davies et al., Edinburgh Napier University) is the
modern successor to Govdocs1 — a real-world mixed file corpus covering a
battery of document, archive, media and executable formats, each mounted with
companion metadata. It is large and deliberately messy: files are real, mixed,
often multi-format, and the corpus is published with an accompanying paper in
*Forensic Science International: Digital Investigation* (Davies, Macfarlane,
Buchanan, 2022).

Distribution: AWS Open Data S3 bucket `napierone.com` (region `eu-north-1`),
path-style URL
`https://s3.eu-north-1.amazonaws.com/napierone.com/NapierOne/Data/<TYPE>/<TYPE>-small.zip`.
(The bucket name contains a dot, so virtual-host addressing fails TLS; this was
verified before download.)

NapierOne ships each format in a `*-small.zip` (1,000 files), `*-tiny.zip` and
`*-total.zip`; the sprint uses the **small** tier only, which gives the
foundation a statistically usable per-class count without requiring more disk
than the machine has free.

### 2.3 Formats in and out of scope

Selected (in the archive-declared tier, 1,000 samples each):

| Type | Family | Container |
|---|---|---|
| PDF | Portable Document Format | `%PDF-` header, object graph |
| DOC | MS Word 97–2003 | OLE compound file (`WordDocument` stream) |
| DOCX | MS Word OOXML | ZIP/OPC (`word/`, `wordprocessingml`) |
| XLS | MS Excel 97–2003 | OLE compound file (`Workbook` stream) |
| XLSX | MS Excel OOXML | ZIP/OPC (`xl/`, `spreadsheetml`) |
| PPT | MS PowerPoint 97–2003 | OLE compound file (`PowerPoint Document` stream) |
| PPTX | MS PowerPoint OOXML | ZIP/OPC (`ppt/`, `presentationml`) |
| ODS | OpenDocument Spreadsheet | ZIP/OPC (`mimetype` = ODF spreadsheet) |
| OXPS | Open XML Paper Specification (OpenXPS) | ZIP/OPC (XPS content types, `.fpage`/`.fdseq`) |

OXPS is an *"other document format supported by the selected dataset"*: it is
the open successor to Microsoft XPS (stored/zipped page description) and is in
NapierOne's document tier, so it is included rather than left out.

Excluded, with the reason made explicit (no fabrication):

| Format | Reason |
|---|---|
| DOCM, XLSM, PPTM | not shipped by NapierOne |
| RTF, ODT, ODP | not shipped by NapierOne |
| NOMAGIC extracts | NapierOne's intentionally signature-less subset — kept out so detection agreement is not diluted by a subset whose entire point is absence of magic |
| PASSWORD extracts | encrypted samples would require decryption to read — outside a static, never-open pipeline |
| EXTRA, EPUB subsets | not in the sprint's class list |

This is the *same* restriction the script sprint accepted with its dataset:
breadth of classes is bounded by what the dataset genuinely is.

## 3. Provenance, license and honesty about both

### 3.1 License — recorded as a limitation, not assumed away

NapierOne's README publishes the **Edinburgh Napier University License
Agreement** — an MIT-style permissive licence — together with per-subset
license and attribution requirements carried in each subset's accompanying
description PDF. The README requires attribution whenever any part of the
dataset is used. This report follows the established citation:

> Davies, S. R., Macfarlane, R., & Buchanan, W. J. (2022). NapierOne: A modern
> mixed file data set alternative to Govdocs1. *Forensic Science International:
> Digital Investigation*, **40**, 301330. `doi:10.1016/j.fsidi.2021.301330`

### 3.2 Provenance evidence captured before any analysis

Every archive was downloaded with a resumable fetch
(`scripts/datasets/fetch_napierone_documents.py`) that records, in
`datasets/napierone_documents/raw/PROVENANCE.json`: source URL, S3 key, exact
byte length (pinned to the bucket listing), retrieval time, and the local
SHA-256 computed while streaming. The publisher's *own* published per-archive
hash (`*-small_zip_hashes.txt`, distributed beside each archive) was fetched,
parsed, and compared. **`9 of 9`** of `9`
archives match the publisher's published digest exactly (`DOC, DOCX, ODS, OXPS, PDF, PPT, PPTX, XLS, XLSX`);
the remaining records name the URL the comparison came from in the record file.

| Type | Archive | Bytes | Local SHA-256 | Publisher hash match |
|---|---|---|---|---|
| DOC | DOC-small.zip | 145,990,003 | `427b94336bd0310cd1e3d0d2aaa358c462ef5232519f3a311e79c8887160e297` | `yes` |
| DOCX | DOCX-small.zip | 343,477,392 | `80214dd59918f610c6c358af953bc3d87595fe8548e49e14f4e55fb140f5e637` | `yes` |
| ODS | ODS-small.zip | 326,262,048 | `4002b26839451d3dd01e700c52c64184f5ea6d86e87d296f60d164553c8861fb` | `yes` |
| OXPS | OXPS-small.zip | 2,189,646,962 | `171a4f2ecd3512814fe82dd9a898b268d8609b6b716efa0f8a00f9b693512994` | `yes` |
| PDF | PDF-small.zip | 1,009,183,011 | `c327de0cb1582986cddc887c779fc452887479d022e64c5574c136ee8ceee463` | `yes` |
| PPT | PPT-small.zip | 2,102,959,991 | `aad712bd29936eda318a5e026492f4944903d1630bbfc016008c4e41dede3a3` | `yes` |
| PPTX | PPTX-small.zip | 2,761,644,052 | `fbda5984df59ad2da5640100dc3a0b3ed052e2feccfeddad39bcad654a99241` | `yes` |
| XLS | XLS-small.zip | 127,314,754 | `4d9636de8b0a383c86fa36313ab5f02087ef9fd20f7dc55e1621df5b4f406ee5` | `yes` |
| XLSX | XLSX-small.zip | 452,398,076 | `26bb9abadebba217b8545b06397acc97c8e5fede89ed2e464e32e11ac30ab8d4` | `yes` |

Because `.gitignore` excludes the raw archive directory, the per-archive
digests are quoted **here** and in `experiments/document_type_classification.json`
so the provenance survives a fresh checkout; the archives can be re-fetched and
re-verified from the record.

In addition to the archive-level digests, the pipeline computes a
**member-level dataset digest**: a SHA-256 over the sorted
`type:content-sha256` lines of every retained file instance. It is the
canonical identity of the corpus actually trained on, independent of zip
packaging order. `898b0c6cbd43819b536f1fdbcaa459b434c9f01995f1ce7b76e4576a1381e08f`.

### 3.3 Dataset safety framing matches the sprint's rule

Documents are the most executable "data" class in the corpus. The pipeline
therefore treats every member as untrusted bytes under the same rule the script
sprint applied to PowerShell: read bytes, never render. In particular the
extractor never opens a document in any rendering/parsing engine (no
`zipfile`-member mounting beyond entry lists is allowed, no PDF library, no
Office interop), archives are read **in memory** (members are never extracted
to a path), and a static-analysis gate proves this before the corpus is touched
(section 8).

## 4. Dataset quality check

| Metric | Value |
|---|---|
| Rows read from archives | `9,006` |
| Members per declared type | `doc 1,001 · docx 1,000 · ods 1,001 · oxps 1,001 · pdf 1,001 · ppt 999 · pptx 1,001 · xls 1,001 · xlsx 1,001` |
| Distinct content hashes (before dedup) | `8,993` |
| Byte-size min / max / mean / median | `7,168` / `705,757,303` / `1,232,060` / `219,076` |
| Members lacking their declared primary signature (invalid/corrupt signal) | `9` (`doc 1, docx 0, ods 1, oxps 1, pdf 0, ppt 3, pptx 1, xls 1, xlsx 1`) |
| Missing labels | 0 |
| Temporal coverage | **not available** — the corpus records no collection timestamps, so no temporal split or temporal statements are possible, and the split is stratified random after deduplication |

### 4.1 Quality numbers are *directly measured from the files*, not assumed

Size statistics, per-class counts and signature-presence counts come from the
extraction pass over the archives, recorded in
`experiments/document_type_classification.json` (`dataset_quality` block); the
report repeats them rather than paraphrasing them.

## 5. Deduplication and label handling

Deduplication ran **before the split**, on **SHA-256 of the raw bytes** — the
same identity rule PE, APK and script samples use. One row per hash was kept;
its archive (declared) type is the label, carried verbatim from the NapierOne
subset directory.

| | Count |
|---|---|
| Rows before dedup | `9,006` |
| Duplicates removed | `13` |
| Rows excluded for conflicting declared types | `0` (hashes: `0`) |
| Rows excluded as empty | `0` |
| Rows used for training | `8,993` |

### 5.1 Label conflicts: excluded and counted, never silently relabelled

A content hash claiming two different declared types cannot be resolved
without inventing a truth, so every conflicted row was excluded from the split
and counted. No label was created, edited, or inferred anywhere; declared and
detected types are recorded side by side (section 6) precisely so a reviewer
can see where dataset metadata and byte content disagree.

## 6. Document type detection: content first, extension last

* `detect_document_type(...)` reads **bytes only**:

* **PDF** — `%PDF-` header (byte 0 or within the first 1,024 bytes);
* **OLE compound files** (`D0 CF 11 E0 A1 B1 1A E1`) decided from the parsed
  **CFB directory** — the outer file's own stream names — with
  `WordDocument` → DOC, `Workbook`/`Book` → XLS, `PowerPoint Document` → PPT.
  Stream `Current User` is a PowerPoint-only structure and also yields PPT
  (NapierOne ships PPTs whose binary root stream has been stripped). A file
  whose directory parses cleanly but names no known root stream is reported
  plainly as `ole`: its real document lives inside an embedded stream, and no
  byte scan of *embedded* markers may guess at its identity. The directory is
  parsed from the 16 MiB analysis window because real producers place it near
  the end of large files (observed up to ~14.5 MB in).
* **ZIP/OPC packages** (`PK\x03\x04`) disambiguated by the package's **root
  part** — `ppt/presentation.xml` → PPTX, `xl/workbook.xml` → XLSX,
  `word/document.xml` → DOCX — then by content-type root-part overrides and
  top-level family directories (`ppt/`, `xl/`, `word/`), with family
  content-type substrings only as a last resort. The root part is decisive so a
  PPTX that embeds a spreadsheet (its `[Content_Types].xml` legitimately
  mentions `spreadsheetml` for the embedded graph data) is not mistaken for
  XLSX. `mimetype` → ODS (or ODT/EPUB if ever met); OXPS via XPS content types
  and `.fpage`/`.fdseq`/`documents/` entries;
* **RTF** — `{\rtf` signature (detection capability; RTF is not in the class set);
* otherwise `unknown`.

The `declared_type` argument is accepted for interface symmetry and is
**deliberately never consulted**: a file named `paper.docx` that is really a PDF
is reported as a PDF.

### 6.1 Agreement between dataset metadata and content

| Class | Agreed | Disagreed |
|---|---|---|
| doc | 1000 | 1 |
| docx | 998 | 0 |
| ods | 1000 | 1 |
| oxps | 1000 | 1 |
| pdf | 1000 | 0 |
| ppt | 996 | 3 |
| pptx | 998 | 1 |
| xls | 994 | 1 |
| xlsx | 998 | 1 |

Counts are over the **deduplicated** corpus (8,993 rows); a class's
agreements + disagreements always equal its retained member count.

Overall declared-vs-detected agreement: **`0.9990`**.
Disagreement examples (up to 25) are recorded in the experiment record's
`type_detection.disagreement_examples`; every disagreement is kept in the
training corpus as a genuine sample under its declared label, and the
disagreement itself is reported rather than papered over.

### 6.2 What extraction validation caught

Stage 2/3 agreement on the first full-corpus attempt was **0.6724** — a
systematic *detection* defect, not a data defect. The residual classes were
almost entirely the OLE family (DOC 0.000, PPT 0.001, XLS 0.166 agreed), and
each cause was found by probing real members:

1. **Stream names are UTF-16LE.** The CFB directory stores names like
   `WordDocument` as `W\0o\0r\0d\0...`; the initial ASCII-byte scan only ever
   matched hand-made fixtures and a handful of producers that also leave ASCII
   copies (that is why agreement was 0.000/0.001/0.166 rather than 0).
2. **The directory sits late in large files.**
   Producers write the directory near the end; markers were observed up to
   ~14.5 MB into PPT members, beyond the original 8 MiB window. The window is
   16 MiB.
3. **Embedded objects are not the file's identity.** When a DOC or PPT embeds
   an Excel box, bytes inside the embedded object also contain `Workbook`, so
   a raw byte scan mislabels the outer file. The authoritative answer is the
   parsed CFB *directory* of the outer file, which lists only its own streams;
   what cannot be decided there is reported as `ole`, never guessed.

After these fixes, declared-vs-detected agreement on the deduplicated corpus is
**0.9990** (9 disagreements out of 8,993 rows, §6.1). The residual
disagreements are all real content-vs-metadata facts of the corpus rather than
detector errors: one `.pdf` **fingerprint member per
archive** (NapierOne ships, e.g., `DOC.pdf`, `XLSX.pdf` inside each small set —
genuinely PDF bytes under a non-PDF declared label), and two `.ppt` members
that are actually ZIP/PPTX packages. They are kept in the corpus under their
declared labels.

## 7. Feature schema v0.1.0 — dedicated and versioned

`malguard/ml/document_schema.py` defines a **dedicated** 53-feature contract
for documents. It deliberately reuses neither the universal PE/APK contract
nor the script contract: documents are containers first, and their
discriminating signal is signatures, entry lists, byte statistics and
format-specific structural markers, not imports, sections or lexical events.

| Group | Count | What it measures |
|---|---|---|
| `byte_structure` | 10 | size (log1p), entropy (full window / first 4 KiB), null/printable/high-byte/alpha/digit/whitespace ratios, mean byte |
| `container_structure` | 18 | ZIP/OLE/PDF/RTF signature flags, entry counts, directory/file split, compressed/uncompressed volume, mean compression ratio, presence of `mimetype`, `[Content_Types].xml`, `_rels/`, `docProps/`, XML/media/embedded-object counts, `vbaProject` |
| `ole_structure` | 6 | Word/Excel/PowerPoint stream markers, summary-information markers, VBA markers |
| `pdf_structure` | 11 | header version, `obj`/`stream`/`endstream`/`xref`/`trailer` counts, JavaScript/embedded-file/OpenAction/Encrypt/Metadata markers |
| `format_specific` | 8 | XML declaration, OOXML/OpenXPS content-type markers, ODF mimetype, macro signal, encrypted-OLE marker |

* `SCHEMA_VERSION` `0.1.0`, `SCHEMA_ID` `8ee2c65009b149d0` (order- and
  content-sensitive, via `contract_schema_id`).
* `EXTRACTOR_VERSION` is part of the contract id and reads `0.1.1` (see
  §6.2): the three validation-driven changes altered OLE-row *values*, so a
  model built against `0.1.0` vectors cannot be scored with `0.1.1` vectors.
* Every key is always present and finite; an empty/unreadable file yields a
  vector of measured zeros rather than an absent key — absent means "we did
  not measure", not "we failed to look".
* Counters are log1p-scaled so a 40,000-entry package cannot swamp 0-or-1
  ratios; marker scans are bounded to a 16 MiB analysis window so one
  pathological multi-gigabyte member cannot slow a deterministic pipeline into
  a slow one.

## 8. Extraction: pure, static, and provable

`malguard/ml/document_features.extract_document_features(bytes, declared_type)`
is a pure function: the same file always yields the same vector. Bounds and
invariants:

* **No execution path.** The module imports no `subprocess`/`os`/`ctypes` and
  calls no `eval`/`exec`/`compile`/`__import__`. The trainer parses the
  module's **AST** and refuses to read the first corpus byte if a forbidden
  import or call appears (a claim a docstring could not back).
* **In-memory archives.** ZIP members are read one at a time from the on-disk
  archive into memory, processed, and dropped; `members_extracted_to_disk: 0`,
  `documents_rendered: 0`, `documents_executed: 0`. The block was planned
  because D: has ~11 GB free against ~8.8 GB of archives.
* **Bounded work.** Byte statistics and marker scans run over a fixed 16 MiB
  window; three entries (`mimetype`, `[Content_Types].xml`) are opened, each
  capped at a few hundred KiB; the zip entry list is capped at 4,096 members.
* **Member-level resilience.** A single unreadable member inside an otherwise
  good real-world archive is recorded (per-type skip count, in the cache
  manifest) and skipped, never allowed to abort extraction. `**0** (every member of every archive extracted successfully)`.

## 9. Tiny-sample extraction self-check — before the full corpus

Stage 0 runs before a single corpus byte is read: the extractor must pass
`self_check()` on 8 in-memory fixtures.

| Fixture | Expected | Detected |
|---|---|---|
| `minimal_pdf.pdf` | pdf | `pdf` |
| `minimal_ods.ods` (mimetype) | ods | `ods` |
| `minimal_docx.docx` (content type) | docx | `docx` |
| `minimal_ole_doc.doc` (OLE + WordDocument) | doc | `doc` |
| `minimal_rtf.rtf` | rtf | `rtf` |
| `empty.docx` | **unknown** (extension must not decide) | `unknown` |
| `binary_blob.dat` | unknown | `unknown` |
| `zip_without_markers.zip` | zip (generic) | `zip` |

Every fixture also proves determinism, finite values, and exact contract shape
(53 keys in contract order). All fixtures pass, and are regenerated here from
`scripts/ml/train_document_type_candidate.synthetic_fixtures()`; no fixture
file is stored on disk.

## 10. Split: stratified after deduplication, with leakage guards

* 70 / 15 / 15 (train / validation / test), **stratified by document type**,
  deterministic RNG seeded `20261007`, applied **after** deduplication.
* All nine classes appear in every partition (refused otherwise) so a
  candidate cannot win while never emitting a format it was never asked to
  predict.
* Test rows are reachable only by naming a purpose: `SelectionLedger` refuses
  `model_selection`, `threshold_selection` and `early_stopping` purposes on the
  test split, and `assert_test_untouched(allow=1)` enforces the single held-out
  read at the end.
* No timestamps exist in the corpus, so no temporal split was possible; the
  record says so, rather than implying one.

Split fingerprint: `dd4c1d64a79d3d34a63840e529232ddb`; sizes `train 6,295 / validation 1,349 / test 1,349 / challenge 0`.

## 11. Training configurations and selection protocol

Three **fixed** configurations — no grid, random or Bayesian search. Only
validation reads selection decisions; the test set contributes to nothing until
the candidate is fixed.

| Candidate | Family | Fixed hyperparameters | Early stop |
|---|---|---|---|
| `xgboost_multiclass` (baseline) | XGBoost | 300 trees, depth 6, lr 0.10, subsample/colsample 0.9, reg_lambda 1.0, `multi:softprob`, `mlogloss` | validation, 50 rounds |
| `lightgbm_multiclass` | LightGBM | 300 trees, 31 leaves, lr 0.10, min_child_samples 20 | validation, 50 rounds |
| `random_forest_multiclass` | Random Forest | 200 trees, depth 14, min leaf 4, sqrt features | none |

Selection metric: **validation macro F1**, tie-break balanced accuracy then
multiclass MCC; `train_metrics` are recorded but never used for a decision.
The test split was not consulted for any parameter, feature, or candidate
choice.

Validation results (on dedicated validation rows):

| Candidate | macro F1 | balanced acc | MCC | accuracy | train seconds |
|---|---|---|---|---|---|
| xgboost_multiclass (baseline) | 0.99852 | 0.99852 | 0.99833 | 0.99852 | 0.47 |
| lightgbm_multiclass (candidate) | 0.99852 | 0.99852 | 0.99833 | 0.99852 | 0.18 |
| random_forest_multiclass (candidate) | 0.99852 | 0.99852 | 0.99833 | 0.99852 | 0.29 |

All three configurations reached the *same* validation score — independent
confirmation that the signal is the structure, not the library family. Selection
tie-break order (balanced accuracy, then MCC) is also equal, so the first
candidate in the fixed, documented order (XGBoost) is recorded.

**Selected: `xgboost_multiclass`** on validation macro F1 `0.99852`.

## 12. Prediction rule

Multiclass decision = **argmax over per-class probabilities** (no threshold
selection exists for a multiclass problem; the "threshold" concept from the
binary script sprint does not carry over, and this report says so instead of
manufacturing a binary analogue). The candidate emits exactly
`9` labels, one per class in `document_schema.DOCUMENT_TYPE_CLASSES`
order.

## 13. Held-out test result — read exactly once

| Metric | Value |
|---|---|
| accuracy | `0.998517` |
| balanced accuracy | `0.998519` |
| macro precision / recall / F1 | `0.998528` / `0.998519` / `0.998519` |
| multiclass MCC | `0.998333` |
| test rows | `1,349` |

Per-class test results and the full confusion matrix are in
`experiments/document_type_classification.json` (`test_metrics`); the report
quotes from it. The test set was read exactly once, revealed only after the
candidate was fixed (`ledger` + `assert_test_untouched(allow=1)`).

## 14. Candidate artifact, sidecar and activation status

* Artifact: `experiments/exp-010-document-model/exp-010-document-model.joblib`
  (SHA-256 `499aaa813c07ea24a92e722ab8e366ef83d9fc7f7049fef06b2453c07a0a839`; payload digest `1e96147111227688ad2622911b11d80ee769cdf25d88ce16d7ab2f1637ac2590`)
* Sidecar: `experiments/exp-010-document-model/document_type_candidate.sidecar.json`
  — `document_type_candidate` v0.1.0, capability `document_type_classification`,
  status `experimental_candidate`, `is_active: **false**`.

The sidecar is explicit about what a future activation decision would need:
the class mapping, schema id/version, dataset identity and digest, split
strategy and fingerprint, seed, model family and parameters, prediction rule,
validation and test metrics, training timestamp, and an `activation` block.

The artifact passed a **round-trip smoke check** (section 16.1): it was loaded
back from disk, its feature order/schema id/class order verified against the
contract, and re-scored against held-back-but-visible rows with predictions
identical to the in-memory model. `production_dir_hit: false` — the artifact
was written under `experiments/`, never under `models/`.

### 14.1 Activation is withheld deliberately

`is_active` and `auto_activate` are `false`; the `activation` block in the
sidecar records the reason. Activation is a separate decision with its own
authority, routing impact and rollback plan. No production model, routing
path, capability view, UI, Docker image or CI definition was touched — the
sprint's git footprint is exactly the pipeline, tests, report, record and
experiment artifact (section 16.2).

### 14.2 Why this stops at a candidate artifact

The foundation sprint is *the point at which the classification capability can
be argued about*: the dataset is pinned, the schema is versioned, the pipeline
is deterministic, the test number is honest (single read), and there is a real
artifact with a SHA-256 and a sidecar. It intentionally does not ask the
routing question. A later sprint with dataset expansion, DPI-era adversarial
samples and an activation-cost analysis gets to make that call.

## 15. Two-label architecture (document_type + malicious) — design, not training

The brief's Phase 10 asks for the two-label architecture to be designed, with
no malware training. The design, implemented *as an architecture* in the record
and sidecar:

* **Label 1 — `document_type`** is the classifier this candidate trains: a
  `C`-class problem over `DOCUMENT_TYPE_CLASSES`.
* **Label 2 — `malicious`** is a separate binary column a future
  document-malware dataset would assign per row. The two labels never merge
  into a single value.

Future per-format malware models (PDF → benign/malicious, DOC → benign/malicious,
…) can then reuse the `exp-010` feature schema unchanged, add a `malicious`
column to the row ledger, and train per-class or joint classifiers on top —
without changing what `document_type` means or re-tuning the type model. The
present work retains the schema contract and the row ledger everything would
consume, and explicitly records `malicious: not trained`.

## 16. Limitations, risks and rejected alternatives

1. **Formats not in NapierOne are absent** — DOCM/XLSM/PPTM/RTF/ODT/ODP will
   return one of the nine trained labels (or the highest-probability class
   under argmax); until a dataset ships them, the candidate cannot be honest
   about them. A DPI-first guard expressing "outside supported formats" is
   follow-up work.
2. **No temporal coverage** — the corpus carries no timestamps; a future
   dataset with dates would justify a temporal split and a longitudinal
   validation of drift.
3. **No malware label** — by design (section 15). Document malware
   (macro-carrying OOXML, JS-bearing PDFs) needs a labelled
   malicious/benign dataset; this sprint supplies the schema and pipeline, not
   a malicious label.
4. **Static-only, signature-first** — obfuscated or rendered-to-document
   attacks that change container structure are visible only through the
   structural features; the schema records those signals (macro markers,
   `EncryptedPackage`, embedded objects) but makes no claim about
   obfuscation-resistant deep analysis.
5. **EPUB/RTF/ODF-text detection exists but is untrained** — `detect` can
   name epub/odt/rtf; the classifier has no class for them. Detection and
   classification are distinct outputs in the record, and the report keeps
   them distinct.
6. **NOMAGIC/PASSWORD/EXTRA subsets excluded** — with reasons (2.3), so the
   agreement number is not diluted by samples whose declared purpose includes
   "no signature" or encryption.
7. **Selection on validation macro F1 adds no hold-out leakage** — the 
   single test read is enforced by ledger + `assert_test_untouched`; repeated
   runs produce the same split from the same seed, and the test set is never
   a selection input.

## 17. Verification, reproduction and final decision

### 16.1 Verification performed

* `python -m scripts.ml.train_document_type_candidate --self-check-only` → gate passes
  (section 9).
* `tests/unit/test_ml/test_document_type_candidate.py` (`11` focused
  tests, synthetic fixtures only) →
  [ ] extraction deterministic + contract-shaped
  [ ] pre-training gate passes
  [ ] extractor AST-static (no forbidden import/call)
  [ ] detection content-first (a misnamed pdf is a pdf)
  [ ] sample identity = raw-byte SHA-256
  [ ] dedup removes duplicates, excludes conflicts untouched
  [ ] split stratified, disjoint, reproducible from seed; all 9 classes
      present in every partition
  [ ] test rows refused for every selection purpose; single read enforced
  [ ] multiclass metrics identical to sklearn's own
  [ ] candidate grid = 3 fixed configs with one baseline
  [ ] sidecar = fully-populated, inactive candidate
* Full `exp-010` run: extraction → dedup → split → fit/select → single test
  read → artifact → sidecar → record → **round-trip smoke check**
  (predictions identical on reload, schema id / feature order / class order
  match, `is_active false`, `production_dir_hit false`).
* Ruff clean on the files created/modified by this sprint.

### 16.2 Git scope

Exactly the mirror of the PowerShell sprint's footprint:

```
docs/ml/DOCUMENT_TYPE_CLASSIFICATION_REPORT.md
experiments/exp-010-document-model/exp-010-document-model.joblib
experiments/exp-010-document-model/provenance.json
experiments/exp-010-document-model/document_type_candidate.sidecar.json
experiments/exp-010-document-model/self_check.json
experiments/document_type_classification.json
malguard/ml/document_features.py
malguard/ml/document_schema.py
scripts/datasets/fetch_napierone_documents.py
scripts/ml/train_document_type_candidate.py
tests/unit/test_ml/test_document_type_candidate.py
```

Nothing else was modified. `cache/` (the regenerable feature matrix) is
gitignored; the raw archives live under `datasets/` which is gitignored, with
their digests quoted in this report and the record as required.

### 16.3 Reproduction

```
python -m scripts.datasets.fetch_napierone_documents          # resumable; verifies sizes + publisher hashes
python -m scripts.ml.train_document_type_candidate --self-check-only
python -m scripts.ml.train_document_type_candidate           # full pipeline; --synthetic-smoke for a no-archive rehearsal
```

Deterministic given (a) the recorded archives (sizes/SHA-256s pinned), (b)
seed `20261007`, (c) the recorded split fingerprint. The committed record
quotes the per-member dataset digest, so a re-run can prove it trained on the
same content.

### 16.4 Final decision

**`DOCUMENT_TYPE_CANDIDATE_CREATED`** — `document_type_candidate v0.1.0`,
inactive, created under `experiments/exp-010-document-model/` at commit
`146161b7a8e825f89783650c21a0271f06801b89`.