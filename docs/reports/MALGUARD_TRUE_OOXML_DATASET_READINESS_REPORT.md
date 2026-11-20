# MalGuard — True OOXML Dataset Readiness Report

**Report date:** 2026-11-18
**Status:** Read-only audit complete
**Scope:** Genuine, structurally validated DOCX, DOCM, XLSX and XLSM content in the acquired MalGuard datasets, and whether it supports dedicated Word/Excel ML models.
**Companion artifacts:**
- `experiments/true_ooxml_dataset_readiness/format_inventory.json`
- `experiments/true_ooxml_dataset_readiness/label_distribution.json`
- `experiments/true_ooxml_dataset_readiness/training_eligibility.json`

---

## 1. Answer first

| Question | Verdict |
|---|---|
| Do the datasets contain enough genuine, structurally validated **DOCX** samples to justify a dedicated DOCX model? | **NO** — Insufficient data |
| Do the datasets contain enough genuine, structurally validated **XLSX** samples to justify a dedicated XLSX model? | **PARTIALLY** — Potentially usable, below the official gate |
| DOCM | **NO** for two-class use — 3 benign samples |
| XLSM | **NO** for two-class use — 20 benign samples, and an XLM macro blind spot |
| First format to pursue | **XLSX** |

These are not four buckets of one “OOXML” class. Each is a separate structural format with its own macro profile, label base and extractor behaviour. The four-format total is 24,215 corpus entries and 24,051 unique SHA-256 values, but that sum is **not** a model-ready count and is never used below as a substitute for a per-format decision.

---

## 2. What was inspected

### 2.1 Sources

| Source | Location | What it is |
|---|---|---|
| CIC-Trap4Phish 2025 | `I:\dataset CIC_Trap4Phish_2025_Dataset` | Source-labelled benign and malicious Word/Excel corpus |
| Govdocs1 pilot | `E:\MalGuard_Datasets\Govdocs1_Pilot_10GiB` | Govdocs1 extracted files plus quarantine; no ground truth |
| Govdocs1 macro-benign follow-up | `E:\MalGuard_Datasets\Govdocs1_MacroBenign_Followup` | Apache POI test data and Zenodo macro-enabled assets |
| MalwareBazaar OOXML | `D:\MalGuard\datasets\malwarebazaar_ooxml` | MalwareBazaar samples tagged as Office/OOXML |
| NapierOne | `D:\MalGuard\datasets\napierone_documents` | Benign DOCX/XLSX corpus |
| DikeDataset OLE subset | `D:\MalGuard\datasets\dike_ole` | Acquired as legacy OLE; content inspection found genuine OOXML inside |
| Contagio CLEAN_MIX | `D:\MalGuard\datasets\contagio_documents\raw` | 16,800-clean / 11,960-malicious archive; inner ZIP is password-protected |
| Acceptance fixtures | `E:\MalGuard-data\ooxml_real_file_acceptance` | Validator fixtures; excluded from corpus counts |
| Repo manifests and experiments | `D:\MalGuard` | CIC manifest/features/models/splits, office_shared cache, exp-014, Govdocs pilot results, runtime extractor |

The starting point was `docs/reports/MALGUARD_OFFICE_DATASET_PROVENANCE_AUDIT.md` (SHA-256 `34cfd64c8a1e29e5e4bd4073506bb4e58081a8487d1f6c6a174aa93c1945012d`). Broad provenance work was not repeated; this audit re-derived structure from file content.

### 2.2 Structural validator

A bounded, read-only validator was built at `C:\Users\Ibrahim\AppData\Local\Temp\opencode\ooxml_audit\ooxml_validate.py` (SHA-256 `337b06f42f5f57e3db346c23b8017600de6132d8cc74c4037091ea8211dbab25`). It:

1. Reads the file header and the ZIP central directory only.
2. Rejects CFB/OLE (`D0 CF 11 E0 A1 B1 1A E1`) as `legacy_cfb`, regardless of extension.
3. Reads `[Content_Types].xml` case-insensitively, capped at 2 MiB.
4. Requires a declared main part: `word/document.xml` or `xl/workbook.xml`, matched against the exact content type, with a `Default Extension="xml"` fallback for non-standard POI fixtures.
5. Separates XLSB by `xl/workbook.bin`, and keeps DOTM, DOTX, XLAM, XLTX, XLTM, PPTX/PPTM and ODF out of the four target formats.
6. Records macro payload from `vbaProject.bin`, `vbaData.xml` and `xl/macrosheets/`, without opening or executing any macro.
7. Never parses document bodies, embedded objects or ActiveX payloads.

Structural validity means “this is a well-formed OPC package with the declared main part”, not “this document has meaningful content”. That distinction matters for the large benign pools below.

### 2.3 Counting rules

- **Entries** are file occurrences.
- **Unique** is distinct SHA-256 over full file bytes.
- **Exact duplicate extras** = entries minus unique. They are reported, never silently dropped.
- **Cross-dataset duplicates** are retained once, attributed by a fixed CIC-first priority; local per-source unique counts are also reported.
- Labels come from source provenance only. No label is inferred from a filename or extension.
- Acceptance fixtures are excluded from all corpus counts.

A full scan of 40,379 source entries plus 1,971 Dike `.ole` entries produced 42,350 entries and 39,851 unique hashes including fixtures; excluding 35 fixtures gives 42,315 entries and 39,829 unique hashes.

### 2.4 Read-only guarantee

No dataset file was downloaded, moved, renamed, deleted, extracted over, or executed. No macro was opened. No extractor, feature schema, threshold, activation state or model was modified. The only new repository content is this report and the three JSON artifacts under `experiments/true_ooxml_dataset_readiness/`.

---

## 3. Inventory: extension versus structure

### 3.1 Extension buckets (inventory only, not classification)

| Extension | Entries | Unique | What it actually contains |
|---|---:|---:|---|
| `.docx` | 19,735 | 17,663 | 11,499 genuine DOCX entries, 8,193 CFB, 16 malformed, 2 unknown, 25 fixtures |
| `.docm` | 109 | 109 | 103 genuine DOCM, 1 CFB, 5 fixtures |
| `.xlsx` | 20,160 | 20,154 | 11,650 genuine XLSX, 466 other genuine OOXML, 1,671 CFB, 6,348 XLSB/XLAM/XLTX, 19 malformed, 1 unknown, 5 fixtures |
| `.xlsm` | 29 | 29 | 29 genuine XLSM |
| `.doc` | 346 | 260 | 300 DOCM, 41 DOCX, 5 DOTM entries |
| `.ole` | 1,971 | 1,971 | 1,774 legacy CFB, 127 genuine Word/Excel OOXML, 26 PPTX, 4 XLSB, 40 RTF |

The `.doc` and `.ole` rows are included because they contain genuine target structures. Counting by extension alone would have missed 41 DOCX, 300 DOCM (226 unique), 465 XLSM and the Dike OOXML entirely.

One `.docx` fixture is byte-identical to a corpus sample, so the `.docx` unique column is a de-duplicated total, not a strict sum of corpus unique plus fixture unique.

### 3.2 Structural classes inside each extension

| Extension | Genuine target | Genuine other | CFB mislabeled | Malformed | Other type | Unknown |
|---|---:|---:|---:|---:|---:|---:|
| `.docx` entries | 11,499 | 0 | 8,193 | 16 | 0 | 2 |
| `.docx` unique | 11,442 | 0 | 6,193 | 14 | 0 | 2 |
| `.docm` entries | 103 | 0 | 1 | 0 | 0 | 0 |
| `.docm` unique | 103 | 0 | 1 | 0 | 0 | 0 |
| `.xlsx` entries | 11,650 | 466 | 1,671 | 19 | 6,348 | 1 |
| `.xlsx` unique | 11,645 | 466 | 1,671 | 18 | 6,348 | 1 |
| `.xlsm` entries | 29 | 0 | 0 | 0 | 0 | 0 |
| `.xlsm` unique | 29 | 0 | 0 | 0 | 0 | 0 |

The 466 “genuine other” files under `.xlsx` are 465 XLSM and 1 DOCX. The 6,348 “other type” files are 6,171 XLSB, 176 XLAM and 1 XLTX. These are exactly the files that would inflate an extension-based XLSX count.

### 3.3 Reclassification findings that change the answer

- **300 DOCM and 41 DOCX are named `.doc`.** The CIC malicious Word set is structurally macro-enabled OOXML, not legacy `.doc`.
- **465 XLSM are named `.xlsx`.** All are CIC malicious workbooks. An extension count would have reported them as XLSX.
- **1 DOCX is named `.xlsx`.**
- **Dike `.ole` contains 127 genuine Word/Excel OOXML entries:** 18 DOCX, 71 DOCM, 25 XLSX, 13 XLSM. After CIC dedupe, 109 are new.
- **8,193 `.docx`-named and 1,671 `.xlsx`-named files are CFB**, not OOXML. This is the single largest source of false OOXML counts.

---

## 4. DOCX — genuine but malicious-starved

### 4.1 Exact inventory

| Metric | Value |
|---|---:|
| Corpus entries | 11,559 |
| Unique SHA-256 | 11,491 |
| Exact duplicate extras | 68 (67 within-source, 1 cross-dataset) |
| Labels (unique) | 11,276 benign, 126 provisional, 31 suspicious, 58 malicious |
| Main content type | `application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml` (all) |
| Macro payload | 0 DOCX with VBA; no `docx_macro_payload` class |

### 4.2 Per-source counts (local and CIC-first attributed)

| Source | Entries | Local unique | Attributed unique | Labels (attributed) |
|---|---:|---:|---:|---|
| CIC-Trap4Phish 2025 | 10,238 | 10,179 | 10,179 | 10,148 benign, 31 malicious |
| Govdocs1 pilot | 162 | 157 | 157 | 126 provisional, 31 suspicious |
| Govdocs1 follow-up | 116 | 115 | 115 | 115 benign |
| MalwareBazaar | 25 | 25 | 25 | 25 malicious |
| NapierOne | 1,000 | 998 | 998 | 998 benign |
| Dike | 18 | 18 | 17 | 15 benign, 2 malicious |
| **Total** | **11,559** | **11,492** | **11,491** | **11,276 / 126 / 31 / 58** |

The 1-file gap between 11,492 local unique slots and 11,491 attributed unique is one CIC↔Dike duplicate.

The 31 CIC malicious DOCX are named `.doc`; the 10,148 CIC benign DOCX are named `.docx`. The label is a source label, not a filename inference.

### 4.3 Why this is not enough

The raw benign count (11,276) passes the 700 gate, but it is not 11,276 independent real-world documents:

- **10,148** are CIC benign.
- Of 10,194 readable CIC benign DOCX entries, **9,622** share creator `python-docx` and application `Microsoft Macintosh Word` — one synthetic generator cluster. The corpus-wide app version is dominated by 14.0000 (9,727/10,194).
- The cluster alone is **9,622/11,276 = 85.3%** of the DOCX benign pool. exp-014 capped synthetic benign at **10%**, so the raw benign total fails that gate by 8.5× and cannot be counted at face value.
- Excluding CIC, strict benign is **1,128** (Follow-up 115 + NapierOne 998 + Dike 15). Including the 126 provisional Govdocs candidates gives **1,254**.
- Malicious is **58 total**: 31 CIC + 25 MalwareBazaar + 2 Dike. High-confidence malicious is **56** (CIC + MalwareBazaar).
- The dedicated OOXML attempt (exp-014) required 700 malicious per format. DOCX is **642 short** (58 vs 700) and 12.5× below the gate on high-confidence support.

A 58-positive class is not a sufficient basis for a dedicated two-class model, even with 1,128 independent benign files. The benign side is usable; the malicious side is not.

**Decision: Insufficient data — NO.**

---

## 5. DOCM — rich malicious, almost no benign

### 5.1 Exact inventory

| Metric | Value |
|---|---:|
| Corpus entries | 474 |
| Unique SHA-256 | 385 |
| Exact duplicate extras | 89 (74 within-source, 15 cross-dataset) |
| Labels (unique) | 3 benign, 382 malicious |
| Main content type | `application/vnd.ms-word.document.macroenabled.main+xml` (all 385 unique) |
| Macro payload (unique) | 383 VBA-only, 2 none |

### 5.2 Per-source counts

| Source | Entries | Local unique | Attributed unique | Labels (attributed) |
|---|---:|---:|---:|---|
| CIC-Trap4Phish 2025 | 300 | 226 | 226 | 226 malicious |
| Govdocs1 follow-up | 3 | 3 | 3 | 3 benign |
| MalwareBazaar | 100 | 100 | 100 | 100 malicious |
| Dike | 71 | 71 | 56 | 56 malicious |
| **Total** | **474** | **400** | **385** | **3 benign, 382 malicious** |

The 15-file gap is CIC↔Dike duplication. All 226 CIC DOCM are named `.doc`; all are source-labelled malicious.

### 5.3 Why this is not enough

- There are **3 benign DOCM** in the entire corpus. Two-class training is impossible.
- High-confidence malicious is **326** (226 CIC + 100 MalwareBazaar), plus 56 medium-confidence Dike.
- The clean test sets are **35** (CIC) and **28** (office_shared), both below 100.
- Two unique DOCM declare the macro-enabled main type but have **no VBA part**. Macro presence cannot be assumed from content type alone.

**Decision: Insufficient data — NO for two-class use.** The malicious corpus is valuable for malicious-only characterization and extractor work, not for a benign/malicious model.

---

## 6. XLSX — the only format above the pilot floor

### 6.1 Exact inventory

| Metric | Value |
|---|---:|
| Corpus entries | 11,675 |
| Unique SHA-256 | 11,669 |
| Exact duplicate extras | 6 (5 within-source, 1 cross-dataset) |
| Labels (unique) | 11,349 benign, 24 provisional, 10 suspicious, 286 malicious |
| Main content type | `application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml` (all) |
| Macro payload | 0 XLSX with VBA; macro-enabled workbooks are XLSM by content type |

### 6.2 Per-source counts

| Source | Entries | Local unique | Attributed unique | Labels (attributed) |
|---|---:|---:|---:|---|
| CIC-Trap4Phish 2025 | 10,279 | 10,279 | 10,279 | 10,000 benign, 279 malicious |
| Govdocs1 pilot | 35 | 34 | 34 | 24 provisional, 10 suspicious |
| Govdocs1 follow-up | 335 | 333 | 333 | 333 benign |
| MalwareBazaar | 1 | 1 | 1 | 1 malicious |
| NapierOne | 1,000 | 998 | 998 | 998 benign |
| Dike | 25 | 25 | 24 | 18 benign, 6 malicious |
| **Total** | **11,675** | **11,670** | **11,669** | **11,349 / 24 / 10 / 286** |

The 1-file gap is one CIC↔Dike duplicate.

### 6.3 Support and shortfall

- **Malicious: 286** (279 CIC + 1 MalwareBazaar + 6 Dike). High-confidence: **280** (CIC + MalwareBazaar). Medium-confidence Dike: 6.
- **Benign: 11,349**, but 10,000 are CIC. The CIC benign XLSX pool is template-identical: all 10,000 share application `Microsoft Excel`, version `12.0000`, and no creator. It is not proven synthetic, but it has no meaningful diversity; even excluding the entire CIC block, **1,349 independent benign** remain above the 700 count.
- **Independent benign:** 1,349 strict (Follow-up 333 + NapierOne 998 + Dike 18), or **1,373** including the 24 provisional Govdocs candidates. The 10 suspicious files are excluded from benign.
- The clean CIC test set is **1,537** (1,500 benign, 37 malicious).
- exp-014's 700/700 gate is unmet on malicious: **286 vs 700, 414 short (40.9% of the gate)**. DOCX has only 8.3% of the gate (58/700), which is why the two formats are not equivalent despite both failing the same numeric gate.

XLSX passes the audit's pilot floor (≥250 high-confidence malicious, ≥1,000 independent benign, ≥100 test) and fails the production gate. That is precisely “potentially usable”, not “ready”.

**Decision: Potentially usable — PARTIALLY.**

---

## 7. XLSM — malicious-rich, benign-poor, XLM-heavy

### 7.1 Exact inventory

| Metric | Value |
|---|---:|
| Corpus entries | 507 |
| Unique SHA-256 | 506 |
| Exact duplicate extras | 1 (cross-dataset) |
| Labels (unique) | 20 benign, 486 malicious |
| Main content type | `application/vnd.ms-excel.sheet.macroenabled.main+xml` (all 506) |
| Macro composition (unique) | 420 XLM-only, 75 VBA-only, 3 both, 8 none |

### 7.2 Per-source counts

| Source | Entries | Local unique | Attributed unique | Labels (attributed) |
|---|---:|---:|---:|---|
| CIC-Trap4Phish 2025 | 465 | 465 | 465 | 465 malicious |
| Govdocs1 follow-up | 19 | 19 | 19 | 19 benign |
| MalwareBazaar | 10 | 10 | 10 | 10 malicious |
| Dike | 13 | 13 | 12 | 1 benign, 11 malicious |
| **Total** | **507** | **507** | **506** | **20 benign, 486 malicious** |

All 465 CIC XLSM are named `.xlsx`. They are correctly XLSM by content type and must not be counted as XLSX.

### 7.3 Why this is not enough

- Only **20 benign XLSM** (19 Follow-up + 1 Dike). Two-class training is impossible.
- High-confidence malicious is **475** (465 CIC + 10 MalwareBazaar), plus 11 Dike medium-confidence.
- **420 of 506 unique XLSM are XLM-only macro sheets.** The runtime extractor reports `has_vba_project=False` for these; a VBA-centric feature set would miss 83% of the class.
- **8 unique XLSM** have neither VBA nor a macrosheet despite the macro-enabled content type.
- Test sets are **72** (CIC) and **5** (office_shared), below 100.

**Decision: Insufficient data — NO for two-class use.** XLSM is a malicious-only research corpus until a benign base and XLM-aware extraction exist.

---

## 8. Label distribution and provenance quality

### 8.1 Unique labels by format

| Format | Benign | Provisional | Suspicious | Malicious | Total |
|---|---:|---:|---:|---:|---:|
| DOCX | 11,276 | 126 | 31 | 58 | 11,491 |
| DOCM | 3 | 0 | 0 | 382 | 385 |
| XLSX | 11,349 | 24 | 10 | 286 | 11,669 |
| XLSM | 20 | 0 | 0 | 486 | 506 |

### 8.2 Confidence tiers

| Format | High-confidence malicious | Medium-confidence Dike | Independent benign (strict) | Independent benign incl. provisional |
|---|---:|---:|---:|---:|
| DOCX | 56 (31 CIC + 25 MB) | 2 | 1,128 | 1,254 |
| DOCM | 326 (226 CIC + 100 MB) | 56 | 3 | 3 |
| XLSX | 280 (279 CIC + 1 MB) | 6 | 1,349 | 1,373 |
| XLSM | 475 (465 CIC + 10 MB) | 11 | 20 | 20 |

“Independent” means non-CIC. It does not mean independently malware-scanned: Follow-up is presumed benign public test data, NapierOne is a benign corpus, and Dike benign is folder membership.

### 8.3 Provenance caveats that directly affect training

- **CIC benign DOCX is one generator cluster.** 9,622 of 10,194 readable entries share `python-docx` / `Microsoft Macintosh Word`; the corpus-wide app version is dominated by 14.0000 (9,727/10,194). That is 85.3% of the DOCX benign pool and exceeds exp-014's 10% synthetic cap by 8.5×. A random split will leak generator artefacts, not learn document structure.
- **CIC benign XLSX is template-identical.** 10,000/10,000 use `Microsoft Excel` 12.0000 with no creator. There is no meaningful benign diversity in that block.
- **Follow-up benign is more diverse.** 108 readable DOCX span 14 applications and 48 creators; 323 readable XLSX span 20 applications and 143 creators.
- **Govdocs pilot is provisional.** 126 DOCX and 24 XLSX are “provisional benign candidates”; 31 DOCX and 10 XLSX are “suspicious”. Neither is strict benign.
- **Dike malicious is medium confidence.** The OOXML subset's VirusTotal-weighted malice ranges are DOCX 0.624–0.673, DOCM 0.544–0.707, XLSX 0.510–0.684, XLSM 0.593–0.750, all below the 0.8 HIGH threshold. They are counted but never merged into high-confidence totals.
- **No label was inferred from a filename or extension.** CIC’s 31 malicious DOCX and 226 DOCM are named `.doc`; CIC’s 465 XLSM are named `.xlsx`.

---

## 9. Deduplication

| Format | Entries | Unique | Duplicate extras | Within-source | Cross-dataset |
|---|---:|---:|---:|---:|---:|
| DOCX | 11,559 | 11,491 | 68 | 67 | 1 |
| DOCM | 474 | 385 | 89 | 74 | 15 |
| XLSX | 11,675 | 11,669 | 6 | 5 | 1 |
| XLSM | 507 | 506 | 1 | 0 | 1 |
| **Total** | **24,215** | **24,051** | **164** | **146** | **18** |

- All **18** cross-dataset duplicate groups are **CIC↔Dike** and all are malicious.
- Dike contributes **127** genuine Word/Excel OOXML entries locally; **109** remain after CIC dedupe.
- The DOCX 68 extras do **not** include the 2,000 duplicates in the `.docx`-named CFB class. Those are a separate excluded class.
- Within-source duplicates are concentrated in CIC (DOCM 74, DOCX 67) and Dike; XLSX/XLSM are nearly duplicate-free.

Dedupe is exact: SHA-256 over the full file, not a filename or size heuristic.

---

## 10. CFB recheck: the 6,191 and 1,664 claims

### 10.1 `.docx`-named CFB

| Metric | CIC | Global (all sources) |
|---|---:|---:|
| Entries | 8,191 | 8,193 |
| Unique | **6,191** | 6,193 |
| Exact duplicate extras | 2,000 | 2,000 |
| Labels | 6,191 malicious | 6,191 malicious, 2 benign |

**6,191 is confirmed** — as a **unique** count. 8,191 is the entry count because 2,000 files are exact duplicates. The two additional global benign files are Follow-up samples. None is OOXML.

### 10.2 `.xlsx`-named CFB

| Metric | CIC | Global (all sources) |
|---|---:|---:|
| Entries | 1,665 | 1,671 |
| Unique | **1,665** | 1,671 |
| Labels | 1,665 malicious | 1,666 malicious, 3 benign, 2 provisional |

The alleged **1,664 is one short**. Content inspection finds **1,665** unique CIC `.xlsx`-named CFB entries, all malicious. The structural conclusion is unchanged: these are CFB, not XLSX.

### 10.3 All OOXML-named CFB

| Metric | Entries | Unique |
|---|---:|---:|
| `.docx`-named | 8,193 | 6,193 |
| `.docm`-named | 1 | 1 |
| `.xlsx`-named | 1,671 | 1,671 |
| **Total** | **9,865** | **7,865** |

Labels across the 7,865 unique: 7,857 malicious, 6 benign, 2 provisional. CIC alone contributes 9,856 entries / 7,856 unique, all malicious.

**6,171 is CIC XLSB**, a different format, and is the likely source of the 6,191 confusion. XLSB is not CFB and not XLSX. None of the 9,865 CFB entries is counted as genuine OOXML anywhere in this report.

---

## 11. Exclusions and why

| Category | Entries | Unique | Reason | Treatment |
|---|---:|---:|---|---|
| CFB with OOXML extension | 9,865 | 7,865 | OLE/CFB container, no OPC package | Excluded from genuine; negative/robustness class only |
| Malformed DOCX | 16 | 14 | 13 bad ZIP + 3 empty (1 unique) | Excluded |
| Malformed XLSX | 19 | 18 | Bad ZIP central directory | Excluded |
| Unknown | 3 | 3 | No recognised magic | Excluded |
| XLSB | 6,175 | 6,175 | `xl/workbook.bin`, binary workbook | Excluded from XLSX; must not become XLSM |
| XLAM | 176 | 176 | Excel add-in main part | Excluded from XLSX/XLSM |
| DOTM | 5 | 3 | Word macro template | Other OOXML |
| XLTX | 1 | 1 | Excel template | Other OOXML |
| PPTX | 26 | 26 | PresentationML | Out of scope |
| RTF | 40 | 40 | RTF content under `.ole` names | Out of scope |
| Contagio CLEAN_MIX inner members | 172 | — | Inner ZIP password-protected; 89 `.xlsx` + 83 `.docx` names only | Unvalidated benign-only exclusion |
| Acceptance fixtures | 35 | 23 | Validator fixtures | Excluded from corpus |
| Govdocs pilot quarantine | 41 | 41 | 31 DOCX + 10 XLSX “suspicious”, no ground truth | Suspicious, never strict benign |
| Dike malicious OOXML (local; 75 after CIC dedupe) | 93 | 93 | VT-weighted malice 0.510–0.750 < 0.8 | Counted, flagged medium confidence |

Contagio details: outer archive `contagio_16800_clean_11960_malicious.zip` is 1,152,969,495 bytes with SHA-256 `8a4dcc72c10219261ad8d41055b4236fd039c79b45cd3367bca7d42d3f3f7040`. The outer listing shows 172 OOXML-named members, but the inner archive is encrypted. They are recorded, not guessed at, and not counted.

---

## 12. Training funnel: acquired → validated → deduplicated → extracted → trained → unused

### 12.1 Per-format funnel

| Format | Genuine entries | Unique after SHA-256 | Feature-extracted | Training-exposed union | Held-out test only | Never extracted | Never in training |
|---|---:|---:|---:|---:|---:|---:|---:|
| DOCX | 11,559 | 11,491 | 11,219 | 9,536 | 1,683 | 272 | 1,955 |
| DOCM | 474 | 385 | 382 | 324 | 58 | 3 | 61 |
| XLSX | 11,675 | 11,669 | 11,302 | 9,610 | 1,692 | 367 | 2,059 |
| XLSM | 507 | 506 | 487 | 410 | 77 | 19 | 96 |

“Training-exposed union” is exposure to mixed/shared experiments, not a dedicated per-format model. “Never in training” = never extracted + held-out test only. Test-only samples were evaluated against, not fitted on.

### 12.2 Exposure detail

**DOCX — 9,536 exposed (9,485 benign, 51 malicious)**
- CIC train/validation combined: 8,652 (8,625 benign, 27 malicious)
- CIC test: 1,527 (1,523 benign, 4 malicious)
- office_shared membership: 1,041 (731 train / 154 val / 156 test)
- Overlap with CIC: 1
- Union: 8,652 + 885 − 1 = 9,536
- Test-only: 1,683 (1,676 benign, 7 malicious)
- Never extracted: 272 = 115 Follow-up benign + 126 provisional + 31 suspicious

**DOCM — 324 exposed (all malicious)**
- CIC train/validation: 191; CIC test: 35
- office_shared: 171 (117 / 26 / 28); overlap 15
- Union: 191 + 143 − 10 = 324
- Test-only: 58 (all malicious)
- Never extracted: 3 benign

**XLSX — 9,610 exposed (9,362 benign, 248 malicious)**
- CIC train/validation: 8,742 (8,500 benign, 242 malicious)
- CIC test: 1,537 (1,500 benign, 37 malicious)
- office_shared: 1,024 (715 / 154 / 155); overlap 1
- Union: 8,742 + 869 − 1 = 9,610
- Test-only: 1,692 (1,654 benign, 38 malicious)
- Never extracted: 367 = 333 Follow-up benign + 24 provisional + 10 suspicious

**XLSM — 410 exposed (409 malicious, 1 benign)**
- CIC train/validation: 393; CIC test: 72
- office_shared: 23 (14 / 4 / 5); overlap 1
- Union: 393 + 18 − 1 = 410
- Test-only: 77 (all malicious)
- Never extracted: 19 benign

### 12.3 Available but unused

| Format | Never extracted | Test-only (not trained) | Total never in training | Never-extracted independent benign |
|---|---:|---:|---:|---:|
| DOCX | 272 | 1,683 | 1,955 | 272 (115 strict + 126 provisional + 31 suspicious) |
| DOCM | 3 | 58 | 61 | 3 |
| XLSX | 367 | 1,692 | 2,059 | 367 (333 strict + 24 provisional + 10 suspicious) |
| XLSM | 19 | 77 | 96 | 19 |

This is the practical reserve. For DOCX and XLSX it is dominated by benign files, which does not fix the malicious shortage. For DOCM/XLSM the reserve is almost entirely malicious, which does not fix the benign shortage.

---

## 13. Did DOCX/XLSX rows enter existing Office experiments?

Yes — into shared/mixed experiments, never into a dedicated DOCX or XLSX model.

### 13.1 `office_shared_candidate v0.3.0`

| Property | Value |
|---|---|
| Artifact | `experiments/powerpoint_office_ml/office_shared_candidate_v0.3.0.sidecar.json` |
| Model | LightGBM binary, 89 features, schema `document_malware` |
| Target analyzer | `powerpoint_ooxml` |
| Active | No (`evaluated_not_serving`) |
| Training rows | 9,953 (7,568 benign, 2,385 malicious) |
| Genuine OOXML membership | DOCX 1,041, DOCM 171, XLSX 1,024, XLSM 23 |
| Split (DOCX) | 731 train / 154 val / 156 test |
| Split (DOCM) | 117 / 26 / 28 |
| Split (XLSX) | 715 / 154 / 155 |
| Split (XLSM) | 14 / 4 / 5 |

The model's provenance lists PowerPoint sources, NapierOne DOCX/XLSX, MalwareBazaar and Dike. DOCX and XLSX rows therefore did enter its training matrix. But it is a **shared PowerPoint-targeted model**, not a DOCX/XLSX model. Its recorded test MCC 0.9747, FPR 0.00525 and recall 0.9781 are `evidence_class: C`, scope “not recorded”, never independently reproduced. They must not be cited as DOCX/XLSX performance.

### 13.2 `ooxml_candidate v0.1.0`

`experiments/exp-014-office-ooxml/evaluation/candidate_readiness.json` records:

- Status `TRAINING_BLOCKED_INSUFFICIENT_DATA`
- 87 features, schema `ooxml_v0.1.0`
- `is_active: false`
- Stale inventory of 150 benign / 10 malicious
- No artifact

The dedicated cOOXML attempt never trained. Its official gate is 700 benign, 700 malicious and 100 test per format, plus a 10% synthetic-benign cap, six-format coverage and HIGH label confidence. That gate is used in this report.

### 13.3 CIC mixed Word/Excel candidates

- `cic_trap4phish_word_candidate`: 89 features, inactive, experimental. Trained on the mixed CIC Word pool (legacy `.doc` + DOCX + DOCM), not DOCX-specific. Test F1 1.0 is a mixed-pool CIC-only result.
- `cic_trap4phish_excel_candidate`: 89 features, inactive, experimental. Trained on the mixed CIC Excel pool (legacy `.xls` + XLSX + XLSM), not XLSX-specific. Test F1 0.9990.

### 13.4 Legacy models are not OOXML models

`word_candidate_v0.3.0` targets `legacy_word` (`.doc` CFB) and `excel_candidate_v0.3.0` targets `legacy_office` (`.xls` CFB). The serving branch explicitly excludes `.docx`/`.docm` from the legacy Word route and only routes `.doc`/`.xls` there. They do not make DOCX/XLSX “served”.

### 13.5 Govdocs XLSX probe

`experiments/govdocs1_pilot/training_results.json` records `ooxml_excel_fpr_probe_only` with status `NOT_TRAINED_ONLY_37_BENIGN`. The only numeric result is an exp-011 FPR of **0.0833333** on **24** Govdocs XLSX. No XLSX model was trained.

**Conclusion:** DOCX and XLSX rows were feature-extracted and entered shared/mixed experiments, but **no dedicated DOCX or XLSX model exists or was trained**. There is also no active serving path for Word or Excel OOXML.

---

## 14. Split integrity

### 14.1 CIC

- The CIC split iterated a Python `set`. Only persisted test SHA lists are exact.
- Train/validation membership is **not recoverable**; the audit reports train/validation as a combined block only.
- Word pool test: 2,655, of which 1,093 do not match a genuine DOCX/DOCM.
- Excel pool test: 3,001, of which 1,392 do not match a genuine XLSX/XLSM.
- DOCX: test 1,527 (1,523 benign / 4 malicious), trainval 8,652 (8,625 / 27).
- DOCM: test 35, trainval 191 (all malicious).
- XLSX: test 1,537 (1,500 / 37), trainval 8,742 (8,500 / 242).
- XLSM: test 72, trainval 393 (all malicious).

### 14.2 Cross-experiment overlap

| Format | CIC test in office_shared trainval | CIC trainval in office_shared test | CIC test in office_shared test | CIC trainval in office_shared trainval |
|---|---:|---:|---:|---:|
| DOCX | 0 | 0 | 0 | 1 |
| DOCM | **2** | **2** | **1** | **10** |
| XLSX | 0 | 0 | 0 | 1 |
| XLSM | 0 | 0 | 0 | 1 |

DOCM has 15 genuine cross-split contacts; the other formats have 1 each. These are pre-existing overlaps between the CIC and office_shared experiments, not introduced by this audit. Any future model must resolve them before claiming a clean evaluation.

---

## 15. Extractor compatibility: six questions

The runtime extractor is `malguard/analyzers/ooxml/features.py` (28 keys, SHA-256 `c6ff6f23…`). The training extractor is `malguard/ml/document_malware_features.py` (89 keys, schema `21ea8c11811f05a1`, SHA-256 `d02d21a5…`). No schema or extractor was modified.

### Q1. Does the runtime extractor emit the feature vector the Office models were trained on?

**No.** Runtime emits **28 keys**. `document_malware` consumes **88 measured keys plus `document_type_code` = 89**. `malguard/ml/compatibility.py` defines no `ooxml` contract. There is no adapter and no shared schema ID.

### Q2. Does the runtime detector recognise genuine DOCX/DOCM/XLSX/XLSM as OOXML?

**Yes, but more permissively than this audit.** `_confirm_ooxml` accepts any OPC ZIP containing a `word/`, `xl/` or `ppt/` prefix. It does not require `[Content_Types].xml` or a declared main part. A synthetic incomplete DOCX was detected as `ooxml`/`docx` by the runtime detector even though the audit validator classifies it as incomplete.

### Q3. Does it distinguish DOCX, DOCM, XLSX, XLSM, XLSB and XLAM correctly?

**Partially.**
- DOCX/DOCM/XLSX/XLSM subtype detection from content type works.
- **XLSB named `.xlsx` → `subtype=xlsm`.**
- **XLAM named `.xlsx` → `subtype=xlsm`.**
- A DOTM named `.doc` is `detected=unknown` while `subtype=docm`.
- `.12` macro content types map to docm/xlsm.

### Q4. Does it detect the macro payloads present in DOCM/XLSM?

**VBA yes; XLM-only no.**
- 472 of 474 DOCM entries are VBA-only; 2 have no VBA part.
- 420 of 506 unique XLSM are **XLM-only** and get `has_vba_project=False`.
- 75 are VBA-only, 3 both, 8 neither.
- An XLM-only sample can therefore look macro-free to a VBA-centric feature set.

### Q5. Can an existing active model score DOCX/XLSX today?

**No.** `_predict_pptx_ooxml` withholds ML for any package that is not PresentationML. The legacy Word/Excel routes explicitly exclude `.docx`/`.docm` and only accept `.doc`/`.xls` CFB. There is no active DOCX, XLSX, DOCM or XLSM model. `office_shared v0.3.0` is inactive; `pptx_candidate v0.6.0` is active only for PowerPoint.

### Q6. Is there a supported adapter from the training vectors to the runtime extractor?

**No.** The two implementations have different keys, different extraction logic and no compatibility contract. A new adapter or a single canonical extractor is required before any 89-key model can score runtime files. That is a prerequisite, not a training-data issue.

**Compatibility verdict:** usable for structural triage and package-level signals; not model-compatible, not XLM-aware, and not a serving path for Word/Excel.

---

## 16. Readiness decisions

### 16.1 Against the official exp-014 gate

| Format | ≥700 benign | ≥700 malicious | ≥100 test | ≤10% synthetic benign | Result |
|---|---|---|---|---|---|
| DOCX | Pass (1,128 independent) | **Fail (58; 56 high)** | Pass (1,527) | **Fail (85.3% python-docx cluster)** | Not ready |
| DOCM | **Fail (3)** | **Fail (382; 326 high)** | **Fail (35)** | n/a (fails count first) | Not ready |
| XLSX | Pass (1,349 independent) | **Fail (286; 280 high)** | Pass (1,537) | Not proven synthetic; 1,349 independent remain | Not ready |
| XLSM | **Fail (20)** | **Fail (486; 475 high)** | **Fail (72)** | n/a (fails count first) | Not ready |

No format is Ready. XLSX is the only format that fails a single official gate (malicious count); DOCX fails both the malicious count and the 10% synthetic-benign cap. DOCM and XLSM fail the benign-count and test-size gates.

The official gate also requires all six formats covered and HIGH label confidence. PPTX/PPTM are outside this audit, so six-format coverage is unmet by construction. Dike's medium-confidence malicious rows are excluded from the HIGH tier.

### 16.2 Against the audit's pilot floor

The pilot floor used here is a ranking construct, not repository policy: ≥250 high-confidence malicious, ≥1,000 independent benign, ≥100 clean test.

| Format | Decision | Reason |
|---|---|---|
| DOCX | **Insufficient data — NO** | 56 high-confidence malicious < 250; benign base is one synthetic cluster |
| DOCM | **Insufficient data — NO** | 3 benign; 35 test |
| XLSX | **Potentially usable — PARTIALLY** | 280 high-confidence malicious, 1,349 independent benign, 1,537 test; still 414 malicious short of 700 |
| XLSM | **Insufficient data — NO** | 20 benign; 72 test; 420/506 XLM-only blind spot |

“Potentially usable” explicitly means a gated pilot with a written waiver, a family-grouped split and a new extractor/adapter. It does not mean production-ready, and it does not mean the 700/700 gate is met.

---

## 17. Smallest next step and first-format recommendation

### 17.1 First format: XLSX

XLSX is the only format above the pilot floor. It has:

- the largest independent benign base (1,349 strict; 1,373 with provisional);
- the largest high-confidence malicious support of the two workbook formats (280);
- a clean 1,537-sample CIC test pool;
- enough real benign diversity to measure FPR outside CIC.

DOCX has only 56 high-confidence malicious. DOCM and XLSM have no benign base at all.

### 17.2 Smallest next step

**Freeze an XLSX pilot manifest and run a read-only split-feasibility check — do not train yet.**

Concretely:

1. Freeze the 1,373 genuine non-CIC benign (1,349 strict + 24 provisional) and 286 malicious (280 high-confidence + 6 medium) with SHA-256.
2. Derive docProps family IDs for the CIC and Follow-up blocks so generator/template families can be grouped.
3. Run a read-only grouped split-feasibility pass: can the data yield ≥100 test samples with no family appearing on both sides?
4. Only if that passes, build the 89-key adapter and train a pilot with an explicit gate waiver.

This is the smallest step that produces decision-grade evidence without touching a model, schema or threshold.

### 17.3 What production still needs

- **XLSX:** 414 more high-confidence malicious to reach 700.
- **DOCX:** 642 more malicious (58 → 700); preferably independent benign beyond the 1,128.
- **DOCM:** a benign base of at least 700; currently 3.
- **XLSM:** a benign base of at least 700 and XLM-aware extraction; currently 20 and a 420-file blind spot.
- **All formats:** an 89-key-compatible runtime extractor and a clean, family-grouped split.

---

## 18. Evidence, hashes and reproduction

### 18.1 Source and evidence hashes

All paths were hashed with SHA-256 during the audit. The full role metadata is in `format_inventory.json → evidence_hashes`.

```
34cfd64c8a1e29e5e4bd4073506bb4e58081a8487d1f6c6a174aa93c1945012d  D:\MalGuard\docs\reports\MALGUARD_OFFICE_DATASET_PROVENANCE_AUDIT.md  # prior provenance audit report
5255eed51c9393669c140783d2fc376527cfa78b3ec1f867bc571c1dcef6662d  D:\MalGuard\experiments\office_dataset_provenance_audit\dataset_to_model_mapping.json  # prior dataset-to-model mapping
f0f2bf042a189c8cf9ca3a1354e174ccab542aa11468f3700c010dc360de2da7  D:\MalGuard\experiments\office_dataset_provenance_audit\evidence_index.json  # prior evidence index
7fa3b2f0ae87048a0294c4cf935d28b116713d2b0ee1b3f1a36c1375fbbf795b  D:\MalGuard\experiments\cic_trap4phish_2025\manifest\dataset_manifest.csv  # CIC ingestion manifest
b3e2a65bd9f4651e6218bb7376736be728a61ceb51a00c64d901a671c798a0a5  D:\MalGuard\experiments\cic_trap4phish_2025\features\feature_rows.csv  # CIC per-row extraction status
7f169d6e2e0d9e9c1f21c81c91fd0a2e8528678f9525d2a354d403b69a48ba64  D:\MalGuard\experiments\cic_trap4phish_2025\features\document_malware_features.npz  # CIC 88-feature matrix
a42e1b6d827e10da176b0ea46c4e9dfe869aea0ea4720e732e2a80ec7244896b  D:\MalGuard\experiments\cic_trap4phish_2025\training\split_manifest_word.json  # CIC word split manifest
1965deee6ef57a28b9f35b809f6e0152f3995aa209df86952fe999f36fb57ded  D:\MalGuard\experiments\cic_trap4phish_2025\training\split_manifest_excel.json  # CIC excel split manifest
91ed8bf5a573d7dac11baee6f066c05454653648fb2b5af084e88064b1e33e7a  D:\MalGuard\experiments\cic_trap4phish_2025\model\word\cic_trap4phish_word_candidate.sidecar.json  # CIC word candidate sidecar
ea640c75d654e71a7213d4347b647b7d2b18cdb0d11fc288de1fdab344942457  D:\MalGuard\experiments\cic_trap4phish_2025\model\excel\cic_trap4phish_excel_candidate.sidecar.json  # CIC excel candidate sidecar
7f3f620a8fe4262cc8b885ffa80348b9e04d4abce540375a6d6c598d47be3737  D:\MalGuard\experiments\cic_trap4phish_2025\evaluation\all_formats_summary.json  # CIC all-format evaluation summary
f5ec943fa74e581355f2bcc5dac899b7cc66d8b43aa79ce8904d6001211d93fa  D:\MalGuard\experiments\cic_trap4phish_2025\audit\final_reconciliation\ole_cfb_count_reconciliation.json  # CIC CFB reconciliation
c3b642afc8a8b292c32b544034a5260d81e22fdcc19e5ba584d9d985a1cf0bcd  D:\MalGuard\experiments\govdocs1_pilot\training_results.json  # Govdocs pilot training results and probe
d2476894c7baf83ebd06ba0addbd06e4a964ccafa3ef7c36e77f87b2f53e2ed5  D:\MalGuard\experiments\govdocs1_pilot\file_inventory.csv  # Govdocs pilot file inventory
098097b3e41426a8e7a596f605f7f77552a6c1bc2f145ec7c047aac5c21394a1  D:\MalGuard\experiments\govdocs1_pilot\sha256_manifest.csv  # Govdocs pilot SHA manifest
9fe35c0a5b849d0727e2b33c533cad59a4928d59c67cd4dc26eb204b94862f01  E:\MalGuard_Datasets\Govdocs1_MacroBenign_Followup\zenodo_xlsm\manifest.json  # Follow-up Zenodo XLSM manifest
03f70fef8282e27704772341e96bdce0477848da9fd809d1afed5fb1608dccad  E:\MalGuard_Datasets\Govdocs1_MacroBenign_Followup\dike_benign_ole_sha256.json  # Follow-up Dike benign hash list
e29f94e970abbbd1b3b5ddf36f6f98ec49463b682e7eea14858f5f50ab9640d5  D:\MalGuard\datasets\dike_ole\labels\benign.csv  # Dike benign labels
ec0cf83447b52631ae4af5e3fcb3e4d986f62ed6f1a9e3f1f56a0e80359da7c4  D:\MalGuard\datasets\dike_ole\labels\malware.csv  # Dike malware labels
8b7ea63e708a7cc18b7efe19c762d86042bd6468c169a266de132408101fce59  D:\MalGuard\datasets\dike_ole\PROVENANCE.json  # Dike provenance
87ebafb516895421e94b4417f715fe8aeeac6441c5dd3a6ee16c02416c2df36a  D:\MalGuard\datasets\malwarebazaar_ooxml\fetch_summary.json  # MalwareBazaar OOXML fetch summary
79de43ae84adec33a353097efeb51e0e43f7598fb2e7453a0f5195909e82e7e4  D:\MalGuard\datasets\napierone_documents\raw\PROVENANCE.json  # NapierOne provenance and publisher hashes
7bb5c23ddcf5af6d952d7925e7add4ff285021b2b37e01c3f6f194e53b7871a5  D:\MalGuard\experiments\powerpoint_office_ml\cache\rows_office_shared.json  # office_shared cache rows
671b13ae66736ac2d8973a5c5f31b456eb9ebdcda5bf2faa2ab68078f050285d  D:\MalGuard\experiments\powerpoint_office_ml\office_shared_candidate_v0.3.0.sidecar.json  # office_shared v0.3.0 sidecar
35e8cb03084c43c9f92ee379e5d89a4654ef820eef3ad299fc00541707e45487  D:\MalGuard\experiments\powerpoint_office_ml\train_office_shared.py  # office_shared training script
8208e43271264bf9615289a059af410680ba568f49a532a583dfd05d523d405e  D:\MalGuard\experiments\exp-014-office-ooxml\evaluation\candidate_readiness.json  # exp-014 candidate readiness
a972b2aa1ea5b0722493bdf7f0b42967f6d0645469254a2446859f5d724b8cbc  D:\MalGuard\experiments\exp-014-office-ooxml\dataset_inventory\dataset_readiness_report.json  # exp-014 dataset readiness
d319f292c6cdd43130bc15625eeceb7c9b69a82360dde70379cc965cd6f52ba6  D:\MalGuard\malguard\analyzers\ooxml\package.py  # runtime OOXML package inspector
c6ff6f23b293f6a1beaadcb120291ab4358f6467024f6387ee37af67f5a8753a  D:\MalGuard\malguard\analyzers\ooxml\features.py  # runtime OOXML feature vector
20c13590d18a05a72c5e17902aef37c72727ea3b38f9b145f1fa0ce2fbda5832  D:\MalGuard\malguard\analyzers\ooxml\analyzer.py  # runtime OOXML analyzer
febfdd4884cb661e4d659adb98de5f63b64a0728c01c6fba4589a641702fbe67  D:\MalGuard\malguard\ml\document_features.py  # training-side document feature extractor
d02d21a5d1caed2d2eb505dc6110e2acdc4da4457d473d9b41a4e06f8ae131e3  D:\MalGuard\malguard\ml\document_malware_features.py  # training-side 89-key malware extractor
46a8eecddf656e14c248f1db5130f91b5e21706de487b3e82dbae422a81e30b2  D:\MalGuard\malguard\core\file_type_detector.py  # file type detector
dd7542053e0d50efcc4747aef1abd5247cc53c9b900a824baecd93d86eb38217  D:\MalGuard\malguard\common\constants.py  # extension constants
547b6606781ea859a6c1f942ef20b2b6f5f1099c88ef7e87ee545b1eccb70238  D:\MalGuard\malguard\ml\compatibility.py  # model compatibility matrix
f194fe5749c07a95a4b17dc160f4988bc8813f810bf66f4a797470c25aa579ba  D:\MalGuard\malguard\execution\executor.py  # OOXML serving branch
337b06f42f5f57e3db346c23b8017600de6132d8cc74c4037091ea8211dbab25  C:\Users\Ibrahim\AppData\Local\Temp\opencode\ooxml_audit\ooxml_validate.py  # bounded structural validator
97bb938435f60d776138beca68bebb1a7c6ba9996f3e92c6c1d78f40d67cf95a  C:\Users\Ibrahim\AppData\Local\Temp\opencode\ooxml_audit\scan.py  # main scan driver
693e5d36d0e2ae3e9e960f44f7cd2375d314a3e1db288947ce61ef2960746354  C:\Users\Ibrahim\AppData\Local\Temp\opencode\ooxml_audit\scan_dike.py  # Dike scan driver
1db6b2b9de0b7ccfd52b95ee328b484b562e09661a874e601c5d89f106659664  C:\Users\Ibrahim\AppData\Local\Temp\opencode\ooxml_audit\scan_rows.jsonl  # 40,379 scanned entries
9660b36a47091adeff1b5cbd510a24a94e4748269932b46c07c961493c8e752b  C:\Users\Ibrahim\AppData\Local\Temp\opencode\ooxml_audit\dike_scan_rows.jsonl  # 1,971 Dike .ole entries
c429f89b42e42516d6d8077aa2812d9490e4d5a1fdf340987f9f40a4a7c4fa56  C:\Users\Ibrahim\AppData\Local\Temp\opencode\ooxml_audit\training_membership.json  # reproduced office_shared split and CIC test lists
309264015798a1a2fc21d450f60c0d2c32e0e2f15ff4c0434c926c1b686784a4  C:\Users\Ibrahim\AppData\Local\Temp\opencode\ooxml_audit\docprops_diversity.json  # CIC/NapierOne docProps diversity
9c7703584c8e023909106fdf0b6a5e6ee7c4668aea75d1d8e046b2b53b2f6d88  C:\Users\Ibrahim\AppData\Local\Temp\opencode\ooxml_audit\govdocs_docprops.json  # Govdocs/Follow-up docProps diversity
64abe022a5cb95d5ae2ae6c1922cafd2fa93b6678a70585945c741671032b4f3  D:\MalGuard\datasets\contagio_documents\raw\archive_probe.json  # Contagio archive probe
```

### 18.2 Deliverable hashes

| Artifact | Bytes | SHA-256 |
|---|---:|---|
| `format_inventory.json` | 70,684 | `ddb6b217e3df3cc6da2caa96fb1601fd4f2ad96d44da90c207cdc7ecbea30761` |
| `label_distribution.json` | 9,892 | `5b631b96f18217de22ceceb4372f8d1ace6dbfec975e8fc429af151fb371b1ab` |
| `training_eligibility.json` | 25,495 | `54520cfb2c9148c9b613bd66477fd48fac20697bf9be6a21bf7be2ffaf56ef13` |

The report's own hash is reported in the final response and cannot be embedded in itself.

### 18.3 Reproduction

1. Structural scan rows: `C:\Users\Ibrahim\AppData\Local\Temp\opencode\ooxml_audit\scan_rows.jsonl` (40,379 rows) and `dike_scan_rows.jsonl` (1,971 rows).
2. Validator: `ooxml_validate.py` (SHA-256 `337b06f4…`); scan driver `scan.py` (SHA-256 `97bb9384…`); Dike driver `scan_dike.py` (SHA-256 `693e5d36…`).
3. Numeric core: `stats_core.json`; training membership: `training_membership.json`.
4. Regenerate the three JSONs with `make_deliverables.py`; no dataset access is required beyond the frozen rows.
5. The audit is deterministic given the frozen rows and source files. Re-running it does not write to any dataset.

### 18.4 Limits

- Structural validity only; document bodies, embedded objects and macro code were not parsed.
- CIC train/validation membership is not reconstructable beyond the exact test lists.
- Dike malicious labels are medium confidence, not exp-014 HIGH.
- Contagio CLEAN_MIX members could not be validated because the inner archive is encrypted.
- Follow-up and NapierOne benign labels are corpus-level benign assumptions, not independent malware scans.
- The four-format total is a reporting sum, not a single OOXML class; every decision above is per-format.
