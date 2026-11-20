# MalGuard — Independent Dataset Research Report

**Status:** research-only (no downloads, no training, no production changes)
**Date:** 2026-11-12
**Scope:** dataset discovery, evaluation, and acquisition planning for improving MalGuard's malicious-document and phishing detection.
**Machine-readable catalog:** `experiments/dataset_research/dataset_catalog.json`

---

## 1. Executive Summary

MalGuard's experimental training corpus (CIC-Trap4Phish 2025) has one structural weakness: **zero benign OLE-CFB samples exist locally**, so benign Word is 100% OOXML and benign Excel is partially synthetic — the Word candidate's perfect score is a documented container-format artifact. The single most valuable acquisition is therefore **real-world benign Office documents of mixed container types** (OOXML *and* legacy OLE-CFB, including macro-enabled `.docm`/`.xlsm` where legitimately available).

Findings on the named leads (all verified against official repositories/cards during this task):

- **MOD2SAD (2026, Scientific Reports):** the GitHub repo ships **code, deobfuscated macro transcripts, and trained models only — no raw documents and no hash list file in the repo tree**. The Sample/Readme states the corpus draws on the **MalDoc dataset** and **MalwareBazaar** (through 2025-09) and points researchers to VirusTotal/MalwareBazaar for acquisition via hashes. Raw-corpus acquisition therefore requires external recovery, and license status of the assembled corpus is **unresolved**.
- **RIT-PDFMal-2026 (IEEE Access 2026):** **features only** — a single password-protected `rit-pdfmal-2026.csv.zip` (42 features × 24,337 rows) plus a feature-description workbook. **No raw PDFs are published.** Repo code is MIT; a data license is **not stated in the repo** (the CC BY-NC-ND claim is **unverified**).
- **CIC-Evasive-PDFMal2022:** sample access is **registration-gated** (CIC download form); no independent raw-file mirror was used.
- **MalPDF-EFS (Zenodo, CC BY 4.0):** **features only, and only a sample of the paper's data** — 3,000 rows (1,000 benign / 1,000 old-malicious / 1,000 recent-malicious × FS31/FS43 feature sets). Explicitly states PDFs, filenames, and hashes are **not included**.
- **DikeDataset:** verified — benign OLE population is **only ~100 files** from DuckDuckGo searches; malicious OLE from MalwareBazaar (CC0), labels are VirusTotal-derived floats. Already used by MalGuard as an experiment; usable as an independent malicious-Office test source, weak on benign side.

Strong **new** discoveries:

- **Zenodo "Phishing Website Dataset" (record 8041387, CC BY 4.0):** 10,395 websites (5,244 legitimate / 5,151 phishing across 86 impersonated brands) with **raw site files in per-shard ZIPs** (~30+ GB benign side; screenshots, text, CSS, **HTML**). This directly addresses the HTML gap with downloadable raw HTML and a clean CC BY 4.0 license.
- **Govdocs1 (Digital Corpora):** ~1 million real-world files harvested from `.gov`/`.edu` sites, including Office formats — the best realistic benign-Office candidate, though its Office subset size, macro-enabled share, and exact license terms must be verified at acquisition time.

**Top three acquisition targets (quality over size):**
1. **Zenodo Phishing Website Dataset 8041387** — raw HTML both classes, CC BY 4.0, immediate.
2. **Govdocs1 Office subset** — realistic, multi-source benign Office corpus to close the Priority-1 gap.
3. **MalwareBazaar tag-scoped acquisition** (`doc`/`docm`/`xlsm` + Excel-4.0 tags, 2023–2026, CC0) — the only realistic path to recent, real malicious macro documents with a permissive license.

---

## 2. Research Methodology

- Official sources only: publisher pages (Nature, IEEE), official GitHub repositories (queried via the GitHub API to enumerate actual repo contents), Zenodo REST API, Hugging Face dataset cards, the UNB CIC download portal.
- Web search was intermittently unavailable (HTTP 402); unverified third-party claims are labeled as such rather than asserted.
- No datasets were downloaded; no hosts contacted; no samples opened or executed. Verification status flags in the catalog distinguish *verified-by-official-source* from *claimed-but-unverified*.
- Overlap risks with CIC-Trap4Phish 2025 (which itself sources from MalwareBazaar-style corpora) were assessed qualitatively per dataset and must be quantified by SHA-256 cross-matching at acquisition time.

---

## 3. Dataset Catalog (summary)

Full detail in `experiments/dataset_research/dataset_catalog.json`. Key rows:

| Dataset | Year | Formats | Size | Raw files? | License | Verified |
|---|---|---|---|---|---|---|
| MOD2SAD | 2026 | VBA/XLM macro transcripts; underlying corpus doc/xls Office | 53,624 claimed (paper); repo: transcripts + 7 model pickles | **No** (hashes→VT/Bazaar) | Code MIT; corpus unresolved | repo verified, corpus unverified |
| DikeDataset | 2021 | PE + OLE (doc/docx/docm/xls/xlsx/xlsm/ppt/…) | ~1,000 malware OLE + ~100 benign OLE + PE set | **Yes** (raw files in repo) | PE set CC BY 4.0; Bazaar CC0 | yes |
| RIT-PDFMal-2026 | 2026 | PDF → feature CSV | 24,337 (13,235 benign / 11,102 malicious) | **No** | repo MIT; data license unstated (CC BY-NC-ND unverified) | yes |
| CIC-Evasive-PDFMal2022 | 2022 | PDF (features; sample access) | ~10,000 benign / ~5,000 malicious (claimed) | gated | CIC license (registration-gated) | page verified |
| MalPDF-EFS | 2026 | PDF → feature CSV | 3,000-row sample of paper data | **No** | CC BY 4.0 | yes |
| Zenodo Phishing Website Dataset | 2023 (rec. 8041387) | full website archives incl. HTML | 10,395 sites (5,244/5,151) | **Yes** (~30+ GB) | CC BY 4.0 | yes |
| Govdocs1 | 2009– | 1M files, many formats incl. Office | ~1,000,000 files | **Yes** (S3) | free for research (statement; exact terms to re-verify) | existence verified |
| MalwareBazaar | ongoing | any, tag-scoped | unlimited via tags/API | **Yes** | CC0 | yes |

---

## 4. Benign Office Recommendations (Priority 1 — the critical gap)

**No existing dataset fully satisfies "realistic, multi-source, macro-enabled benign Office at scale."** Ranked options:

1. **Govdocs1 Office subset** — real documents from government/education sites collected by Garfinkel et al.; diverse producers and metadata; formats include Word/Excel/PowerPoint. *Limitations:* Office subset share must be counted from the corpus index; mostly macro-free (macro-enabled benign files are rare anywhere); documents pre-date 2020, so benign-side recency is limited; exact usage terms are a website statement, not a formal license. *Benign qualification:* provenance is the .gov/.edu crawl itself, plus content-sniffing + MalGuard's static analyzers + a VirusTotal multi-engine check per file before acceptance.
2. **DikeDataset benign OLE (~100 files)** — real-world, but far too small for training; useful only as a tiny independent benign probe of legacy formats.
3. **Constructed corpus from open repositories** — e.g., `.docx`/`.pptx` assets in permissively licensed GitHub repositories, EU open-data portals, Wikimedia; provenance-by-construction. *Limitations:* manual curation cost; macro-enabled benign files almost never exist in these sources; must be labeled "collected," not "dataset," in any publication.
4. **Zenodo Phishing Website Dataset legitimate-site ZIPs** — benign web content, not Office; listed here only as the benign anchor for the HTML analyzer.

**Shortcut warnings:** CIC-Trap4Phish's benign Word side is largely synthetic/one-generator; Govdocs1 avoids that failure mode but check per-author/per-producer concentration in its metadata before use.

## 5. Malicious Office Recommendations (Priority 2)

1. **MalwareBazaar tag-scoped acquisition (CC0)** — tags `doc`, `docm`, `xlsm`, `xls`, `vba`, `excel-4.0`/`xlm`, date-filtered 2023–2026; per-sample SHA-256; CC0 makes it the cleanest licensed real-malware source; direct overlap risk with CIC-Trap4Phish (same ecosystem) must be quantified by hash cross-match.
2. **MOD2SAD** — scientifically interesting (LLM-assisted deobfuscation of VBA/XLM; 98.89% claimed accuracy) and MIT-licensed code, but **the corpus is not in the repo**; recovery requires matching its (not-yet-published-in-repo) hashes against VirusTotal/MalwareBazaar accounts. Treat as an evaluation reference, not an acquisition target, until a hash list appears.
3. **DikeDataset malicious OLE** — already local-friendly (raw files, VirusTotal-derived malice floats); usable as an independent cross-dataset test set; labels are VT-vote-derived, not analyst-confirmed; sample vintage 2021.

## 6. PDF Recommendations (Priority 3)

1. **RIT-PDFMal-2026** — real VirusTotal-sourced malicious PDFs (2017–2025) and crawler-collected benign PDFs, but **features only**; useful for feature-space comparison, not raw-file evaluation; data license unstated — **resolve before any use**.
2. **MalPDF-EFS** — CC BY 4.0, temporal (benign/old/recent) methodology that fits MalGuard's time-aware evaluation ambitions, but only a 3,000-row sampled feature table without hashes; full data only "on request" (contact = out of scope here).
3. **CIC-Evasive-PDFMal2022** — registration-gated; overlap with CIC-Trap4Phish plausible (same lab); pursue only if raw samples can be obtained with a clear license.

## 7. HTML Recommendations (Priority 4)

1. **Zenodo Phishing Website Dataset (8041387)** — the strongest HTML source found: raw files per site (HTML/CSS/text/screenshots), balanced 5,244/5,151, 86 brands, CC BY 4.0. *Limitations:* benign shards dominate storage (~30 GB of ~35 GB); collection date and page-integrity (many phish pages are short-lived, some shards may contain placeholders) must be audited after download; not vendor-verified labels — spot-check methodology.
2. **Common Crawl (benign HTML)** — unlimited realistic benign HTML, CC-licensed content mix; requires WARC tooling and dedup effort.
3. **PhishTank / OpenPhish** — verified phishing **URL** feeds; URL-only ≠ HTML-file datasets; useful as discovery lists for targeted capture, not as evaluation corpora by themselves.

## 8. Dataset Quality & Licensing Comparison

- **Raw-file availability (critical):** available → DikeDataset, Zenodo Phishing, Govdocs1, MalwareBazaar, Common Crawl. Unavailable → MOD2SAD (corpus), RIT-PDFMal-2026, MalPDF-EFS. Gated → CIC-Evasive-PDFMal2022.
- **Licenses:** CC0 → MalwareBazaar; CC BY 4.0 → MalPDF-EFS, Zenodo Phishing, DikeDataset PE set; website statement → Govdocs1; unstated/unclear → RIT-PDFMal-2026 data, MOD2SAD corpus, CIC datasets (own license after registration).
- **Non-commercial impact:** none of the verified licenses blocks academic experimentation. Datasets with unstated or NC-ND-style data terms must not be used for production model training without a license review; NC-style restrictions mirror the already-documented CIC-Trap4Phish situation (trained-weights status under CC BY-NC 4.0 remains an open governance item).
- **Leakage/shortcut risks:** MalwareBazaar-sourced malicious corpora (CIC-Trap4Phish, MOD2SAD, DikeDataset, any future Bazaar pull) share an acquisition funnel — quantify SHA-256 overlap before claiming independence. RIT-PDFMal and MalPDF-EFS benign sides are crawler-collected (producer diversity to verify). DikeDataset benign Office is a single search-engine collection step (n≈100).

## 9. Duplicate & Leakage Risks (cross-dataset)

- CIC-Trap4Phish vs MalwareBazaar pulls: expect non-trivial hash overlap; mandatory SHA-256 cross-match.
- RIT-PDFMal-2026 malicious side is VirusTotal-sourced 2017–2025; CIC PDFs may overlap in vintage — cross-match by hash where obtainable.
- MalPDF-EFS explicitly sampled from Contagio + Bazaar + sandboxes — no hashes published, so overlap is **unverifiable** without author contact; treat as feature-space-only.
- Within-corpus duplication: apply MalGuard's existing SHA-256 dedup + near-duplicate grouping (e.g., content-derived grouping already used in the CIC experiment) to every acquisition.

## 10. Recommended Acquisition Priorities

1. **Zenodo Phishing Website Dataset 8041387** (benign + phishing raw HTML, CC BY 4.0) — closes the HTML gap immediately; storage ~35 GB.
2. **Govdocs1 Office subset** (benign doc/docx/xls/xlsx/ppt/pptx) — closes the Priority-1 benign gap with realistic, multi-producer documents.
3. **MalwareBazaar tag-scoped pull** (2023–2026 macro-bearing Office, CC0) — recent real malicious macro corpus with a permissive license.

## 11. Proposed Cross-Dataset Evaluation Strategy

- **Source-aware splits:** never train and test on the same acquisition funnel. E.g., train Excel on CIC-Trap4Phish, test on DikeDataset OLE + a MalwareBazaar 2024–2026 holdout; train HTML on Zenodo-8041387, test on CIC-Trap4Phish HTML (and vice versa).
- **Time-aware splits:** mirror MalPDF-EFS's old/recent methodology — fit on ≤2023 samples, evaluate on 2024–2026 holdouts, report recall decay.
- **Dedup first:** exact SHA-256 dedup and near-duplicate grouping across all sources before any split, so no sample appears in train and test via a copy.
- **Format-aware reporting:** report separately per container class (OOXML, legacy OLE-CFB, PDF, HTML) — MalGuard's CIC experiment showed container-format shortcuts can produce meaningless perfect scores; the benign-Office acquisition must include legacy OLE-CFB benign files to break that confound.
- **Label discipline:** never merge "malicious document (malware-bearing)" with "malicious content (phishing)"; keep MalGuard's convention of separate reporting where labels support it (CIC-Trap4Phish HTML/PDF phishing vs Word/Excel macro-malware).
- **Realistic priors:** evaluate at production-like benign-dominant ratios; report FPR at operating thresholds, not only accuracy/MCC on balanced test sets.

## 12. Official Source Links

- MOD2SAD paper: https://www.nature.com/articles/s41598-026-60598-4 · repo: https://github.com/Jh1nJax/MOD2SAD
- DikeDataset: https://github.com/iosifache/DikeDataset
- RIT-PDFMal-2026: https://github.com/Mo-Alani/RIT-PDFMal-2026 · paper DOI: 10.1109/ACCESS.2026.3707213
- CIC-Evasive-PDFMal2022: https://www.unb.ca/cic/datasets/pdfmal-2022.html
- MalPDF-EFS: https://huggingface.co/datasets/doochoi/MalPDF-EFS · https://doi.org/10.5281/zenodo.23356149 · paper DOI: 10.1016/j.asoc.2025.114461
- Zenodo Phishing Website Dataset: https://doi.org/10.5281/zenodo.8041387 (record 8041387, CC BY 4.0)
- Govdocs1: https://digitalcorpora.org/corpora/file-corpora/files/
- MalwareBazaar: https://bazaar.abuse.ch/
- Common Crawl: https://commoncrawl.org/ · PhishTank: https://phishtank.org/ · OpenPhish: https://openphish.com/
