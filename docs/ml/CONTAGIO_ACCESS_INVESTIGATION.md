# Contagio Access Investigation

**Goal:** Establish whether legitimate, publicly documented access to the Contagio
*"16,800 clean and 11,960 malicious files for signature testing and research"* collection
can be obtained (public password/password scheme, or a well-provenanced mirror),
and prepare the official access request path.

**Date of investigation:** 2026-10-07
**Sprint scope:** dataset access / provenance only — no ML, no training, no schema changes.
**Machine record:** `experiments/contagio_access_investigation.json`

---

## 1. Exact dataset identity

| Field | Value |
|---|---|
| **Dataset name** | "16,800 clean and 11,960 malicious files for signature testing and research" |
| **Collection** | Contagio Malware Dump (a.k.a. *contagiodump*), by Mila Parkour (a.k.a. "Mila", twitter `@snowfl0w`) |
| **Publication date** | 2013-03-24 (Sunday), 02:02 AM (blogspot post time) |
| **Original page** | https://contagiodump.blogspot.com/2013/03/16800-clean-and-11960-malicious-files.html |
| **Bulk download** | Author-hosted Dropbox shared folder: `https://www.dropbox.com/sh/t8qak9zwfg45hva/AACxqfaDj05GPIOFqiDGZDhxa` (`?dl=1` returns the umbrella zip) |
| **Supersedes** | "Version 4 April 2011 — 11355+ Malicious documents" (2010-08 post); the 2013 post is explicitly the *newer* collection |
| **Label semantics** | Clean = benign docs/executables from open sources; Malicious = malware samples (PDF/RTF/XLS/JAR/ELF/MACH-O). Author: *"You must not use the documents for their content but only as samples of particular file types."* |
| **Documented contents** | Clean: PDF 9,000 + 100 embed-feature PDFs; MS Office/RTF 2,000 (DOC 1,300 / DOCX 100 / XLS 300 / XLSX 100 / RTF 200); archives 5,500; JAR 100; MACH-O 50; ELF 46 (EXE not posted; author points to a generation utility). Malicious (11,960): PDF 11,152 (incl. `MALWARE_PDF_PRE_04-2011_10982` + CVE-bucketed sets), RTF/XLS 408 (CVE-2010-3333 92, CVE-2012-0158 300, encrypted XLS 16), MACH-O 100, ELF 100, JAR 200 |

This is **not** to be confused with the older 2010/2011 malicious-documents archive, the
Contagio Mobile (APK) mini-dump, or individual single-sample blog posts.

## 2. Original source

- Maintainer/author: **Mila Parkour** (blog author "Mila"), also operator of DeepEnd Research
  (`deependresearch.org`, `contagio.deependresearch.org` S3 mirror).
- Host: Blogger (Google) — `contagiodump.blogspot.com`, still live and updated (2024 posts present).
- The post states about the archive: *"All files use the same password (scheme). Email me if you need the password."*
- The archived (Wayback, 2014) sidebar of the same page additionally states:
  *"Note: Zip files passwords: Contact me via email (see my profile) for the passwords or the password scheme."*

## 3. Archive provenance

Local verified copy (downloaded from the author's Dropbox shared folder, retrieved 2026-10-07):

| Fact | Value |
|---|---|
| Outer zip SHA-256 | `8a4dcc72c10219261ad8d41055b4236fd039c79b45cd3367bca7d42d3f3f7040` |
| Size | 1,152,969,495 bytes (≈1.07 GiB) |
| Outer members | 17 (16 nested labeled archives + 1 root `/` marker) |
| Nested benign labels | `CLEAN_PDF_9000_files.zip` (683.3 MB), `CLEAN_PDF_w_embed_3d_video_swf_ js_100_files.zip` (69.2 MB), `CLEAN_MIX_PDF_XLS_DOC_500_files.zip` (17.0 MB), `CLEAN_RTF_200_files.zip` (12.8 MB) |
| Nested malicious labels | `MALWARE_PDF_PRE_04-2011_10982_files.zip` (129.1 MB), `MALWARE_PDF_CVEsorted_173_files.zip` (31.7 MB), `MALWARE_RTF_CVE-2012-0158_300_files.zip` (31.8 MB), `MALWARE_RTF_CVE-2010-3333_RTF_92files.zip` (36.5 MB), `MALWARE_ENCRYPTED_XLS_16files.zip` (5.5 MB) |
| Non-document members (excluded from any future v0.2 build) | CLEAN_JAR, CLEAN_ELF ×2, MALWARE_JAR, MALWARE_ELF, MALWARE_MACHO, clean `ZIP 7Z RAR files.zip` |
| Encryption | Traditional **ZipCrypto** (general-purpose bit 0x1 set); **no AES**; e.g. `CLEAN_RTF_200_files.zip` 200/200 members encrypted; `MALWARE_ENCRYPTED_XLS_16files.zip` 26/27 members encrypted |
| Expected doc-format coverage | PDF, RTF, XLS, DOC (+ DOCX/XLSX) |

The archive was not modified during this investigation (metadata read in memory only; no test
passwords were applied to it in this sprint).

## 4. Public password evidence

**Summary: no public password for this specific collection was found.** The author withholds it.

- **Author statement (primary source):** *"All files use the same password (scheme). Email me if you need the password."* — password is issued **by e-mail on request**, not published.
- **Archived sidebar note (primary, 2014 snapshot):** passwords/password scheme obtained **via e-mail only** ("see my profile").
- **Generic / standard Contagio scheme (publicly documented, but for the general contagio sample archives):**
  - `zollak/contagiodump` README (GitHub): *"The zip files are password protected. The password scheme is `infected666` followed by the last character before the zip extension. e.g abc.zip will have the password `infected666c`. … The old files (prior to 2012) may have the pass `infected`."*
  - Netresec PCAP page (nord theme): *"The password is `infected666` followed by the last character before the zip extension, for example `infected666p` for `*.pcap.zip` files."*
  - Same formula repeated in public wikis (`sec-wiki.com/topic/4`, `security_w1k1`). Community post (ResearchGate, 2017) reports both `infected` and `infected666` failing on some contagio file — corroborating that the generic scheme does **not** cover every contagio archive.
- **Applicability to this collection:** The 2013 mega-collection post explicitly withholds the scheme and asks researchers to contact the author. Prior local byte-verification (previous sprint, committed record) attempted the documented standard password (`infected`, community-documented), 148 curated candidates, and the rockyou top-5M slice against the nested zip check bytes → **0 hits**. Conclusion: this collection uses a **bespoke, by-request password/scheme** that is not part of the public record and must be obtained from the author.

Per this sprint's rules no password testing, cracking, or credential guessing was performed here.

## 5. Mirror investigation

**Summary: no unlocked or independently-mirrored copy with usable provenance was found.** The
only author-sanctioned bulk location remains the (password-gated) Dropbox folder.

| Candidate | Verdict |
|---|---|
| **Dropbox shared folder (original bulk link)** | Author-hosted original. Live (archive retrieved from it and hash-verified). Still password-gated for nested archives. Not an "unlocked mirror" — it is the primary distribution. |
| **S3 mirror `contagio.deependresearch.org`** | Official author mirror; 261 keys listed. Full listing checked — it hosts individual sample/APT/crime zips (and `crime/ELF_LINUX_46_CLEAN.zip`, a partial clean subset) but **does not** contain the 16,800/11,960 umbrella zip or its `CLEAN_*`/`MALWARE_*` nested archives. Not a copy of this collection. |
| **`zollak/contagiodump` (GitHub)** | Downloader helper + documentation of the generic scheme. No archive files hosted. Not a mirror. |
| **HuggingFace / Kaggle / institutional mirrors** | No dataset bearing strong provenance to this exact collection found within the search budget. |
| **Mediafire folder linked from blog sidebar ("I want it ALL", `mediafire.com/contagio`)** | Historical official channel; current state unverified; not used/downloaded in this sprint. |

Ruled out per rules: any corpus without documented provenance or label definitions was not treated
as an equivalent mirror.

## 6. Academic cross-reference

Sources that explicitly reference the exact 16,800 / 11,960 collection (or its URL):

| Source | Title / venue | Year | References collection | Raw files accessed? | Password / access mechanism described? | Public URL |
|---|---|---|---|---|---|---|
| Y. Otsubo, T. Oida, et al. | O-checker: Detection of Malicious Documents through Deviation from File-Format Specifications (Black Hat USA 16 whitepaper) | 2016 | Yes (cites the exact post URL) | Not stated in retrievable material | No | https://blackhat.com/docs/us-16/materials/us-16-Otsubo-O-checker-Detection-of-Malicious-Documents-through-Deviation-from-File-Format-Specifications-wp.pdf |
| B. Cuan, A. Damodaran, et al. | Malware Detection in PDF Files using Machine Learning (SECRYPT 2018) | 2018 | Yes (cites contagiodump 2013-03 URL) | Not stated in retrievable material | No | https://hal.science/hal-01704766 |
| Multiple authors | Large Language Model for Software Security survey (arXiv:2504.07137) | 2025 | Yes — lists the dataset in a malware-dataset table, tagged **"Password Protected"** | n/a (survey) | No (only notes password protection) | https://arxiv.org/html/2504.07137v1 |
| H2020 SPARTA consortium | SPARTA D7.5 — AI systems security mechanisms & tools Deliverable | 2021 | Yes (references Contagio Dump 2013) | n/a (deliverable) | No | https://www.sparta.eu/assets/deliverables/SPARTA-D7.5-… |

No public article or repository was found that publishes the password/scheme for this exact
collection. References confirm the collection's research significance but not a public access key.

## 7. Official contact path

- **Author / maintainer:** Mila Parkour — Contagio Malware Dump / DeepEnd Research.
- **Officially documented access instruction (author's own words):**
  - Original post: *"All files use the same password (scheme). Email me if you need the password."*
  - Archived sidebar: password / password scheme **by e-mail** ("see my profile").
  - DeepEnd Research *"Library of Malware Traffic Patterns"* post: **"Use 'Contagio' password scheme (email Mila or admin at deependresearch.org)"**.
  - Author comment (2013-05-06, same post thread): *"…for the malware and pcap downloads — it is the same scheme as on Contagiodump.blogspot.com — please email Mila for the pass scheme (click on the name above in the post and replace (at) with @"*.
- **Publicly documented (obfuscated) address:** `mila [at] Deependresearch.org` (also referenced as "admin at deependresearch.org"). Blogger/DeepEnd profiles intentionally obfuscate the address (`replace (at) with @`).
- **Additional public identity channels:** Twitter `@snowfl0w`; LinkedIn `in/milaparkour`.
- **IMPACT catalog record** (DS-1273, DOI `10.23721/100/1504315`, *Contagio Malware Dump*): confirms dataset semantics; usage terms **Unrestricted / commercial allowed**; access **not mediated by IMPACT** — via the external host (blog), consistent with contacting the author.

> Nothing was sent. A ready-to-send request draft is prepared at
> `docs/ml/CONTAGIO_ACCESS_REQUEST_DRAFT.md`.

## 8. Evidence quality

| Evidence | Type | Strength |
|---|---|---|
| Live author post + Wayback 2014 snapshot | Primary | High |
| Author's comments/posts on access procedure | Primary | High |
| IMPACT catalog record DS-1273 / DOI 10.23721/100/1504315 | Secondary (catalog) | High |
| Local verified archive facts (sha256, structure, encryption; committed prior probe) | Primary (provenance) | High |
| Community docs of generic `infected666+<last-char>` scheme (zollak README, Netresec, wikis) | Secondary | Medium (scheme is real; applies to general contagio sample zips, unverified for this collection) |
| Academic citations (O-checker, Cuan 2018, arXiv survey, SPARTA) | Secondary | Medium (reference-level) |
| ResearchGate comment reporting `infected`/`infected666` failures | Tertiary | Low (corroborating only) |

## 9. What was ruled out

- **Public password / scheme for this collection** — author withholds it (e-mail only); the generic
  documented scheme does not open these archives (prior committed byte-verification; 0 hits).
- **S3 mirror as accessible copy** — bucket listing confirmed this collection is absent.
- **Dropbox as an unlocked source** — live, but nested archives are ZipCrypto-encrypted.
- **Any password testing, cracking, wordlists, or credential guessing in this sprint** — explicitly
  out of scope per rules (credentials must come from the author).
- **Derived/partial corpora** (e.g., `crime/ELF_LINUX_46_CLEAN.zip`, HV train collections, feature-only
  datasets) were **not** treated as mirrors of this exact collection.

## 10. Final decision

```
CONTAGIO_CONTACT_PATH_ESTABLISHED
```

Rationale: No public password for the exact collection was found; the author formally archives
access by issuing the password/password scheme **on e-mail request**. The official contact path is
confirmed (author + documented obfuscated e-mail + identity channels) and a professional request draft
is prepared. This does **not** reach `CONTAGIO_ACCESS_RESOLVED` (no public password, no unlocked
well-provenanced mirror) and is **not** `CONTAGIO_ACCESS_UNRESOLVED` (an official, working, documented
access path exists).

## 11. Recommended next action

1. Send the prepared request draft (`docs/ml/CONTAGIO_ACCESS_REQUEST_DRAFT.md`) to the author via the
   documented channel, stating the graduation-project research purpose and the specific collection.
2. If the password / password scheme is granted: re-verify the downloaded umbrella zip
   (`python scripts/datasets/fetch_contagio_documents.py --verify`) and resume the previously blocked
   v0.2 dataset build (extension allowlist → global sha256 dedup → per-class caps → MANIFEST/PROVENANCE),
   honouring the author's terms (documents used only as file-format samples; no content reuse/redistribution).
3. Keep the IMPACT record semantics (Unrestricted, commercial allowed) in the PROVENANCE entries.
4. If the author is unreachable within the research window, no alternative trustworthy source was
   identified in this sprint; the fallback (train on DikeDataset-only, as v0.1) stands.