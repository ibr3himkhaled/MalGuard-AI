# Document PDF Data Acquisition Report — Zenodo 3464032

Static-only acquisition and validation of an independent raw-PDF dataset from
Zenodo record 3464032 (DOI 10.5281/zenodo.3464032). No model was trained; no
candidate, routing, feature schema or production artifact was modified. All
archive members were handled as raw bytes (listing, hashing, `%PDF-`
signature detection only — no rendering, no execution).

Headline numbers (verbatim from `experiments/document_pdf_acquisition_manifest.json`):

| Field | Value |
|---|---|
| Accepted benign | 0 |
| Accepted malicious | 10485 |
| Accepted total | 10485 |
| Dataset digest (SHA-256) | `1d0d5537dc7fde438aaa629081975a59afee267f52013e833892f2043b16b479` |
| DOI | 10.5281/zenodo.3464032 |
| Stop condition | `PDF_DATASET_PARTIALLY_VALIDATED` |

## 1. Objective and scope

Acquire an independent raw-PDF dataset (benign + malicious) from a source not
previously used by MalGuard, validate it reproducibly, and record every
decision in a machine-readable manifest plus this report. Constraints honored:
static analysis only; raw-byte handling only; no execution or rendering of PDF
content; no training; no modification of the existing
`document_malware_candidate` (v0.1.0, experimental, inactive); downloads and
extracted samples live outside the repository (workdir
`E:/MalGuard-data/zenodo_3464032`); only hashes and provenance are committed.

## 2. Source record identity and verification

Record verified live against the Zenodo API (`https://zenodo.org/api/records/3464032`)
at `2026-10-08T13:40:03.373647+00:00`. All nine checks passed:

- `record_id_matches`, `doi_matches`, `concept_doi_matches`, `title_matches`,
  `license_matches`, `publication_date_matches`, `file_set_matches`,
  `file_sizes_match`, `file_md5_checksums_match` — all `true`.

Identity: record 3464032; DOI `10.5281/zenodo.3464032`; concept DOI
`10.5281/zenodo.3464031`; title "Detection of malicious PDF files using a
two-stage machine learning algorithm"; creator Kang He (State Key Laboratory
of Mathematical Engineering and Advanced Computing); publication date
2019-09-28; resource type journal article; access right open.

## 3. Published files and checksum verification

Three published files were downloaded with resume support and verified
against the publisher's published MD5 and byte size. Publisher SHA-256 is not
published for any file; it is honestly recorded as
`PUBLISHER_CHECKSUM_NOT_AVAILABLE` and a locally computed SHA-256 is recorded
instead. All three files: `VERIFIED_SIZE_AND_MD5`.

| File | Size (bytes) | MD5 (published = verified) | Local SHA-256 (prefix) |
|---|---|---|---|
| `MALWARE_PDF_PRE_04-2011.zip` | 129,118,746 | `9d041932d13f4ef494d9ac9768f363f2` | `184f73e21a5f…` |
| `2017-12-05-PDF.7z` | 258,034,184 | `cc17a2fa1d8c765f6e0cf1791560da57` | `a85fbf982231…` |
| `CLEAN_PDF_9000_files.zip` | 683,344,001 | `1fee26f6ef5d01816a13164bfc8a7d27` | `cf007c7062d6…` |

## 4. License and redistribution stance

The record publishes license **CC BY 4.0** (open access), verified as part of
record checking. The raw samples are third-party submissions (VirusTotal
collected), so while the record license covers the deposit, raw-sample
redistribution is explicitly marked `LICENSE_REVIEW_REQUIRED` in the manifest
notes. Derived artifacts (hashes, this report, the manifest) and proper
attribution to the record DOI are allowed under the published license.

## 5. Acquisition procedure and environment

Pipeline: `scripts/datasets/acquire_zenodo_pdfs.py` with modes `record`,
`fetch`, `inspect`, `smoke`, `full`. Downloads stream to
`E:/MalGuard-data/zenodo_3464032/raw` (outside the repo) with Range-resume;
size and MD5 are re-verified after download. Smoke mode rehearses a limited
extract (100 benign / 100 malicious targets); full mode processes every
member. Acceptance rule (single, uniform): `%PDF-` magic at byte 0 of the
member's raw bytes; SHA-256 computed while streaming; no other interpretation
of content.

## 6. Archive structure inspection (static listing)

Static listing only (central directory / header metadata, no member content):

- `MALWARE_PDF_PRE_04-2011.zip`: 10,983 listed entries — 10,982 file members
  (2 `.txt`, 10,980 hash-named, no extension) + 1 directory; 0 nested
  archives; **10,982 encrypted** members.
- `2017-12-05-PDF.7z`: 21,001 listed entries — 21,000 file members
  (10,500 `.json` metadata sidecars + 10,500 hash-named PDFs) + 1 directory;
  **0 encrypted** members (archive itself is password-gated; see §7).
- `CLEAN_PDF_9000_files.zip`: 9,001 listed entries — 9,000 `.pdf` file
  members + 1 directory; **9,000 encrypted** members.

## 7. Encryption and accessibility assessment

- Both ZIP archives set the ZipCrypto encrypted flag on every file member.
  No password is published in the record or its description. Common
  corpus-convention passwords were tried once (`infected`, `malware`, `virus`,
  `pdf`, `password`, empty) and failed; no brute-force or access-control
  bypass was attempted. Those 19,982 members are therefore **not accepted**,
  recorded per member with reason `encrypted_member_unreadable_no_pwd`.
- `2017-12-05-PDF.7z` opens with the standard malware-corpus password
  `infected` via py7zr; extraction is static data-only, producing readable
  raw bytes that then go through the normal `%PDF-` check.

## 8. Extraction method

For every readable member: read raw bytes in 1 MiB chunks; compare the first
five bytes to `%PDF-`; compute SHA-256 over the full stream; if the signature
matches, copy the bytes to `extracted/<archive>/<member>` (outside the repo)
and re-verify by hashing the stored file; record `%%EOF` presence in the last
1 KiB as an advisory field (not an acceptance criterion). Members that fail
the signature check are hashed but not stored. Unsafe member paths are
sanitized (zip-slip guard); empty and >100 MiB members are rejected before
content read; nested archives are not recursively extracted.

## 9. Extraction results and member accounting

Full run: 30,482 file members accounted (10,982 + 10,500 + 9,000), plus
10,500 `.json` sidecars excluded by design as non-sample metadata (recorded in
archive structure).

- Accepted (stored + hashed): **10485**, all from `2017-12-05-PDF.7z`,
  declared label `malicious`.
- Rejected `encrypted_member_unreadable_no_pwd`: 19,982 (10,982 malware ZIP +
  9,000 clean ZIP).
- Rejected `pdf_signature_absent_at_byte_0`: 15 (hash-named members of the 7z
  that are not PDFs).
- Type detection counts: `{"encrypted": 19982, "pdf": 10485, "not_pdf": 15}`.

Accepted-benign count is **0** because the only benign archive
(`CLEAN_PDF_9000_files.zip`) is 100% encrypted and unreadable in this
environment.

## 10. Rejected members and reasons

Every rejected member appears in `rejected_members[]` with archive, member
name, declared label, reason, and size where known. Rejection reason counts:
`encrypted_member_unreadable_no_pwd: 19982`,
`pdf_signature_absent_at_byte_0: 15`. No member is silently dropped: the
accounting invariant `accepted + duplicates + conflict members + cross-source
duplicates == raw PDF total` holds (see focused checks §17).

## 11. Label provenance and declaration

Labels come only from the publisher's file-level declaration (record
description): `MALWARE_PDF_PRE_04-2011.zip` and `2017-12-05-PDF.7z` are
malicious (VirusTotal-detected, by April 2011 / by May 2017);
`CLEAN_PDF_9000_files.zip` is benign (AV-labeled benign at collection). Every
sample entry carries both `declared_label` (publisher) and `label` (retained
identity) — they are never altered; no silent relabeling occurs anywhere in
the pipeline.

## 12. Deduplication against the existing corpus

Global dedup by SHA-256: within-source duplicates among accepted samples = 0;
cross-source duplicates against the existing corpus (`datasets/dike_ole`, 100
benign + 1,871 malicious OLE files) = 0 — the existing corpus contains no PDF
files, so no hash overlap is possible; cross-source duplicate members = 0.
The dedup pool hash-set is computed from the existing corpus at run time and
recorded in the manifest's coverage section.

## 13. Label-conflict handling

Label conflicts (same SHA-256 with different labels, within-source or
cross-source) are quarantined, never silently resolved. Observed:
`label_conflicts: 0`, `label_conflicts_within_source: 0`,
`label_conflicts_cross_source: 0`, `conflict_detail: []` — consistent with
zero cross-source hash overlap and single-source labels for this record.

## 14. Accepted-sample characteristics

- Counts: benign 0 / malicious 10485 / total 10485 (single source
  `2017-12-05-PDF.7z`).
- Sizes: min 679 bytes, median 9,719 bytes, max 20,510,442 bytes; all under
  the 100 MiB ceiling.
- `%%EOF` present in the last 1 KiB for 4,708 of 10,485 samples (44.9%);
  acceptance never depends on this advisory flag (signature-only rule).
- All 10,485 accepted entries have `detected_type: pdf`, `accepted: true`,
  and a 64-hex-char SHA-256; SHA-256s are unique (no duplicates among
  accepted).

## 15. Dataset digest and reproducibility

`dataset_digest` = SHA-256 over the sorted `label:sha256` lines of accepted
samples, joined by `\n` with a trailing `\n`:

`1d0d5537dc7fde438aaa629081975a59afee267f52013e833892f2043b16b479`

Reproduce end-to-end:

```
python scripts/datasets/acquire_zenodo_pdfs.py record
python scripts/datasets/acquire_zenodo_pdfs.py fetch
python scripts/datasets/acquire_zenodo_pdfs.py inspect
python scripts/datasets/acquire_zenodo_pdfs.py smoke
python scripts/datasets/acquire_zenodo_pdfs.py full
```

All inputs are pinned by publisher MD5 + local SHA-256; deterministic ordering
(member sort, sorted digest lines) makes the digest stable across runs.

## 16. Limitations and risks

- **No benign samples**: the benign ZIP (9,000 files) and the pre-2011 malware
  ZIP (10,982 files) are ZipCrypto-encrypted with no published password; 19,982
  members remain unread without a legitimately published key. This is the
  single largest limitation.
- The acquired 10,485 malicious PDFs are therefore malicious-only: the
  dataset cannot on its own support benign/malicious discrimination training.
- 10,485/10,500 7z hash-named members pass `%PDF-`; 15 are non-PDF and
  excluded. Four-digit label imbalance and 2017-era vintage limit external
  validity.
- Publisher SHA-256 unavailable (MD5 only) — integrity rests on MD5 match +
  recorded local SHA-256.
- Raw-sample redistribution requires license review (§4).

## 17. Verification checks executed

Nine focused offline checks in
`tests/unit/test_datasets/test_zenodo_pdf_acquisition.py` (no network, no
extraction, no training): source checksum verification; record verification;
accepted samples are PDFs; extraction count consistency; no duplicate SHA
among accepted; label-conflict quarantine; dataset digest reproducibility;
report/manifest consistency; no raw samples tracked in the repo. The modified
acquisition script was linted with Ruff.

## 18. Final decision (stop condition)

**`PDF_DATASET_PARTIALLY_VALIDATED`** — exactly one stop condition, recorded
in the manifest `notes.final_stop_condition`.

Rationale: the source record, file checksums and 10,485 malicious PDF samples
are fully verified and reproducible (validated part), but the two ZIP archives
(19,982 members, including the entire benign class) are encrypted with no
published password and were not accepted (partial part). The dataset is
recorded as usable only as a malicious-PDF supplement; no training was
performed, and no MalGuard candidate artifact was touched.
