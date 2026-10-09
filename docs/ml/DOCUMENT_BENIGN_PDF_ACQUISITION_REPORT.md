# Document Benign PDF Acquisition Report — Independent Benign Corpus Search

Static-only investigation and attempted acquisition of an independent **benign**
raw-PDF dataset to complement MalGuard's existing malicious PDF corpus
(Zenodo 3464032; 10,485 accepted malicious PDFs, 0 benign). No model was
trained; no candidate, routing, feature schema or production artifact was
modified. No PDF byte was ever rendered, parsed or executed — raw-byte
signature detection and SHA-256 only. No raw sample is stored in this
repository.

Headline numbers (verbatim from `experiments/document_benign_pdf_manifest.json`):

| Field | Value |
|---|---|
| Accepted benign samples | 0 |
| Accepted total | 0 |
| Rejected candidates | 3 primary (+5 secondary) |
| Dataset digest (SHA-256) | `01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b` |
| Label definition | explicit documented benign methodology only |
| License review status | `LICENSE_REVIEW_REQUIRED` |
| Stop condition | `BENIGN_PDF_SOURCE_BLOCKED` |

## 1. Objective and scope

Acquire raw bytes of an independent **benign** PDF corpus whose benign label is
backed by an explicit, documented methodology, statically validate the bytes
(`%PDF-` signature at byte 0, SHA-256), deduplicate globally against the
existing corpus, and record every decision deterministically. Constraints
honoured: static analysis only; no execution/rendering; no training; no
modification of the existing `document_malware_candidate` (v0.1.0,
experimental, inactive); no modification of the malicious manifest or its
digest; raw downloads live outside the repository tree
(`E:/MalGuard-data/`); only hashes and provenance are committed. Bounded
discovery: no more than three primary source candidates.

## 2. Sources investigated and bounded discovery

Three primary candidates (A/B/C) plus five secondary candidates were evaluated
against the acceptance policy in §7. The primary candidates span the two
failure modes that jointly determine acceptability: **label quality** and
**raw-byte accessibility**.

| # | Source | Label documented | Raw bytes accessible | Outcome |
|---|---|---|---|---|
| A | Zenodo 3464032 `CLEAN_PDF_9000_files.zip` | yes (AV benign) | no (encrypted) | rejected — access blocked |
| B | IUST-PDFCorpus (Zenodo 3484013) | no | yes | rejected — label absent |
| C | Digital Corpora SAFEDOCS | no | yes | rejected — label absent |

No candidate satisfied **both** conditions simultaneously, so no samples were
acquired. All investigation was static; no access control was bypassed.

## 3. Source A — Zenodo 3464032 `CLEAN_PDF_9000_files.zip`

Record identity was re-verified live against the Zenodo API
(`https://zenodo.org/api/records/3464032`, reached 2026-10-09): DOI
`10.5281/zenodo.3464032`, license `cc-by-4.0`, file set
`CLEAN_PDF_9000_files.zip` / `MALWARE_PDF_PRE_04-2011.zip` / `2017-12-05-PDF.7z`.
The record description states that `CLEAN_PDF_9000_files.zip` contains "9000
benign PDF files" that are "labeled benign by antivirus systems". This is the
**only** source encountered in the bounded search whose documentation asserts an
explicit benign label with a stated methodology (antivirus failure-to-detect).

Accessibility is the blocker. The ZIP sets the ZipCrypto encrypted flag on every
one of its 9,000 members, and no password is published anywhere in the record
(description, notes, related identifiers). Common corpus-convention passwords
were tried once in the prior malicious sprint and failed; no brute-force or
access-control bypass was attempted (and repeating password recovery is
explicitly out of scope). Published size 683,344,001 bytes, published md5
`1fee26f6ef5d01816a13164bfc8a7d27` (this record is the *same* Zenodo deposit as
the malicious corpus already acquired, so it is not an independent source
anyway — see §18).

## 4. Source B — IUST-PDFCorpus (Zenodo 3484013)

Record 3484013 was re-verified live on 2026-10-09: DOI
`10.5281/zenodo.3484013`, license `cc-by-4.0`, files include
`iust_pdfs_6141_files.zip` (477,474,196 bytes, md5
`66b4eeaa1febde23c9da6bcdb4bc3829`; 6,141 PDFs, not encrypted) plus data-object
and coverage variants. The provenance is documented: files were collected from
the Mozilla PDF.js open test corpus, AFL seed PDFs, existing e-books, software
documents and the public web, and are intended for testing, debugging and
qualifying real-world PDF readers / fuzzing seeds.

This documents **validity and provenance, not benignity**. A valid real-world
PDF is not necessarily benign — malicious PDFs are typically structurally valid
too. Neither the Zenodo description, the corpus documentation, nor the
`iust_deep_fuzz` repository (0 occurrences of the word "benign") asserts a
benign or malicious label. Accepting these 6,141 files as the benign class would
require silently upgrading an absent label, which the acceptance policy
forbids. Rejected with reason `rejected_benign_label_absent`.

## 5. Source C — Digital Corpora SAFEDOCS (CC-MAIN-2021-31)

The CC-MAIN-2021-31-PDF-UNTRUNCATED corpus exposes raw real-world web PDFs in
shards (`zipfiles/NNNN-0999/NNNN.zip`, 1,000 PDFs each, ~1.0–1.7 GB per shard,
~8M files total) under freely-re-distributable Digital Corpora terms. The
organising label is **DARPA SafeDocs parser-safety**: a SAFEDOCS split of
real-world unmodified files versus an UNSAFE-DOCS split of malformed/fuzzed
files. "Safe" denotes parser-safety, not malware-freedom; public-web PDFs can
include malicious documents. There is no explicit malware-benign label, so the
source is rejected with reason `rejected_benign_label_absent`.

## 6. Secondary candidates evaluated and rejected

Five further candidates were examined and rejected for a documented reason
(recorded under `secondary_candidates` in the manifest):

- **CIC-Evasive-PDFMal2022** — 5,557 malicious + 4,468 benign with documented
  labels, but the published artifact is a feature CSV and `browse.php` returns
  HTTP 403 "Registration required" → feature-only + registration-gated.
- **PdfRep** (IEEE DataPort, DOI `10.21227/7hnq-dc32`, UMBC) — raw PDFs incl.
  Govdocs benign, but login-gated → access blocked; license review required.
- **RIT-PDFMal-2026** (`Mo-Alani/RIT-PDFMal-2026`) — 13,235 benign / 11,102
  malicious documented, but only `rit-pdfmal-2026.csv.zip` (features) is
  released → no raw bytes.
- **Govdocs1** — ~1M freely-re-distributable `.gov` files, but `by_type/`
  exposes no PDF subset and there is no documented benign-label methodology.
- **Kaggle `fouadtrad2/evasive-pdf-samples`** — 450K malicious / 50K benign
  *generated* evasive records in 27 MB → synthetic features, not raw PDF bytes.

## 7. Acceptance policy applied (benign-label methodology)

A source is acceptable only when its documentation supports the interpretation
of its samples as benign according to a documented methodology (for example an
explicit benign label, or an explicitly documented antivirus failure-to-detect
proxy whose limitations are recorded). Samples whose label is absent,
contradictory, extension-only (`*.pdf`) or failure-to-detect-only-without-
documentation are rejected or quarantined — never silently upgraded. An
acceptable source must additionally expose the **raw bytes** (not only features)
without bypassing access controls, and must carry usable license/reuse terms.

Two independent gates therefore apply: **(1) documented benign label** and
**(2) accessible raw bytes with acceptable licensing**. Both must hold.

## 8. Why accessible corpora fail the benign-label requirement

The accessible raw-PDF corpora (IUST, SAFEDOCS, Govdocs1) document
*validity*, *provenance* or *parser-safety* — none documents *malware
benignity*. Because malware PDFs are usually valid, real-world and
parser-safe, those properties do not support a benign interpretation. The one
source that does document an explicit benign label (Zenodo 3464032 CLEAN) is
encrypted with no published password. The intersection of the two gates is
empty within the bounded search, which is the concrete blocker.

## 9. License and redistribution assessment

Per-source terms were recorded. The qualifying-but-blocked source (Zenodo
3464032) is CC BY 4.0; IUST (Zenodo 3484013) is CC BY 4.0; SAFEDOCS is under
freely-re-distributable Digital Corpora terms; CIC/PdfRep/RIT/Kaggle require
review. Because no source was accepted, the dataset-level
`license_review_status` is recorded as `LICENSE_REVIEW_REQUIRED` and
`source_license` is `null`. Irrespective of outcome: derived artifacts (hashes,
this report, the manifest) may be published with attribution, but **raw PDFs
are never published in Git**.

## 10. Publisher checksum verification status

Publisher checksums were verified from the live records where published:
`CLEAN_PDF_9000_files.zip` md5 `1fee26f6ef5d01816a13164bfc8a7d27` / 683,344,001
bytes (Zenodo 3464032) and `iust_pdfs_6141_files.zip` md5
`66b4eeaa1febde23c9da6bcdb4bc3829` / 477,474,196 bytes (Zenodo 3484013). No
publisher SHA-256 is published for either, so none was invented. No file was
downloaded, so no local download-integrity verification is claimed; the
malicious-sprint checksum table is unchanged.

## 11. Acquisition attempts and access controls

No raw benign bytes were downloaded this sprint. Acquisition of the one
qualifying source was not attempted beyond confirming the encryption/access
state, because obtaining the bytes would require a password that is not
published (prohibited). For the accessible-but-unlabeled sources, acquisition
was deliberately not performed — downloading unlabeled corpora would not
satisfy the acceptance policy and the sprint's stop rule is to document the
blocker rather than accumulate questionable data.

## 12. Static validation performed (helpers verified, no bytes acquired)

The static helpers used by this pipeline are implemented and self-tested
offline in `scripts/datasets/acquire_benign_pdfs.py`:
`is_pdf_bytes` (exact `%PDF-` at byte 0), `sha256_of_bytes`, streamed
`sha256_of_file`, and the deterministic `compute_dataset_digest`. The `smoke`
phase runs these on in-memory byte fixtures with no network and no file access.
Because no source produced accepted bytes, no real sample was signature-checked
or hashed in this sprint — the validator is ready but exercised only on
fixtures.

## 13. Deduplication against the existing corpus (not applicable)

Global SHA-256 deduplication is defined against the accepted set. With 0
accepted samples there is nothing to deduplicate; `duplicate_count` and
`cross_source_duplicate_count` are `0`. The cross-corpus pool
(`datasets/dike_ole/files`, 100 benign + 1,871 malicious, no PDFs) was inspected
in the prior sprint and remains the reuse target if a future acceptable benign
source is acquired.

## 14. Label-conflict handling (not applicable)

Label-conflict quarantine compares SHA-256 identities that arrive with
different labels. With no accepted samples, `conflict_count` is `0` and no
conflict was silently resolved. The policy remains: any conflicting identity is
quarantined per member with an explicit reason and never relabelled.

## 15. Manifest contents and determinism

`experiments/document_benign_pdf_manifest.json` is generated by
`build_manifest()` and contains the required dataset-level fields —
`dataset_name`, `dataset_version_or_commit`, `source_name`, `source_url`,
`source_license`, `retrieval_date`, `label_definition`, `raw_sample_count`,
`accepted_sample_count`, `rejected_sample_count`, `duplicate_count`,
`conflict_count`, `dataset_digest`, `license_review_status` and `samples` — plus
the full `source_records`, `secondary_candidates`, cross-corpus coverage and
`notes`. Unavailable metadata uses explicit `null`. The manifest is
**deterministic**: sample ordering never affects the digest, and two builds with
the same timestamp are byte-identical (enforced in the `smoke` phase and in the
unit tests). It contains no raw bytes and no secrets.

## 16. Dataset digest and reproducibility

The dataset digest is
`sha256("\n".join(sorted(f"{label}:{sha256}")) + "\n")` over accepted samples.
For the empty accepted set this is `sha256("\n")` =
`01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b`. Regenerating
the manifest with `python scripts/datasets/acquire_benign_pdfs.py manifest`
reproduces the same digest, counts and decision; only the human-supplied
`retrieval_date` changes. The existing malicious manifest and its digest
`1d0d5537dc7fde438aaa629081975a59afee267f52013e833892f2043b16b479` are
untouched.

## 17. Verification checks executed

Focused, offline and network-bounded checks (no full suite, no model run):
`smoke` helper self-test (signature handling, SHA-256, empty digest, decision
enumeration, byte-determinism); live Zenodo metadata re-check for records
3464032 and 3484013 (DOI, license, file set — all matched); the printed source
evaluation; and the unit tests in
`tests/unit/test_datasets/test_benign_pdf_acquisition.py` (manifest schema,
decision value, digest reproducibility, source-record completeness, helper
behaviour, no-raw-samples-in-repo, malicious-manifest-unchanged). Ruff is run on
the files created/modified by this sprint only.

## 18. Limitations and risks

- **Label scarcity.** No accessible source documents an explicit benign label.
  Accepting a provenance/validity/parser-safety corpus would be a silent relabel
  and is refused.
- **AV labels are weak by nature.** Even the qualifying CLEAN source labels
  benign by antivirus failure-to-detect, so undetected malware is possible; this
  limitation is recorded rather than hidden.
- **Independence.** Zenodo 3464032 CLEAN is part of the *same deposit* as the
  already-acquired malicious corpus, so it is not an independent source even
  were the password available; the independent benign class remains unfilled.
- **Access-controlled alternatives.** CIC, PdfRep and RIT are registration- or
  login-gated and/or feature-only; they may become viable if the maintainers
  grant raw access and explicit labels under reviewable terms.
- **Time-boxed discovery.** The search was bounded to three primary candidates
  plus five secondary candidates; other sources may exist but were out of scope.

## 19. Final decision (stop condition)

**`BENIGN_PDF_SOURCE_BLOCKED`.** A promising source with an explicit benign
label was identified (Zenodo 3464032 `CLEAN_PDF_9000_files.zip`, AV-labeled
benign) but its raw bytes are encrypted with no published password, and every
accessible raw-PDF corpus (IUST, SAFEDOCS, Govdocs1) documents validity,
provenance or parser-safety rather than benignity. No access control was
bypassed and no unlabeled corpus was relabelled as benign. Zero benign samples
were accepted; the accepted benign count remains 0 and the benign dataset digest
is the empty-set digest
`01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b`. Recommended
next step: obtain documented access to the AV-labeled benign set or an
explicitly benign-labeled research corpus (with reviewable reuse terms and raw
bytes).
