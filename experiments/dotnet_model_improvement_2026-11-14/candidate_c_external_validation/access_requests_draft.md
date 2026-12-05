# Access Request Drafts — FOR USER REVIEW ONLY (DO NOT SEND AUTOMATICALLY)

These drafts are prepared for the user to review, edit, and (optionally) send manually
from their own email account. No external request has been or will be sent
automatically. Do not fabricate affiliation — the user must complete identity fields
themselves.

---

## Draft 1 — BODMAS malware binaries access request

**To:** pirouz.naghavi@gmail.com
**CC:** gangw@illinois.edu
**Subject:** BODMAS dataset access request — managed (.NET) malware PE binaries for static detection research

Dear Mr. Naghavi, Dr. Wang,

I am [USER TO COMPLETE: name, role, organization]. I am working on static
machine-learning detection of managed .NET Windows malware and would like to
request access to the BODMAS malware binary distribution for academic research use.

Purpose and scope:

- Static, non-executing analysis only (PE/CLR header and metadata parsing);
  no dynamic analysis or redistribution of the binaries.
- Our current corpus has very limited coverage of managed 64-bit (AMD64) .NET
  malware; BODMAS's timestamped, family-curated collection would help us
  evaluate generalization on genuinely new families and architectures.
- We would primarily be interested in samples that are managed .NET PE files
  (CLR data directory present), across both I386 and AMD64, and in families not
  represented in prior public .NET corpora.

We will comply with the dataset's usage terms, will not redistribute the
binaries, and can share our evaluation methodology and results.

[USER TO COMPLETE: institutional/company affiliation, contact details, advisor
reference if applicable]

Thank you,
[USER NAME]

---

## Draft 2 — Source D (MDPI AI 2025 paper) raw data inquiry

**To:** [corresponding author Ali A. Alwan — institutional email on the paper's
author list; the user should confirm the exact address from the published PDF,
which was not machine-accessible during our investigation]
**Subject:** Data availability inquiry — "Detecting Malicious .NET Executables Using
Extracted Methods Names" (AI 2025, 6(2):20, doi:10.3390/ai6020020)

Dear Prof. Alwan,

I am [USER TO COMPLETE: name, role, organization]. I read with interest your
2025 paper on detecting malicious .NET executables from extracted method names.

I would like to ask whether the original .NET PE binaries underlying the study
(reportedly 8,759 .NET samples identified among 143,397 malware PE files) are
available to other researchers, and if so under what conditions:

1. Are raw PE binaries (or a subset) shared, and via what channel (repository,
   direct transfer, request)?
2. Are SHA-256 inventories and per-sample labels (family, first-seen,
   architecture) available even where binaries are not?
3. Were samples transformed, "disarmed", or rebased in any way that would alter
   their PE/CLR structures?
4. What are the upstream sources (e.g., VirusShare, threat-intelligence feeds)
   so we can avoid double-counting samples already in our corpus?

Our use would be strictly static (no execution), non-redistributive, and for
evaluating a malware detector's generalization to independently sourced managed
.NET malware.

Thank you,
[USER NAME / AFFILIATION]

---

## Status

- Draft 1 (BODMAS): prepared 2026-11-15, NOT sent. Binaries not acquired in this
  mission; BODMAS remains a high-priority future independent source.
- Draft 2 (Source D): prepared 2026-11-15, NOT sent. The paper's data availability
  statement could not be machine-verified (MDPI blocks automated retrieval); the
  user should open the PDF manually in a browser to confirm before sending.
