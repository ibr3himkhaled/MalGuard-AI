# PowerShell Data Source Diversity, Provenance & License Validation

**Sprint type:** dataset foundation (discovery, validation, controlled acquisition)
**Date:** 2026-10-09
**Training:** not performed
**Production changes:** none
**Final decision:** `POWERSHELL_SOURCE_PARTIALLY_VALIDATED`

Machine-readable record: `experiments/powershell_data_source_diversity.json`
Supplemental manifest: `experiments/powershell_supplemental_manifest.json`

---

## 1. Executive summary

This sprint asked whether MalGuard can obtain **at least one additional,
independent, trustworthy source of labeled PowerShell scripts** to reduce its
single-source dependence on `wwe123/Benign_and_malicious_PowerShell_scripts`.

Three serious candidates were investigated within the bounded search budget:

| # | Candidate | Raw bytes | Labels | License | Outcome |
| --- | --- | --- | --- | --- | --- |
| 1 | **MPSD** — `das-lab/mpsd` | yes (`.ps1` in tarball) | both classes, category-defined | **absent** (HTTP 404) | accepted with material limitations |
| 2 | `rr4433/Powershell_Malware_Detection_Dataset` | yes (parquet) | integer `label`, **undefined** | **absent** | rejected |
| 3 | `dessertlab/offensive-powershell` → `PSStrikes-commands` | yes (parquet) | **no label field** | `gpl-3.0` | rejected |

MPSD was downloaded through its official GitHub tarball and validated statically:
**8,518 raw labeled `.ps1` samples** (4,316 benign + 4,202 malicious), archive
SHA-256 `ed6e7f8b2809e5c02076d0c93918d2cc1c3f56a737bbf7b4ce84d686d714c047`,
re-verified by recomputation after download.

The central finding is negative and load-bearing:

> **6,954 of 8,518 MPSD samples (81.64%) are byte-identical to samples already
> present in the existing wwe123 corpus. Independence was REFUTED.**

After global deduplication, cross-source label-conflict exclusion and a
PowerShell type gate, the usable supplemental set is **1,543 samples —
1,541 benign and 2 malicious**. That is effectively a **one-class benign
supplement**, not a two-class expansion.

Three material limitations remain: label evidence is undocumented in the
accessible repository, no LICENSE file exists (`LICENSE_REVIEW_REQUIRED`), and
corpus-level independence is refuted. Hence a *partial* validation rather than a
full one. No model was trained, no schema changed and no candidate activated.

---

## 2. Existing PowerShell dataset baseline

Taken from `experiments/script_ml_foundation.json` and
`experiments/exp-009-script-model/provenance.json`:

| Field | Value |
| --- | --- |
| Dataset | `wwe123/Benign_and_malicious_PowerShell_scripts` |
| Source | `https://huggingface.co/datasets/wwe123/Benign_and_malicious_PowerShell_scripts` |
| Archive URL | `.../resolve/main/ast_ps1_by_label.tar.gz` |
| Archive bytes | 5,211,688,057 |
| Archive SHA-256 | `1faaea0e93851f98f74a27e9d64430e1db1da80bd6c56b58c5ffbe7ae12f9fa0` |
| Raw samples | 30,595 |
| Distinct SHA-256 | 26,260 |
| Benign / malicious | 15,173 / 15,422 (label convention `{"0": "benign", "1": "malicious"}`) |
| Rows used for training | 26,242 |
| Declared license | **none.** `dataset.license` records verbatim: *"no license file is declared on the dataset card; usage terms are therefore the publisher's default (all rights reserved) and this is recorded as a limitation rather than assumed away"* (`experiments/script_ml_foundation.json`); `experiments/exp-009-script-model/provenance.json` carries **no license key at all** |
| Detected types (raw) | powershell 30,386; javascript 119; unknown 79; python 4; batch 5; shell 2 |

**Independent re-verification performed this sprint.** The baseline stores only
an aggregate digest, not per-sample hashes, so the cross-source comparison
required a fresh streaming pass over the 5.2 GB archive. Executed in 107.02 s
(finished `2026-10-09T16:49:43.939968+00:00`):

- members hashed: **30,595**
- distinct SHA-256: **26,260**

This reproduces the committed `distinct_sha256` value exactly, confirming the
baseline is intact and giving a verified hash pool for global deduplication.

---

## 3. Existing candidate and schema identity

| Field | Value |
| --- | --- |
| Candidate | `script_candidate` **v0.1.0** |
| Sidecar | `experiments/exp-009-script-model/script_candidate.sidecar.json` |
| Artifact SHA-256 | `c362608873cf754dbbf2d73ec41167eabb6085df9b68ff8e08810bf55d6e7fc2` |
| Schema ID | `26869606c400d673` |
| Features | 55 |
| Supported script types | `["powershell"]` |
| Status | `experimental_candidate` |
| `is_active` / `activated` | `false` / `false` |

**This sprint modified neither the candidate, its sidecar, its artifact, the
schema, nor any routing/production surface.** Verified by focused test
`test_existing_candidate_unchanged` after all changes.

---

## 4. Candidate source evaluation

All values are verified from live metadata or executed measurement. `null`
denotes "not available"; `NOT MEASURED` / `NOT DOCUMENTED` are stated
explicitly rather than inferred.

| Field | MPSD (`das-lab/mpsd`) | `rr4433/...Dataset` | `dessertlab/...` |
| --- | --- | --- | --- |
| source_name | MPSD (das-lab/mpsd) | rr4433/Powershell_Malware_Detection_Dataset | dessertlab/offensive-powershell → PSStrikes-commands |
| source_url | `https://github.com/das-lab/mpsd` | `https://huggingface.co/datasets/rr4433/Powershell_Malware_Detection_Dataset` | `https://huggingface.co/datasets/dessertlab/offensive-powershell` |
| source_version_or_commit | main; repo id 307735836; created 2020-10-27T14:58:31Z; last push 2021-08-30T08:43:13Z; not archived | sha `f1cc55e05f89eb679d515d400b1a74559b42e705`; 2024-11-27T01:24:07Z | sha `1b71c152af5ebc8701c475c77097adcb5928b711`; 2024-05-02T14:02:45Z |
| retrieval_date | 2026-10-09T16:44:39.658431+00:00 | 2026-10-09 | 2026-10-09 |
| source_license | **null** | **null** | `gpl-3.0` |
| raw_bytes_available | yes — plain-text `.ps1` members | yes — parquet `filename`/`content` | yes — parquet `nl`/`code` |
| powerShell_type_confirmed | **yes** (executed: 1,543/1,543 accepted detected `powershell`) | `NOT MEASURED` (not downloaded) | `NOT MEASURED` (not downloaded) |
| benign_count | 4,316 raw | `null` — `NOT DOCUMENTED` | 0 (no label field) |
| malicious_count | 4,202 raw | `null` — `NOT DOCUMENTED` | 0 (no label field) |
| label_definition_benign | README verbatim: *"**powershell_benign_dataset**: The samples in it are benign."* — evidence not documented | `NOT DOCUMENTED` | `NOT APPLICABLE` — no label column |
| label_definition_malicious | README verbatim: *"**malicious_pure**: The samples are malicious."* — evidence not documented | `NOT DOCUMENTED` — bare integer `label`, no semantics | `NOT APPLICABLE` — no label column |
| number_of_sources_within_corpus | `null` — `NOT MEASURED` (no per-sample origin metadata) | `null` | `null` |
| documented_collection_period | `null` — `NOT DOCUMENTED` | `null` | `null` |
| known_family_or_campaign_metadata | `null` — `NOT SUPPLIED` | `null` | `null` |
| known_overlap_with_existing_data | **6,954 / 8,518 = 81.64% byte-identical** | `NOT MEASURED` (rejected before acquisition) | `NOT MEASURED` (rejected before acquisition) |
| license_review_status | `LICENSE_REVIEW_REQUIRED` | `LICENSE_REVIEW_REQUIRED` | `LICENSE_REVIEW_COMPLETED` (`gpl-3.0`) |
| acceptance_status | `accepted_with_material_limitations` | `rejected` | `rejected` |
| rejection_reason | `null` | label semantics undocumented; no license declared | no benign/malicious label field at all |
| row/sample counts (verified) | 12,721 archive members; 8,518 labeled samples | 37,559 rows (train 25,832 + test 11,727); download 7,363,407,260 B | 1,127 rows (901 + 113 + 113); download 116,983 B |

**Local records inspected first, as required.**
`docs/audit/DATASET_STRATEGY.md` line 64 had already listed a das-lab
PowerShell corpus at `https://github.com/das-lab/malicious-powershell-detection`
as **ABSENT** with license "verify". That URL was re-verified this sprint and
returns **HTTP 404** — the repository does not exist under that name. The live
das-lab PowerShell corpus is `das-lab/mpsd` (HTTP 200). This closes an open
project record rather than duplicating it.

---

## 5. Source independence assessment

**Claim tested:** *a different repository URL implies independent samples.*

**Result: REFUTED.**

| Property | Value |
| --- | --- |
| Raw MPSD samples | 8,518 |
| Byte-identical to an existing wwe123 sample | **6,954** |
| Overlap share | **81.64%** (0.816389) |
| Existing corpus distinct hashes | 26,260 (from 30,595 members) |
| Non-overlapping (independent) subset | **1,543** after all gates |

Overlap broken down by declared label:

| MPSD label | raw | cross-source duplicate | cross-source label conflict | within-source repeat | type gate | **accepted** |
| --- | --- | --- | --- | --- | --- | --- |
| benign | 4,316 | 2,754 | 0 | 1 | 20 | **1,541** |
| malicious | 4,202 | 4,194 | 6 | 0 | 0 | **2** |
| **total** | **8,518** | **6,948** | **6** | **1** | **20** | **1,543** |

The two collections are administered by different organisations (CAS/THUNLP lab
vs. a Hugging Face uploader), were published in different venues, and use
different filenames and directory layouts — yet four of every five samples are
byte-identical. Different provenance *metadata* clearly did not produce
different *content*: both corpora evidently draw on the same publicly circulating
PowerShell material.

**Conclusion recorded in the record:** `independence_assessment.result = "REFUTED"`.
Only the 1,543-sample remainder can be described as independent.

---

## 6. Raw-data accessibility

| Candidate | Raw bytes reachable? | Form | Size |
| --- | --- | --- | --- |
| MPSD | **yes** | gzip tarball, plain-text `.ps1` members | 38,184,070 B |
| rr4433 | yes, but not retrieved | parquet shards | 7,363,407,260 B download |
| dessertlab | yes, but not retrieved | 3 parquet shards | 116,983 B download |

MPSD is the only candidate that delivers **raw, per-file script bytes** with a
per-directory class label. rr4433 exposes raw text inside a `content` column but
was rejected earlier on label semantics; dessertlab exposes `nl`/`code` with no
label at all.

No source was rejected for inaccessibility — both rejections are label-driven.

---

## 7. Label provenance

### 7.1 Source terminology preserved verbatim

MPSD `README.md` (4,398 bytes), section *Dataset*:

> All samples are divided into three categories:
> - **malicious_pure**: The samples are malicious.
> - **powershell_benign_dataset**: The samples in it are benign.
> - **mixed_malicious**: All samples are malicious, and each sample is composed
>   of a malicious sample and a random benign sample.

`mixed_malicious` (4,202 members) is the source's own **synthetic** construction
— malicious concatenated with a random benign sample — and was **excluded
entirely** (4,202 members skipped) so that synthetic content can never enter the
manifest.

### 7.2 What the source does *not* document

The repository states **what** each category means but never **how** that
determination was reached: no collection source, no AV verdict, no signature
check, no analyst review, no sandbox report, no timestamps. The accompanying
paper (*Fang Yong, Zhou Xiangyu, Huang Cheng, "Effective method for detecting
malicious PowerShell scripts based on hybrid features", Neurocomputing 448:30–39,
2021, doi 10.1016/j.neucom.2021.03.117*) is paywalled, so the evidence basis
could not be verified from an accessible source.

Consequently every label in the manifest carries this provenance string:

> *source directory category, carried verbatim; MPSD README: 'The samples in it
> are benign.' / 'The samples are malicious.' — underlying collection evidence
> NOT documented in the repository*

Labels are therefore **source-asserted, not independently verified, and are not
upgraded to ground truth**.

### 7.3 No labels were manufactured

No sample was labeled by this sprint. Labels are copied from the source's
directory structure. None of the prohibited shortcuts were used: no sample is
called benign because AV did not detect it, because it came from GitHub, because
it is signed, because it runs, because its filename looks normal, or because it
lacks suspicious keywords; and no sample is called malicious because it contains
suspicious keywords, is obfuscated, matches a security rule, has an alarming
filename, or lacks a signature. The static marker counts in §14 were recorded
**solely as coverage statistics** and explicitly never used to assign or alter a
label.

### 7.4 rr4433 — rejected on label semantics

Its dataset card is auto-generated YAML only (no prose). The `label` column is
`int64` with **no stated meaning**. Undocumented label semantics cannot support
labeled training, so the source was rejected rather than interpreted.

---

## 8. License and usage review

### 8.1 Findings

| Candidate | Evidence | Status |
| --- | --- | --- |
| MPSD | GitHub `/license` API → **HTTP 404**; repo metadata `license` → **null**; no LICENSE blob among 12,721 enumerated files. README offers only a BibTeX **citation request**. | `LICENSE_REVIEW_REQUIRED` |
| rr4433 | HF card carries no `license:` tag; README YAML has no license key | `LICENSE_REVIEW_REQUIRED` |
| dessertlab | `license: gpl-3.0` in README YAML and HF license tag | `LICENSE_REVIEW_COMPLETED` |

**A missing LICENSE file does not grant permission.** MPSD's use is recorded as a
candidate for internal research with an unresolved term; no permission is
inferred from the absence of a license, from GitHub hosting, or from the paper's
citation request.

### 8.2 Usage classes (explicitly distinguished)

| Class | MPSD status | Basis |
| --- | --- | --- |
| **A. Internal academic research / training** | **unresolved but arguably implied** by the paper's citation request — recorded as `LICENSE_REVIEW_REQUIRED`, not as granted | no license text exists |
| **B. Redistribution of raw scripts** | **NOT ESTABLISHED** | no license, no redistribution grant |
| **C. Publishing derived features** | **NOT ESTABLISHED** | derived-output terms unspecified |
| **D. Publishing trained model artifacts** | **NOT ESTABLISHED** | derived-output terms unspecified |

Only class A is even arguable, and it is recorded as unresolved rather than
permitted. The source may be documented as a research candidate while remaining
**unsuitable for redistribution or broader use**.

---

## 9. Acquisition results

Official download mechanism used (GitHub codeload tarball of `das-lab/mpsd`).

| Field | Value |
| --- | --- |
| download URL | `https://codeload.github.com/das-lab/mpsd/tar.gz/refs/heads/main` |
| expected size | `null` — server sent no `Content-Length` (chunked) |
| actual size | **38,184,070 bytes** |
| publisher checksum | `NOT_PUBLISHED` — no checksum published by the source |
| locally calculated SHA-256 | `ed6e7f8b2809e5c02076d0c93918d2cc1c3f56a737bbf7b4ce84d686d714c047` |
| retrieval timestamp | `2026-10-09T16:44:39.658431+00:00` |
| download outcome | `SUCCESS` (15.12 s, streaming, 1 MiB chunks) |
| archive members | 12,721 |
| members excluded (synthetic `mixed_malicious`) | 4,202 |
| labeled raw samples extracted | **8,518** (4,316 benign + 4,202 malicious) |
| storage path | `E:\MalGuard-data\powershell\mpsd` — **outside the repository** |

Only `.ps1` members of the two labeled directories were extracted. No unrelated
file type was downloaded; the tarball contains nothing but README and `.ps1`.
**No downloaded script was executed, imported as a module, or passed to
PowerShell at any point.**

---

## 10. Download integrity

| Check | Result |
| --- | --- |
| Streamed SHA-256 at download | `ed6e7f8b2809e5c02076d0c93918d2cc1c3f56a737bbf7b4ce84d686d714c047` |
| Independent recomputation from the stored file | `ed6e7f8b2809e5c02076d0c93918d2cc1c3f56a737bbf7b4ce84d686d714c047` |
| **`archive_integrity_verified`** | **`true`** |
| Publisher checksum available | no — `NOT_PUBLISHED` |
| Archive readable as tar.gz | yes — 12,721 members enumerated |
| Baseline archive digest re-verified | yes — 30,595 members / 26,260 distinct matches committed value |

Because no publisher checksum exists, integrity rests on the locally computed
digest recorded twice (at download and again on the stored file). Both agree.

---

## 11. Deduplication

Hashing is SHA-256 over **original raw bytes**. Comparison is against the
re-built 26,260-hash pool of the existing corpus.

Every raw sample receives exactly one disposition; the buckets form an **exact
partition** (asserted in code, `total == raw_sample_count`):

| Precedence | Disposition | Count |
| --- | --- | --- |
| 1 | `invalid_sample` (empty/unreadable) | **0** |
| 2 | `cross_source_duplicate` (in wwe123, labels agree) | **6,948** |
| 3 | `cross_source_label_conflict` (in wwe123, labels disagree) | **6** |
| 4 | `label_conflict` (labels disagree inside MPSD) | **0** |
| 5 | `duplicate_within_source` (repeated copy) | **1** |
| 6 | `type_mismatch` (not detected as PowerShell) | **20** |
| 7 | **`accepted`** | **1,543** |
| | **total** | **8,518** ✓ |

Reported accounting:

| Metric | Value |
| --- | --- |
| raw_sample_count | 8,518 |
| accepted_sample_count | 1,543 |
| duplicate_count (within source) | 1 |
| cross_source_duplicate_count | 6,948 |
| cross_source_label_conflict_count | 6 |
| label_conflict_count | 0 |
| invalid_sample_count | 0 |
| type_mismatch_count | 20 |
| raw_overlap_count | **6,954** (81.6389%) |
| within-source repeated hashes / copies | 557 / 2,316 |
| benign_count | **1,541** |
| malicious_count | **2** |
| malicious share of accepted | 0.001296 |
| **dataset_digest** | `5c8c1312eac241cb8f6beab8784ca8be544d7ca51de9587156cd02b59e286a5a` |

`dataset_digest` = SHA-256 over sorted `declared_label:content_sha256` lines of
the accepted samples, with a trailing newline — the project's established
convention.

Duplicate detection used hashes, **not filenames**; identical filenames were
never treated as proof of duplication. Manifest ordering is by SHA-256 and is
fully deterministic (1,543 entries, 1,543 unique, sorted).

---

## 12. Label conflicts

**6 conflicting samples** — the same raw bytes carrying different labels in the
two sources. All six run in a single direction: **MPSD says malicious, wwe123
says benign.** All six are GitHub-derived filenames.

| sha256 (prefix) | MPSD label | wwe123 label | MPSD file | wwe123 member |
| --- | --- | --- | --- | --- |
| `9191183f24df7201` | malicious | benign | `git_130.ps1` | `./ast_ps1_by_label/0/train-00007-of-00010_row02222.ps1` |
| `e776d82de21ab5b3` | malicious | benign | `git_18.ps1` | `./ast_ps1_by_label/0/train-00005-of-00010_row02243.ps1` |
| `2fb27fc77617861e` | malicious | benign | `git_49.ps1` | `./ast_ps1_by_label/0/train-00008-of-00010_row01159.ps1` |
| `8bacaffcb88b8956` | malicious | benign | `git_51.ps1` | `./ast_ps1_by_label/0/train-00009-of-00010_row00554.ps1` |
| `38cacab664e22f87` | malicious | benign | `git_60.ps1` | `./ast_ps1_by_label/0/train-00005-of-00010_row01304.ps1` |
| `4aecb6af96e94d23` | malicious | benign | `git_9.ps1` | `./ast_ps1_by_label/0/train-00007-of-00010_row01616.ps1` |

No conflict was silently resolved and no label was overridden. All six are
**excluded** from the usable supplemental manifest and documented here with
provenance from both sources. Within MPSD itself there are **0** internal label
conflicts.

The consistent direction is itself evidence about label quality: the two sources
disagree systematically on GitHub-hosted offensive-security scripts, which is
exactly where a documented benign-label methodology would matter most.

---

## 13. PowerShell type validation

Static byte/text inspection only — **samples were never executed, imported or
passed to PowerShell**, and feature extraction was deliberately **not**
performed (unnecessary for source validation, and the sprint forbids schema
change).

| Check | Result |
| --- | --- |
| nonempty input | 8,518 / 8,518 nonempty |
| invalid / unreadable | 0 |
| SHA-256 reproducibility | verified — recomputed from raw bytes for a bounded sample, all matched |
| deterministic output | yes — rerun produced identical counts and digest |
| finite numeric values | n/a (no feature vectors produced) |
| malformed input handling | 0 malformed; detector never raised |
| feature extraction performed | **false** |
| expected feature dimension | n/a — not applicable, not measured |

Type detection over all 8,518 valid samples:

| detected type | count |
| --- | --- |
| powershell | 8,489 |
| unknown | 25 |
| python | 3 |
| javascript | 1 |

**Type gate.** The brief forbids Python, JavaScript, Batch and other languages in
the PowerShell dataset, so only `detected_type == "powershell"` may enter the
manifest. Of the 1,563 samples that survived deduplication, **20 were excluded**:
`unknown` 18, `python` 1, `javascript` 1. PowerShell share among those 20+1,543
candidates was 0.987204.

| Final validation | Value |
| --- | --- |
| accepted samples | 1,543 |
| detected `powershell` | **1,543 (100%)** |
| non-PowerShell in manifest | **0** |
| byte size min / median / max | 16 / 2,483 / 1,263,733 bytes |

No sample was reclassified by this sprint; the detector only gates inclusion.

---

## 14. Additional source coverage

Measured over the 1,543 accepted samples (plus the all-sample label scan).

| Metric | Value |
| --- | --- |
| measured samples | 1,543 |
| line count min / median / max | 1 / 84 / 9,206 |
| UTF-8 BOM present (accepted) | 1,527 |
| UTF-16 BOM present | 0 |
| CRLF line endings | 0 (share 0.0) |
| non-ASCII byte samples | 1,528 (0.990279) — essentially all explained by the BOM |

Static substring markers in raw bytes (coverage statistics only — **never used
to assign or alter a label**):

| marker | count |
| --- | --- |
| `[system.reflection` | 107 |
| `-join` | 97 |
| `[char]` | 54 |
| `invoke-expression` | 27 |
| `frombase64string` | 21 |
| `downloadstring` | 10 |
| `amsiutils` | 1 |
| `-encodedcommand` | 1 |

**Encoding artifact discovered — leakage risk.** Byte-order-mark presence is
class-correlated in the raw source:

| declared label | samples | UTF-8 BOM | share |
| --- | --- | --- | --- |
| benign | 4,316 | **1,530** | 0.354495 |
| malicious | 4,202 | **0** | 0.0 |

A UTF-8 BOM occurs in 35.4% of benign samples and **never** in malicious ones.
This is a preprocessing artifact, not a malware signal, but it is precisely the
kind of spurious correlate that produces impressive in-distribution figures and
fails on new data. Any future evaluation of this data must control for it.

Collection period: `NOT DOCUMENTED`. Family/campaign metadata: `NOT SUPPLIED`.
Within-corpus source diversity: `NOT MEASURED` (no per-sample origin metadata).

---

## 15. Generalization value

**What the source genuinely adds**

- An **independent 1,543-sample subset** not present in the existing corpus.
- A peer-reviewed collection origin (Neurocomputing 2021) with verbatim category
  definitions, i.e. an identifiable publisher and a citable methodology —
  whereas the existing source declares no license file at all. The underlying
  label evidence is still not public (§7.2).
- Real size diversity: 16 B – 1.26 MB, median 2,483 B, 1 – 9,206 lines.
- Measurable obfuscation-marker diversity (§14), giving non-trivial content
  variation to learn from.

**What it does *not* add**

- **Not a two-class expansion.** 1,541 benign vs 2 malicious — a one-class
  benign supplement in practice.
- **Not corpus-level independence.** 81.64% overlap with existing data.
- **Not encoding diversity.** Overwhelmingly UTF-8 with BOM and LF endings
  (0 CRLF, 0 UTF-16), i.e. a narrow, near-homogeneous encoding profile.
- **Not label independence.** Both sources label 6 identical scripts
  contradictorily, and neither documents its evidence.
- **No temporal or campaign diversity** — collection period undocumented.

Different source URLs did **not** guarantee independent samples or independent
labels; §5 measures this directly. **No claim of improved generalization is
made**: no training occurred and no independent evaluation was performed. This
sprint produces **no model performance claims of any kind**.

---

## 16. Known limitations

1. **Overlap dominates.** 81.64% of the acquired source duplicates existing
   data; only 1,543 samples are new.
2. **Effectively one-class.** The accepted set is 1,541 benign / 2 malicious and
   must never be presented as a balanced or complete two-class dataset.
3. **Label evidence undocumented.** Both classes are source-asserted; the paper
   is paywalled, so the evidence basis is unverifiable.
4. **License unresolved.** `LICENSE_REVIEW_REQUIRED` — no LICENSE file; only a
   citation request. Redistribution, derived-feature publication and model-
   artifact publication rights are **not established**.
5. **Label conflicts exist and are unresolved by design** — 6 samples excluded,
   not reconciled.
6. **Class-correlated encoding artifact** (UTF-8 BOM) is present in the raw
   source and is a known leakage risk.
7. **No temporal/family/campaign metadata** — no temporal split or coverage
   statement is possible.
8. **Feature extraction was not run** — no statement about feature-space
   compatibility is made here.
9. **No training, evaluation or performance claim** — generalization value is
   asserted only as a hypothesis for future testing.
10. Two of three candidates were rejected on label grounds rather than
    exhaustively characterized; their counts are recorded from verified platform
    metadata, not from downloaded data (`NOT MEASURED` where applicable).

---

## 17. Final decision

```
POWERSHELL_SOURCE_PARTIALLY_VALIDATED
```

**Why not `POWERSHELL_SOURCE_VALIDATED`:** the same token requires documented
labels, usable provenance and sufficiently understood terms. Terms are
unresolved (`LICENSE_REVIEW_REQUIRED`), label *evidence* is undocumented, and
independence — a core acceptance gate — is refuted by 81.64% byte-identical
overlap.

**Why not `POWERSHELL_SOURCE_BLOCKED`:** nothing blocked acquisition. The
tarball downloaded successfully, integrity verified, 8,518 labeled raw samples
validated, 1,543 accepted.

**Why not `POWERSHELL_SOURCE_NOT_FOUND`:** a real, raw-byte, two-class,
category-defined source was found and acquired.

**Why partial:** a useful source *was* acquired, but material limitations remain
in **coverage** (81.64% overlap, one-class remainder), **labels** (evidence
undocumented, 6 conflicts), **licensing** (unresolved) and **independence**
(refuted) — matching the token's definition exactly.

Acceptance criteria were **not** relaxed to reach this result: the two remaining
candidates were rejected on their own merits, the synthetic `mixed_malicious`
tree was excluded, 20 non-PowerShell samples were excluded, and 6 conflicting
samples were excluded rather than reconciled.

---

## 18. Recommended next step

**Do not merge the 1,543 samples into the training set yet.** In order:

1. **Resolve the license** for `das-lab/mpsd` (`LICENSE_REVIEW_REQUIRED`): either
   obtain a written grant from the maintainers, or confine use to internal
   research with a recorded legal note. Redistribution and derived-artifact
   publication remain unestablished.
2. **Seek the label methodology** — request from the authors, or obtain the
   Neurocomputing 2021 paper — and record how benign and malicious were
   determined before any label is used for training.
3. **Find a genuinely independent two-class source**, prioritizing sources with a
   documented benign-label methodology (provenance-based, analyst-reviewed or
   AV-documented — with the qualification preserved). Given 81.64% overlap here,
   independence must be *measured by hashing* before acceptance, never inferred
   from a different URL.
4. **If the 1,543 samples are eventually used**, treat them as a **one-class
   benign supplement only**, and control the UTF-8 BOM artifact explicitly so it
   cannot leak into evaluation.
5. **Reconcile the 6 label conflicts** with documented evidence — or keep them
   permanently excluded. Never resolve them silently.
6. Only then consider a supplemental `script_candidate v0.2.0` with a
   source-aware, leakage-controlled split — as a separate, explicitly authorized
   sprint that keeps v0.1.0 intact.

---

## Appendix A — Focused verification

**Sprint checks** — `tests/unit/test_datasets/test_powershell_supplemental.py`
(**10 passed**):

| # | Check | Result |
| --- | --- | --- |
| 1 | manifest dataset-level provenance fields present | pass |
| 2 | every sample entry has all 10 required fields; no raw content in manifest | pass |
| 3 | license status recorded as `LICENSE_REVIEW_REQUIRED`, never invented | pass |
| 4 | label definitions recorded verbatim with their limitation | pass |
| 5 | SHA-256 reproducibility recomputed from raw bytes | pass |
| 6 | manifest digest deterministic; ordering sorted; hashes unique | pass |
| 7 | accounting forms an exact partition; precedence recorded | pass |
| 8 | report and JSON agree; no fabricated performance metric | pass |
| 9 | existing candidate unchanged (`26869606c400d673`, 55 feats, inactive) | pass |
| 10 | no raw dataset artifact tracked in Git; manifest created outside raw data | pass |

**Existing-candidate regression** — `tests/unit/test_ml/test_script_candidate.py`
(**10 passed**), confirming `script_candidate v0.1.0` and its schema still behave
unchanged after this sprint.

**Ruff:** run only on the Python files created by this sprint
(`scripts/datasets/validate_powershell_supplemental.py`,
`tests/unit/test_datasets/test_powershell_supplemental.py`) — **All checks
passed** (exit 0). The full project test suite was not run.

**Change footprint:** `git status --short` showed **5 new files and 0 modified
files** — no existing candidate, schema, routing, risk, UI, Docker or CI file
was touched.

**Git:** committed locally; **remote push performed: NO**.

**Storage:** raw archives and extracted samples live under
`E:\MalGuard-data\powershell\mpsd\` (outside the repository). Only hashes,
provenance and derived statistics are committed. `git ls-files` confirms **0**
tracked files under `datasets/` and no tracked `.ps1`, `.tar`, `.gz`, `.zip`,
`.7z` or `.parquet` file anywhere in the repository.
