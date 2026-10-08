# .NET Dataset Expansion & Generalization Report

- **Experiment**: `dotnet-data-expansion`
- **Run date**: 2026-10-08 (UTC) · **Seed**: `20261004`
- **Decision**: `DOTNET_TRAINING_BLOCKED`
- **Machine record**: [`experiments/dotnet_data_expansion.json`](../../experiments/dotnet_data_expansion.json)
- **Smoke rehearsal**: [`experiments/dotnet_data_expansion.smoke.json`](../../experiments/dotnet_data_expansion.smoke.json)
- **Entry point**: `scripts/ml/expand_dotnet_data.py` (11 phases, `--smoke` rehearsal mode)
- **Fast tests**: `tests/unit/test_ml/test_dotnet_data_expansion.py` (10 focused offline tests)

---

## 1. Executive Summary

This sprint widened the .NET/managed-PE data foundation with one genuinely
independent PE source, re-audited and re-split the population under the
production subtype contract, retrained **three fixed LightGBM configurations**
on the unchanged v0.1.0 training rows, and evaluated each model **once per
split** against the incumbent `dotnet_candidate v0.1.0` — under an a-priori,
fail-closed candidate rule that was fixed in the script, the tests and the
smoke record **before** the full run.

**Independent source.** The **DikeDataset PE (exe) subset** at the pinned ref
`5200762e5db1d33b77a125a6964fed49b3c2dd2d` yielded **9,952 executable files**
(982 benign / 8,970 malware), screened to **160 download candidates**, of which
**151 rows were accepted** (136 benign / 15 malicious) with **0 cross-source
duplicates** against the frozen EMBER2024 corpus. Because the sprint's design
holds this source out of training completely, the training population remains
exactly the **226,441 EMBER rows** used by v0.1.0 (0 independent rows in
training or validation). The independent holdout is
`INDEPENDENT_SOURCE_HOLDOUT_AVAILABLE` with **151 rows (136 benign / 15
malicious)**: benign support **MET** (136 ≥ 50), malicious support **THIN**
(15 < 50) — quantified here and in Sections 9, 11 and 14, never asserted away.

**Results (new candidate run vs incumbent, each at its own recorded
threshold):**

| Population | New | Old | Reading |
|---|---:|---:|---|
| Independent holdout MCC (n=151) | 0.535014 | 0.451597 | new higher on this source |
| Independent holdout FPR | 0.198529 | 0.279412 | 27 vs 38 benign flagged |
| Independent holdout FNR | 0.0 | 0.0 | both catch all 15 positives |
| Pooled provider test MCC (n=60,436) | 0.948045 | 0.952611 | −0.004566, within the −0.02 tolerance |
| Challenge probe recall (n=842, all malicious) | 0.820665 | 0.859857 | 691 vs 724 caught; **regression** |

**Candidate decision.** The pre-registered rule passes **7 of 8 clauses** and
fails exactly one: *new challenge recall 0.8206650831353919 < old
0.8598574821852731*. Fail-closed, no `dotnet_candidate v0.2.0` artifact was
written, and the run stopped at exactly one of the three allowed terminal
conditions: **`DOTNET_TRAINING_BLOCKED`** — expansion and training completed;
the candidate gate did not hold.

**Integrity.** All **11/11 integrity checks are true**, including exact
reproduction of the exp-006 anchors (966,261 distinct; 226,441 / 40,378 /
60,436 / 842 .NET rows), exact rescore of the recorded old challenge recall
(0.8598574821852731 over all 842 rows), single-pass evaluation guards, schema
identity, and **byte-identical protected artifacts** (17 files, sha256 before
== after). `experiments/dotnet_candidate_v0.1.0.joblib` re-verifies to
`691e686b0790b067d5c861af8075cf9b0e9ea557d3fbac7766d47d3c33d88a2c`, the hash
recorded in its provenance. No `dotnet_candidate_v0.2.0.*` file exists.

Total runtime 1,868.923 s (full) and 66.337 s (smoke rehearsal).

## 2. Decision

| Item | Value |
|---|---|
| Final decision token | `DOTNET_TRAINING_BLOCKED` |
| Stop ladder (recorded) | smoke → `SMOKE_RUN`; data-phase exception / integrity failure / 0 independent rows → `DOTNET_DATA_EXPANSION_BLOCKED`; training-phase exception **or candidate rule unmet** → `DOTNET_TRAINING_BLOCKED`; candidate written → `DOTNET_CANDIDATE_V02_CREATED` |
| Allowed stop conditions | `DOTNET_CANDIDATE_V02_CREATED`, `DOTNET_DATA_EXPANSION_BLOCKED`, `DOTNET_TRAINING_BLOCKED` (+ `SMOKE_RUN` for `--smoke` rehearsals) |
| Expansion built | Yes — 151 independent .NET rows accepted; provider population unchanged (328,097 .NET rows) |
| Independent-source holdout | Available (151 rows; 136 benign / 15 malicious; benign support MET, malicious support THIN) |
| `dotnet_candidate v0.2.0` created | **No** — a-priori rule unmet (challenge recall regression) |
| Candidate files present on disk | None (`experiments/dotnet_candidate_v0.2.0.{json,joblib}` do not exist) |
| Activated / replaces v0.1.0 | No / No (`written: false`, `activated: false`, `never_replaces`) |
| v0.1.0 joblib sha256 (re-verified) | `691e686b0790b067d5c861af8075cf9b0e9ea557d3fbac7766d47d3c33d88a2c` |
| Production artifacts unchanged | Yes (17 protected sha256 byte-identical; no tracked repo file modified) |
| Justification rule (a priori, fail-closed) | integrity clean AND holdout ≥ 40 rows with ≥ 5 positives AND new pooled test MCC ≥ old − 0.02 AND new challenge recall ≥ old AND holdout non-inferiority (FNR ≤ old, FPR ≤ old + 0.02, MCC ≥ old − 0.05) |

## 3. Objective & Acceptance Criteria

- **Local discovery first, then one bounded independent source** — 11 local
  candidates examined; 10 rejected with recorded reasons; search stopped once
  the pinned source was identified (bounded 20-minute search honored; no
  further sources sought). ✓
- **Per-source provenance** with `source_name`, `source_url`,
  `version_or_commit`, `license`, `label_definition`, `retrieval_date`,
  `archive_sha256` — all seven fields recorded for the selected source
  (Section 6). ✓
- **Global raw-byte SHA-256 dedup before any split**; label conflicts never
  silently resolved (0 conflicts found; the exclusion rule is unit-tested);
  reproducible fingerprints recorded (Section 11). ✓
- **Phase-1 .NET definition = the actual production logic**
  (`detect_pe_subtype`: CLR Runtime Header presence first, then machine; never
  a filename extension), with accepted/rejected/malicious counts measured
  (Section 5); the subtype contract itself is unchanged. ✓
- **Splits**: TRAIN / VALIDATION / IN_DISTRIBUTION_TEST / `TEMPORAL_HOLDOUT`
  (same provider, explicitly labeled) / INDEPENDENT_SOURCE_HOLDOUT /
  CHALLENGE_PROBE, each with a fingerprint; independent holdout ≥ 50 benign
  AND ≥ 50 malicious else marked THIN with actual counts. ✓ (malicious support
  THIN: 15 of 50)
- **Static PE parsing only** — struct-level header/vector extraction; no CLR
  or assembly loading, no reflection, no decompilers, no execution of
  downloaded binaries. ✓
- **Exact v0.1.0 feature schema** — 373 features, contract schema
  `4e90a866324b0758` v1.2.0, no revision (Section 10). ✓
- **Training discipline**: exactly 3 fixed configs of the existing family
  (LightGBM); selection = validation MCC only; threshold from validation only;
  test/temporal/independent/challenge splits never influence selection,
  threshold, features or preprocessing; each split scored exactly once per
  model (Section 13). ✓
- **Candidate only if justified** — a-priori rule evaluated as written; one
  clause unmet → no artifact (Section 16). ✓
- **Stop at exactly one of the three allowed conditions** →
  `DOTNET_TRAINING_BLOCKED`. ✓
- Success criterion stated up front: **better data-quality and
  generalization evidence, not a headline AUC**; no production-ready or
  real-world-improvement claims. ✓

## 4. Baseline Corpus & v0.1.0 Candidate Audit (phase 1)

From the frozen exp-002 cache (`experiments/exp-002-pe-dotnet-win64/cache`,
key `e412ee4ac6809f43`, read-only):

| Property | Value |
|---|---:|
| Physical rows | 1,926,315 |
| Distinct samples (recorded dedup) | 966,261 (duplicate groups 959,946; removed 960,054; largest group 4) |
| Multiplicity histogram | 1 × 6,315 · 2 × 959,892 · 4 × 54 |
| Label-conflict groups / rows | 0 / 0 |
| Raw classes (0 = benign / 1 = malicious) | 960,000 / 966,315 |
| Features / schema | 373 / `4e90a866324b0758` v1.2.0 (`float64`) |
| Required-key violations / non-finite cells / invalid rows | 0 / 0 / 0 |
| Zero-filled mean per row | 0.06612418010553829 |
| Source files | 192 (train 104 / test 24 / challenge 64), weeks 738787–739228 (64 weeks), 39,256,527,412 bytes |
| Dataset digest (inherited) | `4aae88c3821fdd693b0ed647553be85b290deb822fd1590da37b9507f0f664ad` |

Inventory of the protected baseline artifact `dotnet_candidate v0.1.0`
(byte-identical before and after this run):

| Property | Value |
|---|---:|
| version / type | 0.1.0 / LightGBM, 373 features, `supported_pe_subtypes: ["dotnet"]` |
| random seed | `20261004` |
| threshold | 0.5638518014236128 (objective recorded as `youden_j`) |
| schema (artifact / contract / this run) | `92971803014c27c0` / `4e90a866324b0758` / `4e90a866324b0758` |
| dataset digest | `4aae88c3821fdd693b0ed647553be85b290deb822fd1590da37b9507f0f664ad` |
| split fingerprints (sidecar / evaluation) | `0b128fd3a1d870118f1f1a97599f5f46` / `07e1a793c0a98195517c7eb42321a2ba` |
| active / experimental | `false` / `true` |
| joblib sha256 this run == registered provenance | `691e686b0790b067d5c861af8075cf9b0e9ea557d3fbac7766d47d3c33d88a2c` — **match** |

(The evaluation record's `joblib_sha256` `13050dd7155a80a8749b8bf453c4c12fc8ef260ce1fc0995470c725cd7d1f061`
refers to the exp-006 training-output joblib, a separately protected file whose
sha256 also verifies unchanged.)

Recorded baseline metrics (from the v0.1.0 sidecar — "metrics recorded at
registration time; never independently reproduced" per the model report's
limitation; this run re-derives the challenge figure exactly, see below):

| Split | n | ROC AUC | MCC | F1 | Accuracy | Precision | Recall | FPR | FNR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Validation @ 0.5638518014236128 | 40,378 | 0.9971280851902213 | 0.9521101641458416 | 0.9761664160895177 | 0.9760513150725643 | 0.9741256333316937 | 0.9782157676348547 | 0.02612496274957783 | 0.021784232365145227 |
| Test (pooled) @ 0.5638518014236128 | 60,436 | 0.997221446862166 | 0.9526108740185537 | 0.9763548099468313 | 0.9763055132702363 | 0.976193620814898 | 0.9765160523186682 | 0.023905835543766577 | 0.02348394768133175 |
| Challenge (all malicious) | 842 | — (single class) | — | 0.9246487867177522 | 0.8598574821852731 | 1.0 | 0.8598574821852731 | — | 0.14014251781472684 |

Sidecar scope statement (verbatim): "EMBER2024 dotnet rows detected by
production `detect_pe_subtype`, on the frozen EMBER2024 test weeks; the
threshold was selected on validation only and applied here unchanged. The
challenge figure is a post-hoc false-negative probe on AV-evasive samples and
was never used for selection."

**Anchors.** The five acceptance anchors were quoted from exp-006's
`population.own_subtype_counts` (the .NET-only counts): distinct 966,261; train
226,441; validation 40,378; test 60,436; challenge 842 — **all five matched in
this run**. The evaluation's `run.split_sizes` (660,000 / 120,000 / 179,946 /
6,315) are **full-cache counts across all subtypes**, not .NET split sizes;
both are recorded side by side in `phase_1_audit` so the two cannot be
confused. Exp-006's recorded dedup (physical 1,926,315 → distinct 966,261,
histogram 1×6,315 / 2×959,892 / 4×54) was also re-verified against the cache.

## 5. .NET Subtype Definition & Detection (phase 1)

The phase-1 .NET definition is the **production contract itself**, not a
filename or a cache-side token:

- `malguard.ml.pe_subtypes.detect_pe_subtype` decides `dotnet` from **CLR
  Runtime Header presence** (`dd_15_size ≥ 1`, the COM-descriptor data
  directory size emitted by `flatten_pe_features`) **before any machine
  test** — so AnyCPU assemblies on x64/ARM64 are never misfiled as
  win64/arm64. A malformed size (e.g. −1) never fires `dotnet`; without a CLR
  header the machine code decides (`332` → win32, `34404` → win64, `0` →
  unknown).
- The contract is pinned by unit tests in this sprint: `332+72 → dotnet`,
  `34404+72 → dotnet`, `43620+72 → dotnet`, `332+0 → win32`, `34404+0 →
  win64`, `0+0 → unknown`, `332+(−1) → win32`. The subtype contract and the
  373-feature schema are **unchanged** by this sprint.

Detection was applied at three points, with these counts:

| Point | Accepted | Rejected | Malicious among accepted |
|---|---:|---:|---:|
| Phase-1 cache classification (all 966,261 retained rows) | 328,097 `dotnet` | 638,164 (win64 633,419 · win32 3,219 · unknown 1,526) | 163,216 |
| Phase-3 header screen (advisory, streamed prefix) | 9,932 valid PE + 6 header-beyond-prefix | 14 not-PE | — |
| Phase-3 full extraction on downloaded bytes | 151 `dotnet` | 9 `subtype_not_dotnet` (6 unknown, 3 win32) | 15 |

The header screen is a **cost gate only**: it parses MZ/PE headers from the
streamed prefix and flags CLR presence from the COM-descriptor size. The
authoritative decision is `detect_pe_subtype` on the fully extracted feature
vector. Of 9,952 screened files, 154 screened CLR-positive and 6 had
`e_lfanew` beyond the prefix; all 160 were downloaded. On the full parse, 151
were `dotnet` and 9 were not: 6 decoded as `unknown` (machine `0.0`, 52
zero-filled optional-header cells — the unscreenable, undecodable files) and 3
as `win32` (`dd_15_size 0.0`), i.e. at least three raw-header positives did
not survive the production extraction. They were **rejected, not re-labeled**
— the production contract is authoritative and the screen never overrides it.

Machine distribution of the accepted 151: `332.0` × 133, `34404.0` × 17,
`512.0` × 1 (CLR-first rule keeps an IA64 assembly classified as `dotnet`).

## 6. Source Search & Rejection Log (phase 2)

Local-first enumeration, bounded search, every rejection keeps its reason:

| Candidate | Usable for .NET PE | Reason |
|---|---|---|
| `datasets/sorel` | No | directory exists but contains no files |
| `datasets/bodmas` | No | directory exists but contains no files |
| `datasets/drebin` | No | Android APK/Dex dataset; not PE |
| `datasets/cic_maldroid` | No | Android dataset; not PE |
| `datasets/elf_labeled` | No | ELF binaries, wrong executable format |
| `datasets/napierone_documents` | No | document corpora (DOC/DOCX/ODS/PDF/PPT/XLS); no PE executables |
| `datasets/contagio_documents` | No | nested archives of RTF/JAR/PDF/ELF/MachO; no labeled PE subset |
| `datasets/powershell` | No | PowerShell AST corpus, not PE binaries |
| `datasets/dike_ole` | No (locally) | sparse checkout holds OLE documents only (1,971 `.ole`, 0 `.exe`); the PE subset of the same pinned repo is fetched in phase 3 |
| `datasets/ember2024/pe` (raw JSONL) | No | absent locally (`state: missing`) and the same provider as the incumbent corpus — a same-provider partition would be leakage, not independence |
| `experiments/exp-002-pe-dotnet-win64/cache` | Yes | already the active corpus source; supplies the train/validation/test/temporal/challenge populations and is deliberately **not** counted as independent |

**Selected source** (`rejected_count: 10`; search stopped once the pinned
independent source was identified):

| Field | Value |
|---|---|
| source_name | DikeDataset PE (exe) subset |
| source_url | `https://github.com/iosifache/DikeDataset` |
| version_or_commit | `5200762e5db1d33b77a125a6964fed49b3c2dd2d` (pinned ref, resolved as a commit; tree `e485348272b687b2abaa2e8dfd307442c2c17006`) |
| license | MIT (repository LICENSE, (c) 2021 Iosif George-Andrei); the PE subset originates from the figshare "Malware Detection PE-Based Analysis Using Deep Learning Algorithm Dataset" (**CC BY 4.0**); MalwareBazaar (CC0) applies to the OLE subset only |
| label_definition | benign = file in `files/benign/` **and** its row in `labels/benign.csv` with `malice == 0`; malicious = file in `files/malware/` **and** its row in `labels/malware.csv` (VT-vote-derived malice score recorded, never used to relabel) |
| retrieval_date | pinned ref reused from `datasets/dike_ole/PROVENANCE.json` (`fetched_utc` 2026-10-07); this run streams exe bytes fresh from the pinned commit |
| archive_sha256 | per-file sha256 asserted against the repository tree and the dataset's content-hash filenames; the local OLE checkout's `identity_digest` (`08de1b457bf237871f9594318c49ee32452c441d5bbdb1e926bfeefcecfd07b8`) covers that subset only |
| independence basis | different collector, period and label pipeline from EMBER2024: figshare research dataset (both classes) republished by DikeDataset with author-set labels |
| why selected | the only independent PE source with explicit per-sample label files reachable inside the bounded search |

## 7. Independent-Source Intake (phase 3)

**Inventory** at the pinned commit: 9,952 `exe` files (982 benign / 8,970
malware); other extensions present: `ole` 1,971, `md` 3, `csv` 3, `png` 2, and
one each of no-extension / `bib` / `py` / `sh` / `txt`.

**Header screen** (stride 1 — every file screened; download cap 1,500 not
approached):

| Screen result | Count |
|---|---:|
| Valid PE | 9,932 |
| Not PE | 14 |
| Header beyond streamed prefix | 6 |
| CLR-positive among screened | 154 |
| Machine codes seen | 332 × 9,408 · 34404 × 523 · 512 × 1 |
| Download candidates (CLR-positive or unscreenable) | 160 |

**Download & verification.** 160 attempted, **36,894,337 bytes streamed to
memory** (no repository checkout written). Each file must pass, in order: HTTP
fetch; `≤ 12 MiB` (`MAX_FILE_BYTES`); `sha256(blob) == filename` (the dataset
names files by content hash); `len(blob) == tree size`; label row present with
folder/CSV agreement (`benign_row_nonzero_malice` and `label_folder_conflict`
are rejection outcomes, never relabels); finite production feature vector with
all required keys; `detect_pe_subtype == dotnet`.

| Outcome | Count |
|---|---:|
| accepted | 151 |
| `subtype_not_dotnet` | 9 (6 unknown, 3 win32) |
| all other rejection outcomes (download_failed, skipped_too_large, sha256_mismatch_vs_filename, size_mismatch_vs_tree, label_row_missing, label_folder_conflict, benign_row_nonzero_malice, extraction_failed, required_key_missing, non_finite_vector) | 0 |

**Accepted rows**: 151 (136 benign / 15 malicious); machines `332.0` × 133,
`512.0` × 1, `34404.0` × 17.

## 8. Global Deduplication (phase 4)

Recorded rule (verbatim): "global raw-byte sha256 identity; first occurrence
wins; identity groups with conflicting labels are excluded entirely; ember ids
take dedup precedence and duplicate independent-source rows are excluded,
never merged."

| Source pool | Physical rows | Distinct after dedup | Removed | Label-conflict groups |
|---|---:|---:|---:|---:|
| EMBER cache (provider) | 1,926,315 | 966,261 | 960,054 | 0 |
| Dike PE (independent) | 151 | 151 | 0 | 0 |
| Cross-source duplicates (dike vs ember) | — | — | 0 | — |

Both providers name rows by content hash, so a sample under different
filenames collapses to one identity before any split; no filename is used as
a key anywhere. The conflict path (0 groups observed here) is unit-tested: a
disagreeing identity group is excluded **in full**, never resolved in favor of
one label. `retained_ids_unique: true`; the deduped count matches both the
cache meta (`966,261`) and exp-006's recorded dedup.

## 9. Dataset Cardinality Before & After

| Stage | Rows | Benign | Malicious |
|---|---:|---:|---:|
| Raw cache (physical) | 1,926,315 | 960,000 | 966,315 |
| After global sha256 dedup | 966,261 | — | — |
| Duplicates removed / conflicts / invalid / non-finite / key violations | 960,054 / 0 / 0 / 0 / 0 | — | — |
| Provider rows classified `.NET` | 328,097 | 164,881 | 163,216 |
| Independent tree `exe` inventory | 9,952 | 982 | 8,970 |
| Independent rows accepted by production contract | 151 | 136 | 15 |
| Independent rows after cross-source dedup | 151 (0 removed) | 136 | 15 |
| **Total .NET evidence rows across sources** | **328,248** | **165,017** | **163,231** |

| Per-source share | Rows | Benign | Malicious | Benign:malicious |
|---|---:|---:|---:|---:|
| EMBER2024 .NET | 328,097 | 164,881 | 163,216 | 1.0102 |
| Dike .NET | 151 | 136 | 15 | 9.0667 |

The provider population is **unchanged by design** (328,097 .NET rows — the
same contract-derived count v0.1.0 trained on); the independent source adds
**new evaluation evidence only**, because 100% of it is held out (Section 11).
Provider .NET rows are 33.96% of the deduped cache (328,097 / 966,261); the
independent contribution is 151 of 9,952 inventoried executables (1.52%).

## 10. Validation & Subtype Coverage (phase 5)

Recorded policy (verbatim): "required keys must appear in the flattened record
(`flatten_pe_features` always emits them) or the row is rejected; every vector
must be finite; subtype decided by production `detect_pe_subtype` on machine +
`dd_15_size` (CLR Runtime Header present ⇒ dotnet, before any machine test, so
AnyCPU assemblies are not misfiled)."

| Check | Value |
|---|---:|
| Accepted .NET rows (provider) | 328,097 |
| Rejected non-.NET rows | 638,164 |
| Rows unassigned to a week split | 0 |
| Retained-row subtype counts | dotnet 328,097 · win64 633,419 · win32 3,219 · unknown 1,526 |
| Exp-006 anchors (5 of 5) | all match |

Subtype coverage by source split (all subtypes of the frozen cache; the
independent source is not part of these splits):

| Split | dotnet | unknown | win32 | win64 | split total |
|---|---:|---:|---:|---:|---:|
| train | 226,441 | 38 | 4 | 433,517 | 660,000 |
| validation | 40,378 | 32 | 0 | 79,590 | 120,000 |
| test_early | 30,251 | 8 | 2 | 59,688 | 89,949 |
| test_late | 30,185 | 1 | 1 | 59,810 | 89,997 |
| challenge_probe | 842 | 1,447 | 3,212 | 814 | 6,315 |

**Split-fingerprint recipe audit (honest gap).** Exp-006's recorded
fingerprints (`0b128fd3a1d870118f1f1a97599f5f46` sidecar,
`07e1a793c0a98195517c7eb42321a2ba` evaluation) were targeted with six recorded
recipe attempts — `sha256_sorted_id_label_newline`
(`027c085c64765cc31f6c6cf409cf3bb542f4e1f40a92416549c44f8c91a01a39`), its 32-hex
truncation (`027c085c64765cc31f6c6cf409cf3bb5`),
`sha256_sorted_ids_newline_32` (`32f9cacc2c6541ec071a9537fab40004`),
`sha256_sorted_ids_concat_32` (`4ab39f4e1fc06fd3edbed1ee49c14ee5`),
`md5_sorted_id_label_newline` (`1aceadee457f6e12365764735e966cfe`),
`sha256_row_count` (`88af6e311c28b3a2f6e6efbe1b2fe1a2`) — **none matched**
(`fingerprint_recipe_match: {"sidecar": [], "evaluation": []}`). The same
applies to the inherited dataset digest: `sha256_newline_join_all_files`
(`f12c2d8f8d05d049a6d4931f6b2d993792913d06d45e05cbc882ad6bf43b8397`) and
`sha256_concat_all_files`
(`c8825f125315d725368cc9ea41ad270f611ce296104bab90ea61a8c9f92165f5`) did not
reproduce `4aae88c3…`. These are recorded as unresolved recipe gaps — not
silently ignored, and not needed for this run: every fingerprint this run
relies on is freshly computed and recorded in Section 11.

## 11. Splits, Leakage & Fingerprints (phase 6)

Week rules (frozen from the cache): train ≤ 739088; validation 739095–739144;
test_early 739151–739186; test_late 739193–739228; challenge = `challenge`
split token, any week; independent source has no week notion. Gap weeks are
unassigned and 0 rows fall there.

| Split | Label | Rows | Positives | Negatives | Weeks | Fingerprint (sha256, sorted `id:label`) |
|---|---|---:|---:|---:|---|---|
| train | `TRAIN` | 226,441 | 111,854 | 114,587 | 738787–739088 | `85d5db449645d1c3e1de147acce5feb0a0f787743892a16b75235c922db234cb` |
| validation | `VALIDATION` (selection + threshold only) | 40,378 | 20,244 | 20,134 | 739095–739144 | `01a377e2172c0fae2d7047b1829e2bae9373996f11dbdd9a94ee64d4505fba94` |
| test_early | `IN_DISTRIBUTION_TEST` | 30,251 | 15,195 | 15,056 | 739151–739186 | `aaf4e2b51f72c1712f8e61c273f7f5f7cc8936b7a9ea141ab44813dec7e6187e` |
| test_late | `TEMPORAL_HOLDOUT` (same provider, later weeks) | 30,185 | 15,081 | 15,104 | 739193–739228 | `b00a9d84493ba7426f0cbd8b9ed26e9b660fb43d61f4975f96eae0d4685ef309` |
| challenge_probe | `CHALLENGE_PROBE` (post-hoc, never selection) | 842 | 842 | 0 | 738787–739228 (token) | `0ac0657ca26c55f6012780e527840cfcfab13fb12803599f874ef944c59cab48` |
| independent holdout | `INDEPENDENT_SOURCE_HOLDOUT` (source fully excluded from training and validation) | 151 | 15 | 136 | none (no timestamps) | `e391abcdacd3210ed18e853cb88a50dad60dc7e52e6e2a9d63f972e7c1bd22b0` |

**Holdout rule and support** (100% of accepted independent rows; no dike row
contributes to model fitting, config selection, threshold selection or
preprocessing): status `INDEPENDENT_SOURCE_HOLDOUT_AVAILABLE` (pool ≥ 100).
Support target ≥ 50 benign **and** ≥ 50 malicious → benign **MET** (136),
malicious **THIN** (15). Family distribution: generic 149, trojan 2. The label
files carry no per-sample timestamps, so a temporal split of this source is
**not measurable** and none was constructed.

**Leakage checks:**

| Check | Result |
|---|---|
| Pairwise row-id overlap across the 5 provider splits (10 pairs) | all **0** (`pairwise_all_zero: true`) |
| Cross-source raw-byte sha256 duplicates (dike vs ember) | **0** |
| Source isolation | train/val = EMBER only (independent rows: **0**); holdout = Dike only |
| Family isolation | malicious independent rows in training: **0** (no family clustering built) |
| Temporal ordering | strictly ordered: train ≤ 739088 < val 739095–739144 < test_early 739151–739186 < test_late 739193–739228 (`strictly_ordered: true`) |
| Same sample, different filename | collapsed by content-hash identity in pre-split dedup; no filename key anywhere |
| Cannot be measured (recorded, not guessed) | (1) EMBER label latency vs collection week is not in the cache; (2) the independent source has no per-sample timestamps, so cross-source temporal ordering is unmeasurable; (3) family ground truth beyond the source's own top-family column is unavailable for the provider corpus |

## 12. Training Protocol (phase 7)

- **Family**: LightGBM (the v0.1.0 model family). **Seed**: 20261004.
  **Features**: the exact 373-dim production vector, contract schema
  `4e90a866324b0758` — no learned preprocessing, no imputation, no scaling
  fitted on data (LightGBM consumes the raw finite vectors).
- **Rows**: train 226,441 — all EMBER (`train_rows_independent_source: 0`);
  validation 40,378 — all EMBER. The independent source contributes **zero**
  training or validation rows by design.
- **Context vs incumbent**: v0.1.0 was selected by exp-006 on *validation ROC
  AUC* from a five-model grid and won with `lightgbm_default`
  (n_estimators=400, num_leaves=63, learning_rate=0.1); its threshold is
  `youden_j`. This run uses **3 fixed configs** selected by **validation MCC
  only (no test access)**, with the threshold chosen on validation as argmax
  MCC over the grid 0.01–0.99 step 0.01, ties → closest to 0.5.

| Config | n_estimators / max_depth / learning_rate | Validation MCC | Threshold (validation-only) | Fit s |
|---|---|---:|---:|---:|
| **c1_lgb_400_d-1_lr010 (selected, index 0)** | 400 / −1 / 0.1 | **0.9488836469965954** | 0.60 | 10.881 |
| c2_lgb_400_d8_lr010 | 400 / 8 / 0.1 | 0.946853691136275 | 0.58 | 10.287 |
| c3_lgb_600_d-1_lr005 | 600 / −1 / 0.05 | 0.945876847425546 | 0.65 | 16.110 |

No hyperparameter search beyond these three pre-registered configs was
performed; no test/holdout/challenge data influenced config choice or
threshold.

## 13. Evaluation (phase 8, one pass per model per split)

Thresholds: **new 0.6** (validation argmax-MCC grid) · **old 0.5638518014236128**
(recorded in the v0.1.0 artifact; `youden_j` on validation). Access guards
(`SplitAccessCounter`): new model scored validation, test_early, test_late,
challenge_probe and independent_holdout **exactly once each** (`access_count:
1`); the old model scored test_early, test_late, challenge_probe and
independent_holdout **exactly once each**, with validation **inherited from
its sidecar** (identical rows and threshold, stated as inherited — not
rescored). The pooled test view is explicitly derived from the two stored
passes (`derived_from: ["test_early", "test_late"]`) and triggers no extra
model call.

**Anchor crosscheck**: sidecar 0.8598574821852731 == exp-006 evaluation
0.8598574821852731 == **this run's old-model rescore over all 842 rows**
0.8598574821852731 (`exact_match: true`).

Undefined metrics (single-class populations) are reported as `null` with an
explanation, never as zero: ROC AUC, MCC, FPR and TNR are undefined on the
all-malicious challenge probe; precision/recall/F1/MCC are undefined on
single-class slices. The associated `UndefinedMetricWarning`s during evaluation
are expected, not errors.

### Validation (n = 40,378 — selection split)

| Metric | New @ 0.6 | Old @ 0.5638518014236128 (inherited) |
|---|---:|---:|
| ROC AUC | 0.9967471742918573 | 0.9971280851902213 |
| MCC | 0.9488836469965954 | 0.9521101641458416 |
| F1 | 0.9745310957551826 | 0.9761664160895177 |
| Accuracy | 0.9744415275645153 | 0.9760513150725643 |
| Precision | 0.9737620832511343 | 0.9741256333316937 |
| Recall | 0.9753013238490417 | 0.9782157676348547 |
| FPR | 0.02642296612694944 | 0.02612496274957783 |
| FNR | 0.024698676150958308 | 0.021784232365145227 |
| TP / FP / TN / FN | 19,744 / 532 / 19,602 / 500 | (sidecar rows; not rescored) |

### In-distribution test — early weeks (n = 30,251)

| Metric | New | Old |
|---|---:|---:|
| ROC AUC | 0.9972165470911448 | 0.9975359382228689 |
| MCC | 0.9525492428034555 | 0.9565006300352358 |
| F1 | 0.9763005017163982 | 0.9783181758270726 |
| Accuracy | 0.976265247429837 | 0.978248652937093 |
| Precision | 0.9793391166147937 | 0.979673991948789 |
| Recall | 0.9732806844356696 | 0.976966107272129 |
| FPR | 0.020722635494155154 | 0.020456960680127523 |
| FNR | 0.02671931556433037 | 0.02303389272787101 |
| TP / FP / TN / FN | 14,789 / 312 / 14,744 / 406 | 14,845 / 308 / 14,748 / 350 |

### Temporal holdout — late weeks, same provider (n = 30,185)

| Metric | New | Old |
|---|---:|---:|
| ROC AUC | 0.996629728421327 | 0.9968977461678686 |
| MCC | 0.9435534075538955 | 0.9487219857471332 |
| F1 | 0.9717992850522971 | 0.9743827364797776 |
| Accuracy | 0.971774059963558 | 0.9743581248964718 |
| Precision | 0.9701936421915274 | 0.9727086499702636 |
| Recall | 0.9734102513095949 | 0.9760625953186128 |
| FPR | 0.029859639830508475 | 0.02734375 |
| FNR | 0.026589748690405146 | 0.023937404681387175 |
| TP / FP / TN / FN | 14,680 / 451 / 14,653 / 401 | 14,720 / 413 / 14,691 / 361 |

### Pooled provider-test view (derived, n = 60,436)

| Metric | New | Old |
|---|---:|---:|
| ROC AUC | 0.9969250742418205 | 0.997221446862166 |
| MCC | 0.9480451708755049 | 0.9526108740185537 |
| F1 | 0.9740530177827725 | 0.9763548099468313 |
| Accuracy | 0.9740221060295188 | 0.9763055132702363 |
| Precision | 0.9747618417570786 | 0.976193620814898 |
| Recall | 0.9733452239397543 | 0.9765160523186682 |
| FPR | 0.02529840848806366 | 0.023905835543766577 |
| FNR | 0.02665477606024574 | 0.02348394768133175 |
| TP / FP / TN / FN | 29,469 / 763 / 29,397 / 807 | 29,565 / 721 / 29,439 / 711 |

### Challenge probe (n = 842, all malicious, post-hoc)

| Metric | New @ 0.6 | Old @ 0.5638518014236128 |
|---|---:|---:|
| ROC AUC / MCC / FPR | undefined (single class) | undefined (single class) |
| Recall = accuracy | 0.8206650831353919 | 0.8598574821852731 |
| F1 | 0.9015003261578604 | 0.9246487867177522 |
| Precision | 1.0 | 1.0 |
| FNR | 0.17933491686460806 | 0.14014251781472684 |
| TP / FN (FP = TN = 0) | 691 / 151 | 724 / 118 |

### Independent-source holdout (n = 151; 15 malicious / 136 benign)

| Metric | New @ 0.6 | Old @ 0.5638518014236128 |
|---|---:|---:|
| ROC AUC | 0.9985294117647059 | 0.9965686274509804 |
| MCC | 0.535013547303542 | 0.4515972393545767 |
| F1 | 0.5263157894736842 | 0.4411764705882353 |
| Accuracy | 0.8211920529801324 | 0.7483443708609272 |
| Precision | 0.35714285714285715 | 0.2830188679245283 |
| Recall | 1.0 | 1.0 |
| FPR | 0.19852941176470587 | 0.27941176470588236 |
| FNR | 0.0 | 0.0 |
| TP / FP / TN / FN | 15 / 27 / 109 / 0 | 15 / 38 / 98 / 0 |

Note the operating points differ by protocol: the new threshold (0.6) is the
validation-MCC grid winner, the old threshold (0.5638518014236128) is
`youden_j`. Each model is compared at its own pre-registered threshold;
no post-hoc threshold matching was performed.

## 14. Per-Slice Architecture Analysis (phase 8, sufficiency-flagged)

All slices below are for the **new model at threshold 0.6**. Sufficiency rule:
`n < 100` carries the explicit warning *"metrics are unstable for this slice
and must not be read as a capability claim."*

### Pooled provider test (n = 60,436)

| Machine | n (pos/neg) | Sufficient | ROC AUC | MCC | FNR | FPR |
|---|---:|:--:|---:|---:|---:|---:|
| 332 I386 | 52,216 (26,691 / 25,525) | yes | 0.9972451435812129 | 0.9512543842137492 | 0.023191337904162453 | 0.025582761998041135 |
| 34404 AMD64 | 7,727 (3,549 / 4,178) | yes | 0.9941380071733205 | 0.9224158278309125 | 0.052972668357283745 | 0.026328386787936812 |
| 43620 ARM64 | 133 (24 / 109) | yes | 1.0 | 1.0 | 0.0 | 0.0 |
| 0 UNKNOWN | 357 (12 / 345) | yes | 1.0 | 1.0 | 0.0 | 0.0 |
| 452 ARMNT | 3 (0 / 3) | **no — n < 100** | undefined | undefined | undefined | 0.0 |

AMD64 is the harder in-distribution slice for both windows: FNR 0.05591147350029121
(early, n = 3,756) and 0.05021834061135371 (late, n = 3,971) versus I386's
0.02306032879565573 / 0.02332427536231884. ARM64 passes n ≥ 100 only in the
pooled view (133 rows); the per-window ARM64 slices are **insufficient**
(early n = 49, late n = 84) and are flagged despite perfect recorded scores.

### Challenge probe slices (n = 842, all malicious)

| Machine | n | Sufficient | TP / FN | Recall | FNR |
|---|---:|:--:|---:|---:|---:|
| 332 I386 | 757 | yes | 639 / 118 | 0.8441215323645971 | 0.15587846763540292 |
| 34404 AMD64 | 85 | **no — n < 100** | 52 / 33 | 0.611764705882353 | 0.38823529411764707 |

The challenge regression concentrates in the AMD64 slice (33 of the model's
151 misses), but that slice has only 85 rows and is explicitly
insufficiency-flagged — it cannot support a capability claim in either
direction. The I386 challenge slice (757 rows, sufficient) records recall
0.8441215323645971.

### Independent holdout slices (n = 151; 15 malicious)

| Machine | n (pos/neg) | Sufficient | ROC AUC | MCC | Recall | FPR | TP / FP / TN / FN |
|---|---:|:--:|---:|---:|---:|---:|---|
| 332 I386 | 133 (15 / 118) | yes | 0.9983050847457627 | 0.5535237363722624 | 1.0 | 0.2033898305084746 | 15 / 24 / 94 / 0 |
| 34404 AMD64 | 17 (0 / 17) | **no — n < 100** | undefined (no positives) | undefined | undefined | 0.17647058823529413 | 0 / 3 / 14 / 0 |
| 512 IA64 | 1 (0 / 1) | **no — n < 100** | undefined | undefined | undefined | 0.0 | 0 / 0 / 1 / 0 |

The holdout's entire malicious evidence sits in the I386 slice (15 positives);
the AMD64 and IA64 holdout slices contain no positives at all and are flagged.

## 15. Old-vs-New Comparison & Generalization Gaps (phase 9)

| Split (role) | n | MCC new / old | Recall new / old | FPR new / old | FNR new / old |
|---|---:|---|---|---|---|
| test_early (in-distribution) | 30,251 | 0.9525492428034555 / 0.9565006300352358 | 0.9732806844356696 / 0.976966107272129 | 0.020722635494155154 / 0.020456960680127523 | 0.02671931556433037 / 0.02303389272787101 |
| test_late (`TEMPORAL_HOLDOUT`) | 30,185 | 0.9435534075538955 / 0.9487219857471332 | 0.9734102513095949 / 0.9760625953186128 | 0.029859639830508475 / 0.02734375 | 0.026589748690405146 / 0.023937404681387175 |
| test_pooled (derived) | 60,436 | 0.9480451708755049 / 0.9526108740185537 | 0.9733452239397543 / 0.9765160523186682 | 0.02529840848806366 / 0.023905835543766577 | 0.02665477606024574 / 0.02348394768133175 |
| challenge_probe (post-hoc) | 842 | undefined / undefined | **0.8206650831353919 / 0.8598574821852731** | undefined / undefined | 0.17933491686460806 / 0.14014251781472684 |
| independent_holdout | 151 | 0.535013547303542 / 0.4515972393545767 | 1.0 / 1.0 | 0.19852941176470587 / 0.27941176470588236 | 0.0 / 0.0 |

Recorded generalization gaps:

| Gap | Value |
|---|---:|
| new validation − pooled test MCC | +0.0008384761210905589 |
| old validation − test MCC (sidecar) | −0.0005007098727121129 |
| new temporal − pooled test FNR | −0.0000650273698405944 |
| new challenge − pooled test FNR | **+0.15268014080436232** |
| old pooled − challenge FNR (sidecar) | −0.11665857013339509 |
| new independent − pooled test MCC | −0.4130316235719629 |
| new independent − pooled test FNR | −0.02665477606024574 |
| new independent − pooled test FPR | +0.1732310032766422 |

**Honest reading.** The new run is **not uniformly better**:

- **Independent source**: better on every recorded metric — MCC 0.4516 → 0.5350
  (+0.083416), FPR 0.2794 → 0.1985 (11 fewer benign flagged) at equal FNR 0.0,
  and higher threshold-free AUC (0.996569 → 0.998529). With only **15 external
  positives**, this is directional evidence, not an established effect.
- **Provider population**: slightly worse — pooled test MCC −0.004566 (inside
  the pre-registered −0.02 tolerance), temporal-holdout MCC −0.005169, every
  provider split's recall marginally lower.
- **Challenge probe**: worse — 33 fewer true positives (691 vs 724 of 842) at
  the two models' own thresholds. The probe is all-malicious, so ranking
  quality there is unmeasurable; part of the gap may be the operating point
  (0.6 vs 0.5638518014236128), but matched-threshold scoring was **not**
  performed because the protocol forbids post-hoc threshold work driven by
  evaluation splits.

Cross-source FPR (0.199 vs 0.025 in-distribution) shows both models flag far
more benign on the external collector than on the provider — the strongest
warning against reading in-distribution numbers as deployment behavior.

## 16. Candidate Decision (phase 10)

Recorded rule (verbatim, fixed before the run): *"integrity clean AND
independent holdout ≥ 40 rows with ≥ 5 positives AND new pooled test MCC ≥ old
− 0.02 AND new challenge recall ≥ old AND holdout non-inferiority vs v0.1.0
(FNR ≤ old, FPR ≤ old + 0.02, MCC ≥ old − 0.05)"* — evaluated fail-closed.

| Clause | Threshold | Observed | Result |
|---|---|---|:--:|
| Integrity checks | all true | 11 / 11 true | PASS |
| Holdout rows | ≥ 40 | 151 | PASS |
| Holdout positives | ≥ 5 | 15 | PASS |
| New pooled test MCC | ≥ 0.9326108740185537 (old − 0.02) | 0.9480451708755049 | PASS |
| **New challenge recall** | **≥ 0.8598574821852731 (old)** | **0.8206650831353919** | **FAIL** |
| Holdout FNR | ≤ 0.0 (old) | 0.0 | PASS |
| Holdout FPR | ≤ 0.29941176470588236 (old + 0.02) | 0.19852941176470587 | PASS |
| Holdout MCC | ≥ 0.4015972393545767 (old − 0.05) | 0.535013547303542 | PASS |

**`justified: false`** with exactly one unmet reason (verbatim): *"new
challenge recall 0.8206650831353919 below old 0.8598574821852731"*. The rule
was not modified after seeing results — outcome-shopping would void the
exercise. Consequently `written: false`, `activated: false`, and no
`experiments/dotnet_candidate_v0.2.0.{json,joblib}` file exists on disk (verified
independently of the run record). `dotnet_candidate v0.1.0` remains the
recorded experimental candidate; this run does not modify it.

## 17. Records & Deliverables (phase 11)

| Deliverable | Path |
|---|---|
| Machine record (this run, `stop_condition: DOTNET_TRAINING_BLOCKED`) | `experiments/dotnet_data_expansion.json` |
| Smoke rehearsal (`SMOKE_RUN`) | `experiments/dotnet_data_expansion.smoke.json` |
| Pipeline (11 phases) | `scripts/ml/expand_dotnet_data.py` |
| Focused offline tests (10) | `tests/unit/test_ml/test_dotnet_data_expansion.py` |
| This report | `docs/ml/DOTNET_DATA_EXPANSION_REPORT.md` |

The record's `phase_15_report` note: "written after this JSON from these
literal values" — every number in this report is a literal value from
`experiments/dotnet_data_expansion.json`. `decision_rules` in the record lists
the three allowed stop conditions, the ladder, the a-priori candidate rule,
the independent-holdout rule and the blocked-path rules.

The smoke rehearsal (66.337 s) exercised the full ladder in miniature: stride-64
screen (157 files, 5 CLR-positive candidates), ember caps (train 60,000 /
validation 15,000 / challenge 400 rows), 5 accepted independent rows → holdout
`INDEPENDENT_SOURCE_HOLDOUT_THIN`, all anchors matched pre-cap, protected
artifacts byte-identical, no candidate ever written. Its one false integrity
check (`challenge_rescore_matches_sidecar`) is **by design and annotated in
the smoke record**: smoke caps the challenge probe at 400 rows (recall
0.9375 = 375/400), so "the exact-match crosscheck only applies to the full run
over all 842 rows" — which matched exactly.

## 18. Production Safety

| Protected artifact | sha256 (before **and** after — identical) |
|---|---|
| `experiments/dotnet_candidate_v0.1.0.joblib` | `691e686b0790b067d5c861af8075cf9b0e9ea557d3fbac7766d47d3c33d88a2c` |
| `experiments/dotnet_candidate_v0.1.0.json` | `bb73805a4346cbd6154c4454eccae74d51375c46c9b6c6b5a414bd69eb88f9d3` |
| `experiments/exp-006-dotnet-model/dotnet_candidate.sidecar.json` | `a412a9a2f743d6fb23c09123c8cfa1718f54a93e24f04dfc86d248ac997dba06` |
| `experiments/exp-006-dotnet-model/evaluation.json` | `98e7011cbca52fac6435be270911338f64c7daf3bcb86b1eb84f0836341c3383` |
| `experiments/exp-006-dotnet-model/provenance.json` | `b7dc6adb1d223ddb35aacd5b303253ed02670c1e6ea75f0c39745e760c74f36a` |
| `experiments/exp-006-dotnet-model/exp-006-dotnet-model.joblib` | `13050dd7155a80a8749b8bf453c4c12fc8ef260ce1fc0995470c725cd7d1f061` |
| `models/xgboost_v1.0.joblib` (universal) | `a763c06f3bc03798d6916c335422baa17e650c7a3889a110cf706e7fc58c7ab8` |
| `experiments/win32_candidate_v0.1.0.joblib` | `07e4d024b71a016b1b6202b8f44fd8f3d1fde221b3d8e8a253f4818a4be26a7d` |
| `experiments/win32_candidate_v0.1.0.json` | `b971fab996adfcf27c93913ea8c5e3fda33447629a096033e4ff511cbe7e75d0` |
| `experiments/win32_candidate_v0.2.0.joblib` | `999711e7ab61dc8240d08e0e44530b1a91e452f9a9189d53e17e9bc00b1b1413` |
| `experiments/win32_candidate_v0.2.0.json` | `e476b3cf8573740745df7ff8c966b6d3e194c34b426d871b75a9407d26fa4166` |
| `experiments/win64_candidate_v0.1.0.joblib` | `88a90dfef5b98d69d914d7c628b94324446a3c15ddb669b818efe3a07b3c83ea` |
| `experiments/win64_candidate_v0.1.0.json` | `7635d5212e3ff92d5888ee843699333aa657065cea4f7141b735c06b66820a21` |
| `experiments/win64_candidate_v0.2.0.joblib` | `50af2508334c7f379faf58c9183fe4644d38d9fc0fc0b262e1d353911690a518` |
| `experiments/win64_candidate_v0.2.0.json` | `3c4f7af24cf9b39f3483227ea00ad0c1aacdcf862d18398748afd8c7b0036ce9` |
| `experiments/elf_malware_candidate_v0.1.0.joblib` | `5ddaed390f52fafaf7a49a096ca6c15006011dd52ca791dd82caf230d796a431` |
| `experiments/elf_malware_candidate_v0.1.0.json` | `16937b0aa23d22503d2b54050f922248e7869ff62be9bde8271c6fd860bfeeb7` |

`production_safety.all_unchanged: true`, with the recorded note: "active
universal model, dotnet v0.1.0 candidate, exp-006 evidence, win32/win64/elf
candidates, routing, UI, risk engine, Docker and CI are untouched." After the
run, `git status` shows **only this sprint's four new files** — no tracked
file (production code, candidates, or docs) was modified. No candidate was
activated; no routing, UI or risk-engine change was made; the universal model
is unchanged; no candidate v0.2.0 artifacts exist.

## 19. Compliance & Label Rules

- **Labels come only from repository files**: `labels/benign.csv` rows with
  `malice == 0` inside `files/benign/`, and `labels/malware.csv` rows inside
  `files/malware/`. Folder/CSV disagreement rejects the row
  (`label_folder_conflict`); a "benign" row with non-zero malice rejects
  (`benign_row_nonzero_malice`). VT-vote scores and family columns are
  **recorded as provenance, never used to relabel or to cluster**.
- **No manufactured labels, no synthetic samples, no fabricated rows** — every
  evaluated row is a byte-verified file from a pinned source or the frozen
  cache; the conflict-exclusion rule (0 conflicts observed) is unit-tested so
  a future conflict fails closed rather than being silently resolved.
- **Static PE parsing only**: `struct`-level header and data-directory reads
  plus the production feature vectorizer; no CLR/assembly loading, no
  reflection, no decompilers, no execution of downloaded binaries.
- **Bounded search**: one independent source, searched for at most the
  pre-registered 20 minutes and stopped once pinned; every rejected candidate
  keeps its reason (Section 6).
- **No broad tuning**: exactly 3 pre-registered LightGBM configs, seed 20261004,
  no per-architecture models, no schema redesign, no universal-model change.
- **Isolation**: test, temporal, independent and challenge splits never
  influence config selection, threshold, features or preprocessing; the
  independent source contributes 0 training/validation rows.
- **No activation**: routing, UI, risk engine, Docker, CI untouched; v0.1.0
  remains the sole .NET candidate.

## 20. Reproducibility

- **Commands**: `.venv\Scripts\python.exe scripts\ml\expand_dotnet_data.py`
  (full) and the same with `--smoke` (rehearsal). The full run recorded
  `generated_utc 2026-10-08T05:45:52.523090+00:00`, `git_head
  43234ce7601ad04dbf3fd9215a5b6c604245e457`, seed `20261004`, elapsed
  `1868.923` s. The entry point returns non-zero when no candidate is written
  (by design); the full run exited 1 with `DOTNET_TRAINING_BLOCKED`.
- **Frozen inputs**: cache `experiments/exp-002-pe-dotnet-win64/cache` key
  `e412ee4ac6809f43`, schema `4e90a866324b0758` v1.2.0, 373 features, inherited
  dataset digest `4aae88c3821fdd693b0ed647553be85b290deb822fd1590da37b9507f0f664ad`
  (recipe attempts recorded, none matched — Section 10); independent source at
  commit `5200762e5db1d33b77a125a6964fed49b3c2dd2d`, tree
  `e485348272b687b2abaa2e8dfd307442c2c17006`, per-file sha256 verified against
  content-hash filenames, 36,894,337 bytes streamed, no checkout written.
- **Split identities**: six fingerprints in Section 11 (five provider splits +
  independent holdout), each sha256 over sorted `id:label` lines with the
  recipe recorded in the machine record; pairwise overlap checks all zero.
- **Verification**: `.venv\Scripts\python.exe -m pytest tests\unit\test_ml\test_dotnet_data_expansion.py -q`
  → **10 passed** (dedup/conflict exclusion, fingerprint determinism +
  recipes, split boundaries, production CLR-before-machine contract, header
  screen, download rules, config selection, candidate rule, stop ladder,
  recorded anchors + schema identity) and
  `python -m ruff check` on the two touched files → clean. Expected warnings:
  single-class `UndefinedMetricWarning` on challenge/slice evaluations; smoke's
  annotated 400-row challenge cap.
- **Recorded honesty gaps**: exp-006 fingerprint/digest recipes not
  reproduced (Section 10); old validation metrics inherited, not rescored;
  three "cannot be measured" items listed in Section 11.

## 21. Limitations & What This Does Not Establish

1. **The independent holdout is THIN on malicious support**: 15 positives
   against a ≥ 50 target (benign 136, MET). Every holdout comparison — FNR
   0.0, MCC 0.5350, FPR 0.1985 — rests on 15 positive samples; one changed
   decision would move recall by 6.7 points. No confidence intervals were
   computed, and none of this supports a capability claim.
2. **The expansion added evaluation evidence, not training data.** By design
   100% of the independent source is held out (`train_rows_independent_source:
   0`), so the retrained configs saw exactly the 226,441 EMBER rows v0.1.0
   saw. "Expanded dataset" here means a wider *evaluation* foundation.
3. **The a-priori rule failed and nothing was adjusted.** The candidate gate
   was fixed before the run; the challenge-recall clause missed by 0.039192
   (691 vs 724 of 842). The rule was not relaxed, the threshold was not
   re-picked, and no alternative config was promoted after seeing results.
   There is therefore **no v0.2.0**, and v0.1.0 is unchanged.
4. **Threshold policies differ between the compared models** (validation-MCC
   grid 0.6 vs recorded `youden_j` 0.5638518014236128). Each model is judged
   at its own pre-registered operating point; matched-threshold or
   ranking-quality comparison on the challenge probe is impossible (single
   class, AUC undefined) and was not attempted post hoc.
5. **The challenge regression was not root-caused.** Whether it is operating
   point, configuration, or genuine ranking shift on AV-evasive samples is
   unmeasured; measuring it would require protocol-violating re-scoring.
6. **One independent source is not source diversity.** Independence here is
   provenance-based (different collector, period and label pipeline); a single
   external collector with a 9.07:1 benign:malicious ratio cannot establish
   cross-source generalization, and the extreme cross-source FPR gap (0.199
   external vs 0.025 in-distribution) shows the population shift is far from
   closed.
7. **Sufficiency warnings bound all slice claims**: challenge AMD64 (85),
   holdout AMD64 (17), holdout IA64 (1), ARMNT (3), per-window ARM64 (49 and
   84) are all `n < 100` and explicitly flagged as unstable — including their
   perfect scores. Even the passing ARM64 pooled slice (133) is small.
8. **Temporal claims stop where the data stops**: the independent source has
   no per-sample timestamps (no temporal holdout constructible), EMBER label
   latency is unrecorded, and `TEMPORAL_HOLDOUT` covers only later weeks of
   the same provider — labeled as such, never as independent.
9. **Recorded-digest gaps persist**: the exp-006 split fingerprints and the
   inherited dataset digest were not reproduced by any of the six/two
   recorded recipe attempts; old sidecar metrics (including validation) are
   inherited rather than independently reproduced (the challenge recall was
   the one anchor re-derived exactly this run).
10. **Labels are author-set** (figshare/DikeDataset), not re-verified against
    an external ground truth; family columns were recorded but never validated
    or used.
11. **Nothing here is production evidence**: no candidate was created,
    activated or routed; no production code changed; and no result in this
    report claims real-world improvement, production readiness, or superiority
    over the incumbent in deployment. The honest outcome of this sprint is a
    documented, integrity-checked expansion whose pre-registered retrain gate
    **did not hold** — `DOTNET_TRAINING_BLOCKED`.

A future attempt should first widen the independent malicious support (≥ 50
positives from ≥ 2 external collectors) and pre-register any threshold policy
before scoring; that is new data collection, not a re-analysis of this run.
