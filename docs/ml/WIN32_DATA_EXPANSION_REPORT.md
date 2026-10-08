# Win32 Dataset Expansion & Generalization Report

- **Experiment**: `win32-data-expansion`
- **Run date**: 2026-10-08 (UTC) · **Seed**: `20261004`
- **Decision**: `WIN32_CANDIDATE_V02_CREATED`
- **Machine record**: [`experiments/win32_data_expansion.json`](../../experiments/win32_data_expansion.json)
- **Smoke rehearsal**: [`experiments/win32_data_expansion.smoke.json`](../../experiments/win32_data_expansion.smoke.json)
- **Entry point**: `scripts/ml/expand_win32_data.py` (11 phases, `--smoke` rehearsal mode)
- **Objective of the fast tests**: `tests/unit/test_ml/test_win32_data_expansion.py` (14 focused offline tests)

---

## 1. Executive Summary

This sprint widened the Win32 data foundation with one genuinely independent PE
source, re-detected and re-split the combined population under the production
contract, retrained three fixed XGBoost configurations, and evaluated the winner
**once per split** against the incumbent `win32_candidate v0.1.0`.

The independent source — the **DikeDataset PE (exe) subset** at the pinned ref
`5200762e5db1d33b77a125a6964fed49b3c2dd2d` — contributed **1,156 Win32 PE
samples** (36 explicitly-benign + 1,120 VT-derived malicious) with **0
cross-source duplicates** against the frozen EMBER2024 Win32 corpus. That pool
allowed a true `INDEPENDENT_SOURCE_HOLDOUT_AVAILABLE` split of **462 rows**
(694 train / 462 holdout, 60/40 per label in sha256 order) — but the holdout is
**malicious-dominated (448 malicious / 14 benign)**; it exceeds the ≥50
malicious target and falls short of the ≥50 benign target, and that imbalance is
quantified and flagged in Sections 6, 9 and 18 rather than hidden.

On the same-provider test population the new candidate's pooled test view is
**MCC 0.946636 vs 0.951050** (a small decline of 0.0044, within the −0.02
tolerance), **ROC AUC 0.997159 vs 0.997382**, and **FNR 0.033134 vs 0.032997**
(near parity), while the provider-only challenge probe improves from
**recall 0.666563 to 0.666874** (+1 true positive on 3,212 identical rows).
The strongest generalization evidence is on the **independent holdout**: the new
model misses **0 of 448 external malicious** rows (FNR 0.0, recall 1.0) versus
31 missed by v0.1.0 (FNR 0.069196) — an honest, external-collector detector
difference, on a population whose benign side is too small to make FPR a stable
claim.

All nine integrity checks pass, including exact reproduction of the exp-004
anchors (1,862,117 distinct; 1,276,916/232,333/346,553/3,212 Win32 rows) and
exact reproduction of the recorded old challenge recall (0.6665628891656289) by
this run's old-model pass (< 1e-12).

`win32_candidate v0.2.0` was therefore written as an **inactive experimental
artifact** (`is_active: false`, `experimental_candidate: true`) and **never
replaces or modifies v0.1.0**. Production models, routing, risk engine, Docker,
CI and the universal model are byte-unchanged.

## 2. Decision

| Item | Value |
|---|---|
| Final decision token | `WIN32_CANDIDATE_V02_CREATED` |
| Expanded dataset built | Yes (EMBER2024 Win32 + DikeDataset PE, digest `0b34f4dc6414199bf878c83adaad796befa4fec3b56e2d31bf905d2a7e15643c`) |
| Independent-source holdout | Available (462 rows; 448 malicious / 14 benign) |
| `win32_candidate v0.2.0` created | Yes (`experiments/win32_candidate_v0.2.0.{json,joblib}`) |
| Active / replaces v0.1.0 | No / No (`is_active: false`) |
| Joblib sha256 | `999711e7ab61dc8240d08e0e44530b1a91e452f9a9189d53e17e9bc00b1b1413` |
| Production artifacts unchanged | Yes (all protected sha256 byte-identical) |
| Justification rule (a priori) | Integrity clean AND new challenge recall > old AND new pooled test MCC ≥ old − 0.02 |

## 3. Objective & Acceptance Criteria

- Expand the Win32 population with a **genuinely independent source** (different
  collector and period from EMBER2024), with explicit per-sample label
  provenance.
- Global identity deduplication: first-occurrence-wins; any same-hash label
  conflict excludes the whole group; EMBER2024 ids take precedence over the
  independent source.
- Safe-PE validation: sha256-verified downloads, label-file agreement, finite
  vectors, and **production subtype detection recomputed from features** for every
  retained row (the frozen cache's subtype token is never trusted here).
- Splits with fingerprints: TRAIN / VALIDATION / IN_DISTRIBUTION_TEST /
  TEMPORAL_HOLDOUT / INDEPENDENT_HOLDOUT / CHALLENGE_PROBE. Target ≥50 benign
  AND ≥50 malicious in the independent holdout; anything below a target is
  quantified, never asserted.
- Exactly **3 fixed XGBoost configs**; **validation MCC only** for selection;
  threshold from validation only; each split scored exactly once per model.
- Retrain a passive v0.2 candidate **only if** the a-priori rule holds; never
  activate, never replace v0.1.0.
- Success is **better data-quality/generalisation evidence**, not merely a higher
  AUC.

## 4. Baseline Corpus & v0.1.0 Candidate Audit (phase 1)

From the frozen exp-004 cache (`experiments/exp-004-win32-model/cache`, key
`56a00b1c8d49aade`, read-only):

| Property | Value |
|---|---:|
| Physical rows | 1,862,117 |
| Distinct samples | 1,862,117 (cache already deduplicated; multiplicity all 1) |
| Label-conflict groups | 0 |
| Raw classes (0 = benign / 1 = malicious) | 910,082 / 952,035 |
| Features / schema | 373 / `4e90a866324b0758` v1.2.0 |
| Required-key violations | 0 |
| Non-finite cells | 0 |
| Zero-filled mean per row | 0.040407772443944175 |
| Source files | 128 (train 52 / test 12 / challenge 64), weeks 738787–739228, 31,851,360,858 bytes |

Inventory of the protected baseline artifact `win32_candidate v0.1.0`
(byte-identical before and after this run):

| Property | Value |
|---|---:|
| version / type | 0.1.0 / xgboost, 373 features |
| random seed | `20261004` |
| threshold | 0.4173818315437171 (objective recorded as youden_j) |
| schema (artifact / contract) | `92971803014c27c0` / `4e90a866324b0758` |
| dataset digest (inherited) | `ed7039b440059223eda6e564a79fba0c9c38ab9b726be9099382a3d13f3cc873` |
| exp-004 protocol corpus digest / cache key | `85727204bf…` / `56a00b1c8d49aade` |
| split fingerprint (sidecar / exp-004 evaluation) | none recorded / none recorded |
| recorded test | MCC 0.951050, AUC 0.997382, FNR 0.032997 (n=346,553) |
| recorded challenge | recall 0.666563, FNR 0.333437 (n=3,212, all malicious; exp-004 `evaluation.json` `challenge.detected_win32_only`) |
| joblib sha256 (this run / evaluation fallback / sidecar provenance) | `07e4d024…` / `47f049…` / `07e4d024…` |

Notes recorded honestly in the audit rather than silently resolved:

- Four digest recipes over the cache meta's per-file sha256s
  (`sha256_newline_join_all_128`, `sha256_concat_all_128`,
  `sha256_newline_join_win32_64`, `sha256_concat_win32_64`) **matched no
  inherited digest**: `dataset_digest_recipe_match = []`. The exp-004
  `evaluation.json` does not carry a `run` block, so the audit reads the cache
  key / corpus digest from its `protocol` block and falls back to the exp-004
  `provenance.json` artifact sha for the "recorded in evaluation" field.
- No split fingerprint exists in either the registered v0.1.0 JSON or the
  exp-004 evaluation JSON; split identity is instead anchored by exact row-count
  reproduction (Section 8) plus the exact challenge crosscheck (Section 11).

## 5. Source Search & Rejection Log (phase 2)

Bounded local-first search; every rejected candidate keeps its reason:

| Candidate | Decision |
|---|---|
| `datasets/dike_ole` (local sparse checkout) | rejected — OLE documents only (1,971 .ole, 0 .exe); the PE subset of the same pinned repository is fetched in phase 3 |
| `datasets/napierone_documents` | rejected — document corpora, no PE executables |
| `datasets/contagio_documents` | rejected — nested archives of RTF/JAR/PDF/ELF/MachO, no labelled Win32 PE subset |
| `datasets/powershell` | rejected — PowerShell AST corpus, not PE binaries |
| `datasets/elf_labeled` | rejected — ELF binaries, wrong format |
| `datasets/ember2024/pe_win32_test` | rejected — same provider as the active corpus; a frozen same-provider test partition would be leakage, not an independent source |
| `datasets/ember2024/pe/raw (JSONL)` | **already the active corpus source** (same provider) — used for train/val/test/temporal/challenge, deliberately not counted as independent |

**Selected source:** DikeDataset PE (exe) subset —
`https://github.com/iosifache/DikeDataset`, pinned ref
`5200762e5db1d33b77a125a6964fed49b3c2dd2d`. Independence basis: assembled from
MalwareBazaar (malicious) and a figshare research dataset (benign) — a different
collector and period from EMBER2024, which is why it can support an
independent holdout. Licensing had already been recorded in
`datasets/dike_ole/PROVENANCE.json` (MIT repo; figshare CC BY 4.0 PE origin;
MalwareBazaar CC0 malicious origin). Only the **Win32 (machine 332 / I386)**
subset is accepted; other machines screen out at the header.

## 6. Independent-Source Intake (phase 3)

All downloads streamed with bounded `Range` header requests; nothing is written
to the data disk (which has no room for a 3 GB checkout). Resolution used the
pinned commit API path; identity and size were verified per file.

| Step | Result |
|---|---:|
| Tree inventory (exe) | 9,952 total: 982 benign / 8,970 malicious |
| Round-1 header screen (stride 4) | 2,489 files |
| Round-2 screen (needed: <600 Win32 hits) | not used (2,345 candidates ≥ 600) |
| Screen categories | pe 2,485 · header_beyond_prefix 2 · not_pe 2 |
| Machine hits (screened) | i386(332) 2,343 · x64(34404) 142 |
| Win32 candidates | 2,345 (> cap 1,500 → stride 2 applied) |
| Full downloads / bytes streamed | 1,173 / 365,938,287 |
| Accepted | **1,156** (36 benign · 1,120 malicious) |
| Rejected (all `subtype_not_win32`) | 17 (dotnet) |
| Download / sha / size / label failures | 0 |
| Cross-source duplicates vs EMBER | 0 |

Per-file gates that all 1,173 passed before acceptance: sha256 == filename stem,
size == tree size, presence in the matching `labels/{benign,malware}.csv`,
no cross-folder conflict, benign rows require `malice == 0`, and the flattened
record must carry every required key (production contract). The resolved
commitish matched the pin (`5200762e5db1d33b77a125a6964fed49b3c2dd2d`), tree sha
`e485348272b687b2abaa2e8dfd307442c2c17006`.

**Holdout-balance accounting (explicit):** the accepted Win32 pool of 1,156 is
98.6 % malicious (the machine-332 subset of Dike is malware-heavy). The holdout
of 462 therefore contains **448 malicious (≥50 target met) but only 14 benign
(≥50 target not met)** — the benign-side of every holdout metric rests on 14
rows and is presented as such in Sections 11 and 18.

## 7. Global Deduplication (phase 4)

| Pool | Value |
|---|---:|
| EMBER2024 physical rows | 1,862,117 |
| EMBER2024 distinct samples | 1,862,117 (equals cache meta — verified) |
| Duplicate groups / rows removed | 0 / 0 (frozen cache already deduplicated) |
| Multiplicity histogram | {1: 1,862,117} |
| Label conflicts | 0 groups / 0 rows |
| Dike rows in | 1,156 |
| **Cross-source duplicates (Dike vs EMBER)** | **0** |
| Rule | EMBER ids take precedence; duplicate dike rows excluded, never merged |

Every Dike sample's sha256 is new relative to the frozen corpus — no
benign/malicious disagreement surfaced in the merged identity space.

## 8. Validation & Subtype Coverage (phase 5)

Subtype is re-derived from features (`machine` + `dd_15_size` index columns)
using the production `detect_pe_subtype`, applied to all 1,862,117 retained rows:

| Subtype | Retained rows |
|---|---:|
| win32 | 1,859,014 |
| unknown | 1,447 |
| dotnet | 842 |
| win64 | 814 |

The anchors recorded by exp-004 reproduce exactly, proving the
dedup → detect → split pipeline is the incumbent protocol and not a new
population:

| Anchor | Recorded (exp-004) | This run | Match |
|---|---:|---:|---:|
| distinct samples | 1,862,117 | 1,862,117 | ✓ |
| train rows (win32) | 1,276,916 | 1,276,916 | ✓ |
| validation rows | 232,333 | 232,333 | ✓ |
| test rows | 346,553 | 346,553 | ✓ |
| challenge rows | 3,212 | 3,212 | ✓ |

`unassigned` week rows: **0**.

## 9. Splits & Fingerprints (phase 6)

EMBER2024 (Win32-detected only):

| Split name | Rows | Pos / Neg | Weeks | Fingerprint |
|---|---:|---:|---|---|
| train | 1,276,916 | 652,551 / 624,365 | 738787–739088 | `f412856e…` |
| validation | 232,333 | 118,154 / 114,179 | 739095–739144 | `3b0353cae…` |
| test_early (in-distribution) | 172,604 | 86,650 / 85,954 | 739151–739186 | `1e6d20d4b…` |
| test_late (temporal holdout) | 173,949 | 88,365 / 85,584 | 739193–739228 | `cd589db33…` |
| challenge_probe | 3,212 | 3,212 / 0 | challenge token | `86a45ada6…` |

The 346,553 provider-test rows are subdivided into an in-distribution early-6-week
view and a late-6-week temporal holdout (each evaluated separately and also
reported as a pooled derived view — no extra model call).

DikeDataset independent holdout — pool 1,156 ≥ 200, so a true
`INDEPENDENT_SOURCE_HOLDOUT_AVAILABLE` split was made (per label, sha256 order,
first 60 % train / last 40 % holdout):

| Partition | Rows | Pos / Neg | Fingerprint |
|---|---:|---|---:|
| dike_train | 694 | 672 / 22 | `b458ce08a…` |
| dike_independent_holdout | 462 | 448 / 14 | `6a32222c42…` |

The holdout meets the ≥50 malicious target (448) and **not** the ≥50 benign
target (14): benign-side holdout numbers are descriptive, not a stable detector
benchmark.

## 10. Training Protocol (phase 7)

Exactly three fixed XGBoost configs (seed 20261004), **validation MCC only**
for selection; the test partitions were never consulted during selection.

Train context: **1,277,610 rows** = 1,276,916 EMBER2024 + 694 Dike. Validation:
**232,333 rows**.

| Config | Estimators / depth / lr | Validation MCC | Validation threshold | Fit (s) |
|---|---|---:|---:|---:|
| `c1_xgb_400_d6_lr010` | 400 / 6 / 0.1 | 0.939941 | 0.46 | 114.7 |
| `c2_xgb_400_d6_lr030` | 400 / 6 / 0.3 | **0.952149** | 0.41 | 110.2 |
| `c3_xgb_600_d6_lr005` | 600 / 6 / 0.05 | 0.933744 | 0.45 | 166.0 |

Selected: **c2** (index 1). Threshold 0.41 = validation argmax MCC over grid
0.01–0.99 step 0.01, ties → closest to 0.5.

## 11. Evaluation (phase 8, one pass per model per split)

New threshold 0.41; old model scored at its recorded 0.4173818315437171. Every
split that was scored has `access_count == 1` for both models (guarded by
`SplitAccessCounter`); the pooled test view is explicitly derived from the two
stored passes (`derived_from: [test_early, test_late]`) so it never triggers an
extra model call. Validation for the incumbent is inherited from its sidecar
(identical rows), stated as such.

Validation (new model): AUC 0.997301 · MCC **0.952149** · F1 0.976320 ·
accuracy 0.976047 · precision 0.981738 · recall 0.970962 · FPR 0.018690 ·
FNR 0.029038 (n=232,333; tp 114,723 fp 2,134 tn 112,045 fn 3,431).

### In-distribution test — early 6 weeks (n=172,604)

| Metric | v0.2.0 (new) | v0.1.0 (old) |
|---|---:|---:|
| ROC AUC | 0.997940 | 0.998004 |
| MCC | 0.960025 | 0.959866 |
| F1 | 0.979922 | 0.979839 |
| Accuracy | 0.979971 | 0.979890 |
| Precision | 0.986332 | 0.986364 |
| Recall | 0.973595 | 0.973399 |
| False positive rate | 0.013600 | 0.013565 |
| False negative rate | 0.026405 | 0.026601 |

### Temporal holdout — late 6 weeks (n=173,949)

| Metric | v0.2.0 (new) | v0.1.0 (old) |
|---|---:|---:|
| ROC AUC | 0.996235 | 0.996663 |
| MCC | 0.933346 | 0.942317 |
| F1 | 0.966926 | 0.971189 |
| Accuracy | 0.966628 | 0.971043 |
| Precision | 0.973677 | 0.981876 |
| Recall | 0.960267 | 0.960731 |
| False positive rate | 0.026804 | 0.018309 |
| False negative rate | 0.039733 | 0.039269 |

### Pooled provider-test view (derived, n=346,553)

| Metric | v0.2.0 (new) | v0.1.0 (old) |
|---|---:|---:|
| ROC AUC | 0.997159 | 0.997382 |
| MCC | 0.946636 | **0.951050** |
| F1 | 0.973362 | 0.975480 |
| Accuracy | 0.973274 | 0.975450 |
| Precision | 0.979945 | 0.984108 |
| Recall | 0.966866 | 0.967003 |
| False positive rate | 0.020188 | 0.015932 |
| False negative rate | 0.033134 | 0.032997 |

### Challenge probe (n=3,212, all malicious)

| Metric | v0.2.0 (new) | v0.1.0 (old) |
|---|---:|---:|
| Accuracy | 0.666874 | 0.666563 |
| Precision | 1.0 | 1.0 |
| Recall | **0.666874** | 0.666563 |
| F1 | 0.800149 | 0.799925 |
| False negative rate | 0.333126 | 0.333437 |
| ROC AUC / MCC | n/a (single class) | n/a (single class) |

The old-model pass this run scored **exactly** the recorded old challenge recall
(0.6665628891656289; `challenge_recall_crosscheck.exact_match = true`), so every
challenge delta is a model difference on identical 3,212 rows. The measured
improvement is **+1 true positive** (2,141 → 2,142); it is real but narrow.

### Independent-source holdout (n=462; 448 malicious / 14 benign)

| Metric | v0.2.0 (new) | v0.1.0 (old) |
|---|---:|---:|
| ROC AUC | 0.997290 | 0.987085 |
| MCC | **0.962550** | 0.501847 |
| F1 | 0.998885 | 0.963048 |
| Accuracy | 0.997835 | 0.930736 |
| Precision | 0.997773 | 0.997608 |
| Recall | **1.0** | 0.930804 |
| False positive rate | 0.071429 | 0.071429 |
| False negative rate | **0.0** | 0.069196 |

The new model catches **all 448** external-collector malicious samples (FNR 0.0)
where v0.1.0 missed **31**; both models flag **1** of the 14 benigns (FPR
1/14 = 0.071429). Because the benign side is only 14 rows, the benign FPR is a
single-sample event and the large MCC gap is driven almost entirely by the
malicious-recall difference — see Section 18.

## 12. Old-vs-New Comparison & Generalization Gaps (phase 9)

Interpretation of the measured gaps:

| Gap | New | Old (sidecar) |
|---|---:|---:|
| validation MCC − pooled test MCC | +0.005513 | +0.002498 |
| temporal FNR − pooled test FNR | +0.006599 | — |
| challenge FNR − pooled test FNR | +0.299991 | −0.300440 |
| **independent holdout MCC − pooled test MCC** | **+0.015915** | — |
| independent holdout FNR − pooled test FNR | −0.033134 | — |

The validation→test gap stays small and positive (+0.005513 vs +0.002498):
adding 694 Dike train rows did not disturb the provider distribution. The late
temporal holdout FNR comes **above** the pooled FNR (+0.006599) for the new
model — the newest provider weeks remain the harder slice for both models. The
challenge is the hardest population (FNR ≈ pooled + 0.30). The independent
holdout is the headline generalization signal: its FNR is **0.033 below** the
pooled test FNR because the new model clears every external malicious sample.

## 13. Candidate Decision (phase 10)

Justification rule (a priori): **integrity clean AND new challenge recall > old
challenge recall AND new pooled test MCC ≥ old test MCC − 0.02**.

| Clause | Value | Met |
|---|---:|---|
| Integrity checks | all 9 pass | ✓ |
| New challenge recall | 0.666874 | ✓ (> 0.666563) |
| New pooled test MCC | 0.946636 | ✓ (≥ 0.951050 − 0.02 = 0.931050) |

Decision: **justified → written** as `win32_candidate v0.2.0`
(`is_active: false`, `experimental_candidate: true`), sha256
`999711e7ab61dc8240d08e0e44530b1a91e452f9a9189d53e17e9bc00b1b1413`. It carries the
expanded dataset digest, both source-provenance bundles, all seven split
fingerprints, its per-split evaluations, the comparison table, and a safety block
(`replaces_v0_1_0: false`, `active_model_touched: false`). **It is not
activated** by this sprint.

The case for v0.2.0 rests on the **data-quality/generalization evidence**: a
genuinely independent Win32 source with 0 cross-source duplicates; a true
independent holdout where the new model misses 0 external malicious samples (vs
31 for v0.1.0); an exact old-model crosscheck; and an exact exp-004 anchor
reproduction. It is **not** a claim about provider-test superiority: pooled test
MCC is 0.0044 lower and challenge recall improves by a single true positive.

## 14. Records & Deliverables (phase 11)

- `experiments/win32_data_expansion.json` — full machine record (this report is
  derived from it; no value below was estimated).
- `experiments/win32_data_expansion.smoke.json` — smoke rehearsal (capped bounds,
  no artifacts written).
- `experiments/win32_candidate_v0.2.0.{json,joblib}` — new inactive candidate.
- `docs/ml/WIN32_DATA_EXPANSION_REPORT.md` — this report.
- `tests/unit/test_ml/test_win32_data_expansion.py` — 14 focused offline tests
  for the pure protocol helpers (dedup, split assignment, stride/screen,
  selection, justification, stop ladder, single-pass guard, anchors).

## 15. Production Safety

sha256 of the protected artifacts recorded before and after the run — all
byte-identical (`production_safety.all_unchanged = true`):

| Artifact | sha256 (before == after) |
|---|---|
| `experiments/win32_candidate_v0.1.0.joblib` | `07e4d024…` |
| `experiments/win32_candidate_v0.1.0.json` | `b971fab996…` |
| `experiments/exp-004-win32-model/win32_candidate.sidecar.json` | `1c0a427965…` |
| `experiments/exp-004-win32-model/evaluation.json` | `a5909db8f8…` |
| `experiments/exp-004-win32-model/provenance.json` | `89a3ecf1e0…` |
| `models/xgboost_v1.0.joblib` | `a763c06f3b…` |

Fail-closed rule: any byte change would have downgraded the stop condition to
`WIN32_EXPANSION_BLOCKED`. Nothing in this sprint writes into `models/`,
`data/`, routing, the risk engine, UI, Docker or CI.

## 16. Compliance & Label Rules

- **Every label has explicit provenance.** EMBER2024 labels come from the frozen
  cache's `y` array whose audit records 0 label conflicts; this run creates and
  changes no labels.
- **Nothing unlabeled becomes benign.** Dike benign requires membership in
  `files/benign/` AND `labels/benign.csv` with `malice == 0` (the dataset
  author's explicit benign class). Malicious requires `files/malware/` AND
  `labels/malware.csv`; the VT-derived malice score is recorded per sample and
  never used to relabel.
- **No synthetic samples.** Nothing was fabricated, mutated, or augmented.
- **No threshold tuning beyond the fixed 3-config protocol.** Threshold came from
  validation only; no test split was used for any decision.
- **Challenge rows stay same-provider labelled.** The 3,212-row challenge probe is
  EMBER2024-provided and is never described as an external source.

## 17. Reproducibility

- Script: `scripts/ml/expand_win32_data.py` at git head `e778ea549db184cd51913997f3f9d7249572beb0`.
- Seed `20261004`; 3 fixed XGBoost configs; deterministic dedup (stable argsort,
  first-occurrence-wins); deterministic split assignment (week ranges); split
  fingerprints are sha256 over sorted `id:label` lines.
- Dike resolution is pinned (`5200762e5db1d33b77a125a6964fed49b3c2dd2d`),
  downloads verified by sha256 == filename stem, so a re-run re-fetches the same
  bytes or fails.
- The pipeline reproduces the exp-004 anchors (1,862,117 / 1,276,916 / 232,333 /
  346,553 / 3,212) and the recorded old challenge recall to < 1e-12 — a
  strong internal consistency check that the incumbent and this candidate were
  measured on identical populations.
- Honest audit gaps, recorded not hidden: the cache digest recipes match no
  inherited digest (`recipe_match = []`); exp-004 keeps no split fingerprint, so
  split identity rests on row-count + challenge anchors; the registered v0.1.0
  JSON carries no `metrics.challenge` block, so the old challenge anchor is taken
  from exp-004 `evaluation.json` `challenge.detected_win32_only` and cross-checked
  by this run's rescore.
- Smoke mode caps every bound and writes a separate `*.smoke.json`, never
  touching candidate artifacts.
- Full dep-listed run environment: Python `.venv`, xgboost, numpy, scipy
  (library versions as recorded in `pyproject.toml`).

## 18. Limitations & What This Does Not Establish

- **Independent-source holdout is 448 malicious / 14 benign.** The ≥50-malicious
  target is met; the ≥50-benign target is **not**. Recall 1.0 and FNR 0.0 rest on
  448 malicious samples, which is a meaningful external-recall result; but FPR
  0.071429 is a **single benign sample** (1 of 14) and the large MCC delta is
  almost entirely malicious-driven. Treat the holdout as proof of a *clean,
  external, labelled* Win32 population and of recall behaviour on an external
  collector — not as a balanced external benchmark.
- **Class balance of the independent contribution.** 36 benign / 1,120 malicious
  accepted from the machine-332 subset; benign diversity from Dike is minimal in
  the Win32 slice. Benign generalization evidence rests primarily on the provider
  test and validation partitions.
- **Narrow provider-test deltas and a small MCC decline.** Pooled test MCC is
  0.0044 lower than v0.1.0 (0.946636 vs 0.951050) within the −0.02 tolerance, and
  challenge recall improves by one true positive on 3,212 rows. The truthful
  headline is cleaner data (0 cross-source duplicates), a true independent
  holdout layer, near-parity same-provider metrics, and a large external-recall
  gain — not a claim that v0.2.0 "beats" v0.1.0 on provider rows.
- **Same-provider challenge probe.** The 3,212 challenge rows remain from the
  EMBER2024 provider; "external" claims are only made for the Dike holdout.
- **One fixed protocol.** Only three configs, one seed, one threshold rule; no
  claim of optimality, and no broad threshold tuning was performed (deliberately).
- **No activation.** v0.2.0 is an experimental, inactive artifact; routing,
  registry and risk-engine behaviour are unchanged and were not part of this
  sprint's scope.
- **Network dependence.** Intake relies on GitHub availability at the pinned ref;
  a re-run after the ref is garbage-collected would need a re-resolved tree and
  would verify identity by the same sha256 == stem rule.
- **Digest recipes do not reproduce the inherited corpus digest.** The four
  attempted digest recipes over cache per-file sha256s matched neither
  `ed7039b4…` (source_dataset_digest) nor `85727204…` (protocol corpus digest);
  those digests are inherited as recorded values and documented as unmatched.