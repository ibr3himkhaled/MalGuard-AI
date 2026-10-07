# Win64 Dataset Expansion & Generalization Report

- **Experiment**: `win64-data-expansion`
- **Run date**: 2026-10-07 (UTC) · **Seed**: `20261004`
- **Decision**: `WIN64_CANDIDATE_V02_CREATED`
- **Machine record**: [`experiments/win64_data_expansion.json`](../../experiments/win64_data_expansion.json)
- **Smoke rehearsal**: [`experiments/win64_data_expansion.smoke.json`](../../experiments/win64_data_expansion.smoke.json)
- **Entry point**: `scripts/ml/expand_win64_data.py` (11 phases, `--smoke` rehearsal mode)
- **Objective of the fast tests**: `tests/unit/test_ml/test_win64_data_expansion.py` (14 focused offline tests)

---

## 1. Executive Summary

This sprint widened the Win64 data foundation with one genuinely independent PE
source, re-detected and re-split the combined population under the production
contract, retrained three fixed LightGBM configurations, and evaluated the
winner **once per split** against the incumbent `win64_candidate v0.1.0`.

The independent source — the **DikeDataset PE (exe) subset** at the pinned ref
`5200762e5db1d33b77a125a6964fed49b3c2dd2d` — contributed **506 Win64 PE samples**
(503 explicitly-benign + 3 VT-derived malicious) with **0 cross-source
duplicates** against the EMBER2024 corpus. That pool was large enough for a true
independent-source holdout of **202 rows** (304 train / 202 holdout, 60/40
per-label by sha256 order).

On the same provider-test population the new candidate's pooled test view is:
**MCC 0.966044 vs 0.965641**, **ROC AUC 0.998381 vs 0.998274**, and
**FNR 0.015840 vs 0.018067**, while the provider-only challenge probe improves
from **recall 0.567568 to 0.610565** (FNR 0.432432 → 0.389435). All nine
integrity checks pass, including exact reproduction of the exp-005 anchors
(966,261 distinct; 433,517/79,590/119,498/814 Win64 rows) and exact reproduction
of the sidecar's recorded challenge recall (0.567568) by this run's old-model
pass.

`win64_candidate v0.2.0` was therefore written as an **inactive experimental
artifact** (`is_active: false`, `experimental_candidate: true`) and **never
replaces or modifies v0.1.0**. Production models, routing, risk engine, Docker,
CI and the universal model are byte-unchanged.

**What this result does not do is claim production readiness.** The
independent-source holdout contains only **1 malicious row of 202**, so its
MCC/F1 on positives are statistically meaningless; those numbers are recorded
as-is and flagged in Section 18.

## 2. Decision

| Item | Value |
|---|---|
| Final decision token | `WIN64_CANDIDATE_V02_CREATED` |
| Expanded dataset built | Yes (EMBER2024 + DikeDataset PE, digest `fb5a52b6595ea013658abadf486c5bd6044ba36a58cafb1006462f62a7f6a3f8`) |
| Independent-source holdout | Available (202 rows) |
| `win64_candidate v0.2.0` created | Yes (`experiments/win64_candidate_v0.2.0.{json,joblib}`) |
| Active / replaces v0.1.0 | No / No (`is_active: false`) |
| Joblib sha256 | `50af2508334c7f379faf58c9183fe4644d38d9fc0fc0b262e1d353911690a518` |
| Production artifacts unchanged | Yes (all protected sha256 byte-identical) |
| Justification rule (a priori) | Integrity clean AND new challenge recall > old AND new pooled test MCC ≥ old − 0.02 |

## 3. Objective & Acceptance Criteria

- Expand the Win64 population with a **genuinely independent source** (different
  collector and period from EMBER2024), with explicit per-sample label
  provenance.
- Global identity deduplication: first-occurrence-wins; any same-hash label
  conflict excludes the whole group; EMBER2024 ids take precedence over the
  independent source.
- Safe-PE validation: hash-verified downloads, label-file agreement, finite
  vectors, and **production subtype detection recomputed from features** for every
  retained row (the frozen cache's subtype token is never trusted here).
- Splits with fingerprints: TRAIN / VALIDATION / IN_DISTRIBUTION_TEST /
  TEMPORAL_HOLDOUT / INDEPENDENT_HOLDOUT / CHALLENGE_PROBE.
- Exactly **3 fixed LightGBM configs**; **validation MCC only** for selection;
  threshold from validation only; each split scored exactly once per model.
- Retrain a passive v0.2 candidate **only if** the a-priori rule holds; never
  activate, never replace v0.1.0.
- Success is **better data-quality/generalisation evidence**, not merely a higher
  AUC.

## 4. Baseline Corpus & v0.1.0 Candidate Audit (phase 1)

From the frozen exp-002 cache (`experiments/exp-002-pe-dotnet-win64/cache`,
key `e412ee4ac6809f43`, read-only):

| Property | Value |
|---|---:|
| Physical rows | 1,926,315 |
| Distinct samples | 966,261 |
| Label-conflict groups | 0 |
| Raw classes (0 = benign / 1 = malicious) | 960,000 / 966,315 |
| Features / schema | 373 / `4e90a866324b0758` v1.2.0 |
| Required-key violations | 0 |
| Non-finite cells | 0 |
| Zero-filled mean per row | 0.06612418010553829 |
| Source files | 192 (train 104 / test 24 / challenge 64), weeks 738787–739228, 39,256,527,412 bytes |

Inventory of the protected baseline artifact `win64_candidate v0.1.0`
(byte-identical before and after this run):

| Property | Value |
|---|---:|
| version / type | 0.1.0 / lightgbm, 373 features |
| maxrows seed | `20261004` |
| threshold | 0.4438249267177033 (objective recorded as youden_j) |
| schema (artifact / contract) | `92971803014c27c0` / `4e90a866324b0758` |
| dataset digest (inherited) | `9f6a4a947c34bcbc4588718ee2109dda4d90fecfc38939b41842c2c9bfc59e59` |
| split fingerprint (sidecar / evaluation.json) | `d03d543f8480aac793449521dd95f045` / `07e1a793c0a98195517c7eb42321a2ba` |
| recorded test | MCC 0.965641, AUC 0.998274, FNR 0.018067 (n=119,498) |
| recorded challenge | recall 0.567568, FNR 0.432432 (n=814, all malicious) |
| joblib sha256 (this run / evaluation / sidecar) | `88a90dfe…` / `1b5802c6…` / `88a90dfe…` |

The v0.1.0 test rows (119,498) equal early + late provider-test weeks
(59,688 + 59,810) after subtype detection, confirming the incumbent was measured
on exactly the population this run re-measures with a finer temporal split.

## 5. Source Search & Rejection Log (phase 2)

Bounded local-first search; every rejected candidate keeps its reason:

| Candidate | Decision |
|---|---|
| `datasets/dike_ole` (local sparse checkout) | rejected — OLE documents only (1,971 .ole, 0 .exe) |
| `datasets/napierone_documents` | rejected — document corpora, no PE executables |
| `datasets/contagio_documents` | rejected — nested archives of RTF/JAR/PDF/ELF/MachO, no labelled Win64 PE subset |
| `datasets/powershell` | rejected — PowerShell AST corpus, not PE binaries |
| `datasets/elf_labeled` | rejected — ELF binaries, wrong format |
| `datasets/ember2024/pe_win32_test` | rejected — same provider, not independent, not Win64 |
| `datasets/ember2024/pe/raw (JSONL)` | **already the active corpus source** (same provider) — used for train/val/test/temporal/challenge, deliberately not counted as independent |

**Selected source:** DikeDataset PE (exe) subset —
`https://github.com/iosifache/DikeDataset`, pinned ref
`5200762e5db1d33b77a125a6964fed49b3c2dd2d`. Independence basis: assembled from
MalwareBazaar (malicious) and a figshare research dataset (benign) — a different
collector and period from EMBER2024, which is why it can support an
independent holdout. Licensing had already been recorded in
`datasets/dike_ole/PROVENANCE.json` (MIT repo; figshare CC BY 4.0 PE origin;
MalwareBazaar CC0 malicious origin).

## 6. Independent-Source Intake (phase 3)

All downloads streamed with `Range` header requests; nothing is written to the
data disk (which has no room for a 3 GB checkout). Resolution used the pinned
commit API path; identity and size were verified per file.

| Step | Result |
|---|---:|
| Tree inventory (exe) | 9,952 total: 982 benign / 8,970 malicious |
| Round-1 header screen (stride 4) | 2,489 files |
| Round-2 screen (needed: <600 Win64 hits) | 7,463 remaining — yes, used |
| Total screened | 9,952 (pe 9,932 · header_beyond_prefix 6 · not_pe 14) |
| Machine hits | i386(332) 9,408 · IA64(512) 1 · x64(34404) 523 |
| 64-bit candidates | 530 (≤ cap 1,500, no download stride) |
| Full downloads / bytes streamed | 530 / 85,205,496 |
| Accepted | **506** (503 benign · 3 malicious) |
| Rejected (all `subtype_not_win64`) | 24 (18 dotnet · 6 unknown) |
| Download / sha / size / label failures | 0 |

Per-file gates that all 530 passed before acceptance: sha256 == filename stem,
size == tree size, presence in the matching `labels/{benign,malware}.csv`,
no cross-folder conflict, benign rows require `malice == 0`, and the flattened
record must carry every required key (production contract). The resolved
commitish matched the pin (`5200762e5db1d33b77a125a6964fed49b3c2dd2d`), tree sha
`e485348272b687b2abaa2e8dfd307442c2c17006`.

## 7. Global Deduplication (phase 4)

| Pool | Value |
|---|---:|
| EMBER2024 physical rows | 1,926,315 |
| EMBER2024 distinct samples | 966,261 (equals cache meta — verified) |
| Duplicate groups / rows removed | 959,946 / 960,054 |
| Multiplicity histogram | {1: 6,315 · 2: 959,892 · 4: 54} |
| Label conflicts | 0 groups / 0 rows |
| Dike rows in | 506 |
| **Cross-source duplicates (Dike vs EMBER)** | **0** |
| Rule | EMBER ids take precedence; duplicate dike rows excluded, never merged |

No benign/malicious disagreement surfaced in the merged identity space — every
Dike sample's sha256 is new relative to the frozen corpus.

## 8. Validation & Subtype Coverage (phase 5)

Subtype is re-derived from features (`machine` + `dd_15_size` index columns)
using the production `detect_pe_subtype`, applied to all 966,261 retained rows:

| Subtype | Retained rows |
|---|---:|
| win64 | 633,419 |
| dotnet | 328,097 |
| win32 | 3,219 |
| unknown | 1,526 |

The anchors recorded by exp-005 reproduce exactly, proving the
dedup → detect → split pipeline is the incumbent protocol and not a new
population:

| Anchor | Recorded (exp-005) | This run | Match |
|---|---:|---:|---:|
| distinct samples | 966,261 | 966,261 | ✓ |
| train rows (win64) | 433,517 | 433,517 | ✓ |
| validation rows | 79,590 | 79,590 | ✓ |
| test rows | 119,498 | 119,498 | ✓ |
| challenge rows | 814 | 814 | ✓ |

`unassigned` week rows: **0**.

## 9. Splits & Fingerprints (phase 6)

EMBER2024 (Win64-detected only):

| Split name | Rows | Pos / Neg | Weeks | Fingerprint |
|---|---:|---|---:|---|
| train | 433,517 | 218,119 / 215,398 | 738787–739088 | `f5633f0e…` |
| validation | 79,590 | 39,755 / 39,835 | 739095–739144 | `7cced7c7…` |
| test_early (in-distribution) | 59,688 | 29,803 / 29,885 | 739151–739186 | `231297d4…` |
| test_late (temporal holdout) | 59,810 | 29,918 / 29,892 | 739193–739228 | `269ef9fd…` |
| challenge_probe | 814 | 814 / 0 | challenge token | `d65b1fdb…` |

The 119,498 provider-test rows are subdivided into an in-distribution early-6-week
view and a late-6-week temporal holdout (each evaluated separately and also
reported as a pooled derived view — no extra model call).

DikeDataset independent holdout — pool 506 ≥ 200, so a true
`INDEPENDENT_SOURCE_HOLDOUT_AVAILABLE` split was made (per label, sha256 order,
first 60 % train / last 40 % holdout):

| Partition | Rows | Pos / Neg | Fingerprint |
|---|---:|---|---:|
| dike_train | 304 | 2 / 302 | `92d2cdb5…` |
| dike_independent_holdout | 202 | 1 / 201 | `cef37fd1…` |

## 10. Training Protocol (phase 7)

Exactly three fixed LightGBM configs (seed 20261004), **validation MCC only**
for selection; the test partitions were never consulted during selection.

Train context: **433,821 rows** = 433,517 EMBER2024 + 304 Dike. Validation:
**79,590 rows**.

| Config | Estimators / leaves / lr | Validation MCC | Validation threshold |
|---|---|---:|---:|
| `c1_lgbm_400_63_lr010` | 400 / 63 / 0.1 | **0.964845** | 0.39 |
| `c2_lgbm_400_31_lr010` | 400 / 31 / 0.1 | 0.958639 | 0.44 |
| `c3_lgbm_600_63_lr005` | 600 / 63 / 0.05 | 0.963412 | 0.41 |

Selected: **c1** (index 0). Threshold 0.39 = validation argmax MCC over grid
0.01–0.99 step 0.01, ties → closest to 0.5.

## 11. Evaluation (phase 8, one pass per model per split)

New threshold 0.39; old model scored at its recorded 0.4438249267177033. Every
split that was scored has `access_count == 1` for both models (guarded by
`SplitAccessCounter`); the pooled test view is explicitly derived from the two
stored passes (`access_count: null`, `derived_from: [test_early, test_late]`) so
it never triggers an extra model call. Validation for the incumbent is inherited
from its sidecar (identical rows), stated as such.

Validation (new model): AUC 0.998427 · MCC **0.964845** · F1 0.982409 ·
accuracy 0.982422 · precision 0.982174 · recall 0.982644 · FPR 0.017798 ·
FNR 0.017356 (n=79,590; tp 39,065 fp 709 tn 39,126 fn 690).

### In-distribution test — early 6 weeks (n=59,688)

| Metric | v0.2.0 (new) | v0.1.0 (old) |
|---|---:|---:|
| ROC AUC | 0.998248 | 0.998217 |
| MCC | 0.964919 | 0.964186 |
| F1 | 0.982448 | 0.982033 |
| Accuracy | 0.982459 | 0.982090 |
| Precision | 0.981675 | 0.983803 |
| Recall | 0.983223 | 0.980270 |
| False positive rate | 0.018303 | 0.016095 |
| False negative rate | 0.016777 | 0.019730 |

### Temporal holdout — late 6 weeks (n=59,810)

| Metric | v0.2.0 (new) | v0.1.0 (old) |
|---|---:|---:|
| ROC AUC | 0.998514 | 0.998333 |
| MCC | 0.967167 | 0.967096 |
| F1 | 0.983613 | 0.983556 |
| Accuracy | 0.983581 | 0.983548 |
| Precision | 0.982138 | 0.983523 |
| Recall | 0.985093 | 0.983588 |
| False positive rate | 0.017931 | 0.016493 |
| False negative rate | 0.014907 | 0.016412 |

### Pooled provider-test view (derived, n=119,498)

| Metric | v0.2.0 (new) | v0.1.0 (old) |
|---|---:|---:|
| ROC AUC | 0.998381 | 0.998274 |
| MCC | **0.966044** | 0.965641 |
| F1 | 0.983032 | 0.982797 |
| Accuracy | 0.983021 | 0.982820 |
| Precision | 0.981907 | 0.983662 |
| Recall | 0.984160 | 0.981933 |
| False positive rate | 0.018117 | 0.016294 |
| False negative rate | **0.015840** | 0.018067 |

### Challenge probe (n=814, all malicious)

| Metric | v0.2.0 (new) | v0.1.0 (old) |
|---|---:|---:|
| Accuracy | 0.610565 | 0.567568 |
| Precision | 1.0 | 1.0 |
| Recall | **0.610565** | 0.567568 |
| F1 | 0.758200 | 0.724138 |
| False negative rate | 0.389435 | 0.432432 |
| ROC AUC / MCC | n/a (single class) | n/a (single class) |

The old-model pass this run scored **exactly** the sidecar's recorded challenge
recall (0.567568; `challenge_recall_crosscheck.exact_match = true`), so every
challenge delta is a model difference on identical rows.

### Independent-source holdout (n=202; 1 malicious / 201 benign)

| Metric | v0.2.0 (new) | v0.1.0 (old) |
|---|---:|---:|
| ROC AUC | 1.0 | 0.995025 |
| MCC | 0.372280 | 0.442741 |
| F1 | 0.25 | 0.333333 |
| Accuracy | 0.970297 | 0.980198 |
| Precision | 0.142857 | 0.2 |
| Recall | 1.0 | 1.0 |
| False positive rate | 0.029851 | 0.019900 |
| False negative rate | 0.0 | 0.0 |

Both models catch the only malicious row (recall 1.0, FNR 0.0) but flag several
of the 201 benigns, so MCC/F1 are low and, with one malicious row, statistically
meaningless — see Section 18.

## 12. Old-vs-New Comparison & Generalization Gaps (phase 9)

Interpretation of the measured gaps:

| Gap | New | Old (sidecar) |
|---|---:|---:|
| validation MCC − pooled test MCC | −0.001199 | −0.001193 |
| temporal FNR − pooled test FNR | −0.000933 | — |
| challenge FNR − pooled test FNR | +0.373595 | −0.414365 |
| **independent holdout MCC − pooled test MCC** | **−0.593763** | — |
| independent holdout FNR − pooled test FNR | −0.015840 | — |

The validation→test gap is essentially unchanged (−0.001199 vs −0.001193):
adding 304 Dike train rows did not disturb the provider distribution. The
finer temporal split is now **visible**: the late-6-week holdout FNR is below the
pooled FNR (−0.000933), i.e. the newest provider weeks generalize at least as
well as the earlier ones. The challenge remains the hardest population, and the
independent-source holdout — dominated by benign Windows executables from a
different collector — drops MCC by 0.594 versus the provider test, which is
recorded honestly rather than hidden.

## 13. Candidate Decision (phase 10)

Justification rule (a priori): **integrity clean AND new challenge recall > old
challenge recall AND new pooled test MCC ≥ old test MCC − 0.02**.

| Clause | Value | Met |
|---|---:|---|
| Integrity checks | all 9 pass | ✓ |
| New challenge recall | 0.610565 | ✓ (> 0.567568) |
| New pooled test MCC | 0.966044 | ✓ (≥ 0.965641 − 0.02) |

Decision: **justified → written** as `win64_candidate v0.2.0`
(`is_active: false`, `experimental_candidate: true`), sha256
`50af2508334c7f379faf58c9183fe4644d38d9fc0fc0b262e1d353911690a518`. It carries the
expanded dataset digest, both source-provenance bundles, all seven split
fingerprints, its per-split evaluations, the comparison table, and a safety block
(`replaces_v0_1_0: false`, `active_model_touched: false`). **It is not
activated** by this sprint.

## 14. Records & Deliverables (phase 11)

- `experiments/win64_data_expansion.json` — full machine record (this report is
  derived from it; no value below was estimated).
- `experiments/win64_data_expansion.smoke.json` — smoke rehearsal (capped bounds,
  no artifacts written).
- `experiments/win64_candidate_v0.2.0.{json,joblib}` — new inactive candidate.
- `docs/ml/WIN64_DATA_EXPANSION_REPORT.md` — this report.
- `tests/unit/test_ml/test_win64_data_expansion.py` — 14 focused offline tests
  for the pure protocol helpers (dedup, split assignment, stride/screen,
  selection, justification, stop ladder, single-pass guard, anchors).

## 15. Production Safety

sha256 of the protected artifacts recorded before and after the run — all
byte-identical (`production_safety.all_unchanged = true`):

| Artifact | sha256 (before == after) |
|---|---|
| `experiments/win64_candidate_v0.1.0.joblib` | `88a90dfe…` |
| `experiments/win64_candidate_v0.1.0.json` | `7635d5212e…` |
| `experiments/exp-005-win64-model/evaluation.json` | `bfed7315…` |
| `experiments/exp-005-win64-model/provenance.json` | `402e98f6…` |
| `models/xgboost_v1.0.joblib` | `a763c06f…` |

Fail-closed rule: any byte change would have downgraded the stop condition to
`WIN64_EXPANSION_BLOCKED`. Nothing in this sprint writes into `models/`,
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
- **Challenge rows stay same-provider labelled.** The 814-row challenge probe is
  EMBER2024-provided and is never described as an external source.

## 17. Reproducibility

- Script: `scripts/ml/expand_win64_data.py` at git head `d6d3d0617cf7eaacc45da8a240e48f1ee70a1e3e`.
- Seed `20261004`; 3 fixed configs; deterministic dedup (stable argsort,
  first-occurrence-wins); deterministic split assignment (week ranges); split
  fingerprints are sha256 over sorted `id:label` lines.
- Dike resolution is pinned (`5200762e5db1d33b77a125a6964fed49b3c2dd2d`),
  downloads verified by sha256 == filename stem, so a re-run re-fetches the same
  bytes or fails.
- The pipeline reproduces the exp-005 anchors (966,261 / 433,517 / 79,590 /
  119,498 / 814) and the sidecar's recorded challenge recall to < 1e-12 — a
  strong internal consistency check that the incumbent and this candidate were
  measured on identical populations.
- Smoke mode caps every bound and writes a separate `*.smoke.json`, never
  touching candidate artifacts.
- Full dep-listed run environment: Python `.venv`, lightgbm, numpy, scipy
  (library versions as recorded in `pyproject.toml`).

## 18. Limitations & What This Does Not Establish

- **Independent-source holdout is 1 malicious / 201 benign.** Recall 1.0 is a
  single-sample event; MCC 0.372 / F1 0.25 / precision 0.143 are dominated by
  benign mis-classification and are not evidence about malicious detection on the
  independent distribution. Treat this holdout as proof of a *clean, external,
  labelled* population, not as a reliable external detector benchmark.
- **Class balance of the independent contribution.** 503 benign / 3 malicious
  added; malicious diversity from Dike is minimal. The expanded dataset's
  malicious generalization evidence rests primarily on the provider test,
  challenge, and the fine-grained temporal holdout.
- **Same-provider challenge probe.** The 814 challenge rows remain from the
  EMBER2024 provider; "external" claims are only made for the Dike holdout.
- **One fixed protocol.** Only three configs, one seed, one threshold rule; no
  claim of optimality, and no broad threshold tuning was performed (deliberately).
- **No activation.** v0.2.0 is an experimental, inactive artifact; routing,
  registry and risk-engine behaviour are unchanged and were not part of this
  sprint's scope.
- **Network dependence.** Intake relies on GitHub availability at the pinned ref;
  a re-run after the ref is garbage-collected would need a re-resolved tree and
  would verify identity by the same sha256 == stem rule.
- **Not a claim of "better production Win64 detection".** The measured MCC deltas
  on provider test rows are small (+0.0004 pooled) within a single-figure
  threshold grid; the honest headline is cleaner data (0 cross-source
  duplicates), a true independent-source holdout layer, a finer temporal split,
  and improved challenge recall/FNR on identical rows.