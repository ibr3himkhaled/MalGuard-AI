# MalGuard — Candidate B: Advanced .NET Metadata-Based Malware Detection

**Date:** 2026-11-14 · **Status:** experimental research only — nothing activated, registered, committed, or pushed.
**Raw binaries:** outside Git, under `D:\MalGuard-ResearchData\dotnet_improvement\` (incl. `nuget_holdout\`). No sample was ever executed; `dnfile`/`pefile` static parsing only.

---

## 1. Executive summary

Candidate B introduces **`dotnet_metadata_v1`**, a new independent 96-feature static contract derived from the CLR data directory, .NET metadata root/streams/26 metadata tables, method bodies (IL size/fat-header/exception-handler structure), resources (size/entropy), P/Invoke, and assembly-reference structure. Two variants were trained and frozen on the full 8,408-sample corpus with imphash-grouped malicious splits:

- **B1 (metadata-only, 96 features):** B-split locked test FPR 4.18 %, FNR 7.41 %, MCC 0.770, AUC 0.971, ECE 0.009 — nearly matching Candidate A using *no PE-header features at all*, proving the metadata carries substantial independent signal.
- **B2 (hybrid 373+96):** FPR 2.17 %, MCC 0.842, AUC 0.988 — the best in-corpus operating point of any candidate so far.

**However**, on the genuinely new benign external holdout (120 CLR-validated NuGet assemblies, official feed, 0 overlap), B1 scored **FPR 21.7 %** and B2 **FPR 58.3 %**, while baseline and Candidate A scored 0 %. Root cause: the corpus contains **no benign DLL libraries** (all benign sources ship EXE installers), so the metadata models learned an EXE-shaped benign profile. This is a dataset-coverage failure, not a feature-architecture failure — the ablation confirms metadata features add real in-corpus information (AUC 0.984 → 0.990; removing the CLR-header group costs 0.4 pp AUC).

**Readiness category: B (partial improvement), tending D for deployment claims** — in-corpus gains are real and reproducible, but external benign generalization is *worse* than Candidate A, and no malicious external holdout could be acquired (MalwareBazaar 401 without an auth key). Candidate A remains the better experimental reference. Recommended next step: add library-type benign assemblies (and family-labeled malicious data) before any retraining; the metadata contract itself is validated and reusable.

## 2. Candidate A and original baseline recap

- Original `dotnet_candidate v0.1.0` (SHA `691e686b…88a2c`, threshold 0.5639, inactive): EMBER test MCC 0.9525 / FPR 2.40 % / FNR 2.35 %; challenge FNR 14.01 %; independent-corpus FPR 48–54 %.
- Candidate A (373-feature, threshold 0.6659): new-corpus test FPR 7.59 % / MCC 0.688 / ECE 0.102; challenge FNR 15.80 %; AMD64 EMBER FNR 5.44 %.
- Candidate A2: rejected (FPR 51 % on new val); artifact and rejection record preserved unchanged.

## 3. Previous report-count reconciliation

Recomputed from `dataset_manifest.jsonl` (15,923 rows). Full table in `candidate_b/dataset/COUNT_RECONCILIATION.md`. Corrections: raw = 15,923 (not 15,925); benign raw = 15,154 (not 15,156); the "13 unparseable" figure was Canadian-AI-only — the corpus-wide figure is **176 distinct rejected hashes (195 rows)**: 163 DOS-magic non-PE installers/archives, 17 empty files, 15 native-PE-no-CLR; 8,584 − 176 = **8,408 accepted** exactly. Accepted classes: **7,653 benign / 755 malicious** (previous "6,798 benign" had no recomputable basis). No historical evaluation result was modified.

## 4. New dataset sources

| source | role | provenance | count |
|---|---|---|---|
| Existing 8,408-sample corpus (Canadian AI 2023 + Benign-NET) | train/val/test | as previously documented | 8,408 (7,653 benign / 755 malicious) |
| **NuGet official feed** (`api.nuget.org` flat container, 30 popular packages) | benign external holdout | official package feed; package id + version recorded per file | **120** CLR-validated assemblies, 16 intra-feed dups excluded, **0** historical/corpus overlap |
| MalwareBazaar (attempted) | malicious external holdout | — | **0 — API requires auth key (HTTP 401 for both taginfo and get_file); no authorized key exists in the environment. Blocker documented; no malicious external holdout acquired.** |

## 5. Dataset provenance and actual sample counts

Corpus unchanged from the previous mission (identical SHA-256 sets; verified via the manifest round-trip). Holdout: 30 packages requested, 28 fetched (2 404/empty-version), 120 kept assemblies spanning runtime generations from `net20` targets to modern TFMs, all EXE-free (DLL assemblies). Label-confidence categories now explicit in the B split manifest: `weak_tag_provenance` (755 malicious), `medium_source_provenance` (7,653 benign).

## 6. AMD64 data acquisition results

**Not improved.** No managed-AMD64 dataset could be obtained (MalwareBazaar 401; no other verified source found that ships per-sample AMD64 managed binaries with provenance). The corpus still contains 215 AMD64 samples; the B test slice has only **65 AMD64 samples with ≤ a handful of malicious** — all models score FNR 1.0 there, which is **statistically meaningless** and explicitly not interpreted as a regression or improvement. The AMD64 weakness remains unsolved and unsampled; this is stated plainly rather than papered over.

## 7. Label-confidence assessment

Malicious: weak (tag provenance only; no AV/family metadata exists for these binaries). Benign: medium (named distribution sources; NuGet holdout: strong — official feed, per-package version provenance). Weak/strong groups are separated in `candidate_b/splits/split_manifest.jsonl`.

## 8. Deduplication and family leakage analysis

SHA-256 dedup: holdout 16 intra-feed duplicates removed, 0 cross-corpus/historical overlaps. **imphash grouping was applied to the malicious split — the 755 samples form 755 distinct imphash groups**, i.e. every sample has a unique import set, so no grouping-based leakage reduction was achievable; residual family-variant leakage risk across the malicious split boundary remains **undiminished and disclosed** (TLSH/ssdeep still unavailable). Benign: source-stratified hash buckets (each source in every split).

## 9. Independent split methodology

New B-specific manifest (`candidate_b/splits/split_manifest.jsonl`): benign per-source 55/20/25 stable hash buckets; malicious greedy group-aware assignment over imphash groups (whole group per split; zero boundary-overflow groups). Automated alignment guards added everywhere (hash round-trip + `row`-permutation assertions in `build_splits.py`, `train_b.py`, `evaluate_b.py`) — the Candidate A position-misalignment bug cannot silently recur. Fractions: benign 4,138/1,530/1,985; malicious 415/151/189.

## 10. New .NET feature architecture

96 features in 8 groups: CLR header (14), metadata root/streams (15), 26 table log-counts, 9 table ratios, assembly/references (8), P/Invoke (3), method-body/IL structure (10), resources (10). Normalized/log-scaled statistics only — no raw names, paths, hashes, or dataset fingerprints (assembly-name duplicates are counted structurally, never fed as identifiers).

## 11. Complete feature schema documentation

`candidate_b/schema/dotnet_metadata_v1.py`: ordered `FEATURE_NAMES` (96), schema name `dotnet_metadata_v1`, **schema ID `2fa0eee5d754d14f`** (sha256 of name+ordered names, 16 hex), extractor version `b-extractor-0.1.0`, documented missing-value semantics (all-zero vector + `md_has_metadata=0`; never NaN/inf — enforced by a final finiteness pass). B2's combined contract `dotnet_metadata_hybrid_v1` (469 features) has its own derived schema ID in `candidate_b2_record.json`.

## 12. Feature extractor implementation details

`candidate_b/extractor/extract.py`: `dnfile.dnPE(data=bytes)` + `pefile` mapping; per-feature `try/except` so one broken structure degrades gracefully; final finiteness normalization. Determinism verified: repeated extraction on benign and malicious samples yields byte-identical vectors; buffer-vs-file identical; 18/18 checks pass in `tests/test_extractor.py` (incl. empty/garbage/truncated/not-a-PE/native-DLL inputs → fail-safe zeros; native `kernel32.dll` rejected cleanly). `dnfile==0.18.0` added to the research venv only (pure-python; production dependencies untouched). Extraction throughput ≈ 15 files/s; full corpus in 569 s; 8,384/8,408 extracted ok, 24 malformed-CLR samples fail-safe to zero vectors (`features/meta_rows.jsonl`).

## 13. Candidate B1 results (metadata-only)

Validation (B-split): AUC 0.9795, youden-J threshold 0.04. Locked test (n=2,172): **FPR 4.18 %, FNR 7.41 %, MCC 0.7702, AUC 0.9707, PR-AUC/ECE** (ECE 0.0089 — best-calibrated model measured). Artifact `candidate_b1/candidate_b1_v0.1.0.joblib`, SHA `6ad97d03…0525`. A 96-feature metadata model nearly reproduces the 373-feature PE model's discrimination — the contract is information-dense. External benign holdout: **FPR 21.7 %** (library-coverage gap, §20).

## 14. Candidate B2 results (hybrid)

Validation: AUC 0.9884, threshold 0.0593. Locked test: **FPR 2.17 %, FNR 8.47 %, MCC 0.8417, AUC 0.9876, ECE 0.0100** — best MCC, AUC, FPR and calibration of all candidates on in-corpus data; FNR slightly worse than Candidate A (8.5 % vs 6.4 %). External benign holdout: **FPR 58.3 %** — the decisive negative result. Artifact `candidate_b2/candidate_b2_v0.1.0.joblib`, SHA `b562d496…443b`.

## 15. Ablation study (validation only; `evaluation/ablations_validation.json`)

| configuration | AUC | FPR | FNR |
|---|---|---|---|
| pe373 only | 0.9841 | 0.0203 | 0.0993 |
| meta_clr only (29) | 0.9605 | 0.0529 | 0.1258 |
| meta_tables only (26) | 0.9641 | 0.0588 | 0.0993 |
| meta_il only | 0.9207 | 0.0523 | 0.2053 |
| meta_resources only | 0.8408 | 0.3275 | 0.1060 |
| meta_assembly only | 0.7045 | 0.8320 | 0.0397 |
| meta_pinvoke only | 0.6519 | 0.8451 | 0.0066 |
| **meta_all_96** | **0.9766** | 0.0412 | 0.0861 |
| hybrid − clr | 0.9862 | 0.0131 | 0.0795 |
| hybrid − tables | 0.9889 | 0.0092 | 0.0927 |
| hybrid − ratios | 0.9921 | 0.0320 | 0.0464 |
| hybrid − il | 0.9897 | 0.0556 | 0.0331 |
| **hybrid_full_469** | **0.9901** | 0.0288 | 0.0662 |

Reading: every metadata group is individually weaker than the PE contract, but **all 96 together reach 0.977 alone** and add +0.6 pp AUC in the hybrid. The CLR-header and table-count groups are the strongest contributors (removing them costs the most AUC); the ratio group is slightly negative (removing it helps). No single group dominates; no source-fingerprint features exist by design. P/Invoke alone is a near-constant-feature risk (AUC 0.65 with extreme FPR) — it only contributes jointly.

## 16. Threshold analysis

All thresholds from validation youden-J only: B1 0.04, B2 0.0593 (B-split validation), baseline 0.5639 and Candidate A 0.6659 immutable. B1's very low threshold reflects the metadata model's low benign scores; the trade-off curves for all four models are recorded in `evaluation/candidate_b_evaluation.json`. No locked-test or holdout metric influenced any threshold.

## 17. Calibration results

ECE (15-bin): baseline 0.517 → A 0.054 → B1 0.0089 → B2 0.0100 on the B test fold. Metadata features substantially improve probability calibration in-corpus; Brier scores are in the same file. Calibration on the external holdout was NOT computed for B1/B2 as deployment-relevant because the FPR behavior already disqualifies their thresholds there (§20).

## 18. AMD64 versus I386 analysis

B test fold: I386 n=2,107 (FPR: baseline 54.3 %, A 3.9 %, B1 4.3 %, B2 2.2 %); AMD64 n=65 with **too few malicious samples to estimate FNR** (all models show FNR 1.0 on the malicious subset — explicitly not interpreted). AMD64 remains data-starved (§6). Confidence intervals for the AMD64 FPR are not reported as meaningful given n=65 and are replaced by the plain sample-size statement required by the mission.

## 19. Evasive malware evaluation

The 842-sample challenge set was used only as a post-freeze secondary diagnostic, and only for the two 373-feature models: baseline FNR 14.01 % (118/842) and Candidate A 15.80 % (133/842), reproducing the previous mission exactly. **B1/B2 cannot be scored on the challenge set: the EMBER raw binaries no longer exist on disk, so metadata features are not computable** — documented blocker in `evaluation/challenge_diagnostic_373_models.json`. Evasive-set behavior of Candidate B therefore remains unmeasured.

## 20. Independent external holdout results

- **Benign (NuGet, n=120, first inspection after freeze):** baseline FPR **0.00 %** (mean p 0.0010), Candidate A **0.00 %** (0.0003), B1 **21.7 %** (0.0313), B2 **58.3 %** (0.1255).
- Diagnosis: every corpus benign sample is an EXE/installer; the NuGet set is 100 % DLL assemblies. The metadata contract learned "benign ⇒ EXE-shaped metadata (entrypoint tokens, resource patterns, IL sizes)". This is a **type-coverage failure (benign libraries absent), aggravated by source shift** — precisely the "source-specific artifact / label proxy" risk Phase Twelve asks to investigate. The PE-header contract happens to be robust here because its EMBER training data contained DLLs.
- **Malicious external holdout: none exists** (MalwareBazaar 401 without an auth key). Candidate B's detection generalization to new malicious families is **unverified**. No success claim is made or implied.

## 21. Comparison against the original model and Candidate A

| metric (B test) | baseline | A | B1 | B2 |
|---|---|---|---|---|
| FPR | 53.90 % | 3.73 % | 4.18 % | **2.17 %** |
| FNR | 4.23 % | **6.35 %** | 7.41 % | 8.47 % |
| MCC | 0.2386 | 0.7928 | 0.7702 | **0.8417** |
| ROC-AUC | 0.9370 | 0.9780 | 0.9707 | **0.9876** |
| ECE | 0.5173 | 0.0538 | **0.0089** | 0.0100 |
| NuGet benign FPR | 0.00 % | **0.00 %** | 21.7 % | 58.3 % |

Candidate B wins every in-corpus metric class except FNR, and loses the only genuinely external benign test. Candidate A remains the strongest experimental reference for real-world behavior.

## 22. Limitations and unresolved risks

1. Benign-DLL coverage absent → B1/B2 library misjudgment (§20). 2. No malicious external holdout; evasive behavior of B unmeasured (§19). 3. Weak malicious labels (tag provenance). 4. No family IDs; imphash grouping degenerate (all unique). 5. TLSH/ssdeep unavailable. 6. AMD64 data-starved (n=65 test; FNR unmeasurable). 7. NuGet holdout is benign-only and English-market packages; not a full external distribution. 8. 24 corpus samples have fail-safe zero metadata vectors. 9. B thresholds are very low (0.04–0.06); production deployment would require recalibration on representative benign data.

## 23. Readiness category

**Category B — Partial Improvement** (with a Category-D blocker for any deployment claim): metadata features demonstrably add in-corpus information and calibration; external benign generalization regressed and external detection remains unverified due to dataset blockers. Not eligible for deployment review. Candidate A stays the preferred experimental reference; B artifacts are preserved as validated negative/partial evidence.

## 24. Recommended next step

1. Acquire benign **library-type** .NET assemblies (signed NuGet/enterprise DLLs) and retrain B2 — the single highest-value fix, directly testable against the existing NuGet holdout. 2. Obtain a MalwareBazaar (or alternative) auth key for a malicious external holdout with family metadata. 3. Targeted AMD64 .NET acquisition (still n≈215). 4. If B2 then beats Candidate A on all external benign sets *and* matches its challenge FNR, reconsider a deployment-readiness review.

## 25. Confirmation — no production model was modified

Verified in `candidate_b/evaluation/production_integrity.json`: original .NET joblib + sidecar SHA-256 unchanged (exact match, re-verified); Candidate A (`b55eeb60…`) and A2 (`a89eef5b…`) unchanged and matching their frozen records; B1/B2 artifacts match their records; production model files (20 files under `models/`, incl. `win64_candidate_v0.3.0` active as designed) hashed and untouched; no registry, routing, threshold, Win32/Win64/Universal, PDF/Office/ELF/APK/script change; `dnfile` added to the venv only; Git status remains 411 entries (410 pre-existing + this mission's report), nothing committed or pushed. Candidate B code lives only under `experiments/dotnet_model_improvement_2026-11-14/candidate_b/` and cannot be selected by production routing.
