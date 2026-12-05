# MalGuard — .NET Model Improvement Using Independent .NET Malware Datasets

**Date:** 2026-11-14 · **Status:** experimental only — nothing activated, nothing registered, nothing committed
**Baseline (immutable):** `dotnet_candidate v0.1.0` — `experiments/dotnet_candidate_v0.1.0.joblib`, SHA-256 `691e686b0790b067d5c861af8075cf9b0e9ea557d3fbac7766d47d3c33d88a2c` (re-verified at mission start and mission end; sidecar `bb73805a…f9d3` unchanged; `is_active=false`; threshold `0.5638518014236128`).

---

## 1. Executive summary

An independent .NET corpus was built from the Canadian AI 2023 CLR repository and the same authors' Benign-NET collection: 15,923 raw files → 8,584 distinct SHA-256 → 8,408 accepted managed-.NET samples (6,798 benign from six distribution sources, 755 malicious from a MalwareBazaar `.net`-tag scrape, with 0 exact overlaps against the 966,261 historical MalGuard hashes). On this corpus the immutable baseline showed a **53.65 % false-positive rate** (precision 0.151, MCC 0.25) despite 96.95 % recall — a far larger external-generalization failure than the previously recorded DIKE FPR of 27.94 %.

**Candidate A** (same 373-feature contract, LightGBM, EMBER train + new-corpus train, youden-J threshold 0.6659 on combined validation) fixed the core weakness: on the withheld new-corpus test fold, **FPR 54.3 % → 7.6 %**, MCC 0.243 → 0.688, AUC 0.942 → 0.974, ECE ~0.50 → 0.102, at the cost of FNR 4.3 % → 6.4 %. On EMBER test it is at parity (MCC 0.9518 vs 0.9525). On the locked 842-sample challenge set Candidate A is slightly *worse* (FNR 15.80 % vs 14.01 %). Candidate A2 (weighted new-malicious rows, FPR-capped threshold) was rejected at validation (FPR 51 %). **Recommendation:** do not activate; Candidate A is a documented trade-off (large independent-corpus FPR gain, small evasive-set regression). The best next step is a .NET-metadata feature extension (Candidate B), because header-only features demonstrably cannot fully separate this corpus (val AUC caps at 0.97 with a 7.9 % FPR floor at high recall).

## 2. Original .NET model baseline

- LightGBM, 373 features, schema `4e90a866324b0758`, threshold 0.5639 (youden-J on EMBER validation).
- Recorded reference results (from the pre-activation audit, reproduced exactly here):
  - EMBER test (59,950): MCC 0.9525, FPR 2.40 %, FNR 2.35 %; I386 FNR 2.05 %, AMD64 FNR 4.77 %.
  - Challenge (842, all-malicious): FNR 14.01 % (118 FN).
  - DIKE holdout (recorded only, vectors unavailable): n=151, FPR 27.94 %, MCC 0.452.

## 3. New dataset sources and provenance

| Source | Repo | Files | Role | Label evidence |
|---|---|---|---|---|
| Canadian AI 2023 CLR | `MagicianMido32/Detecting-Malicious-…` (DOI 10.21428/594757db.88040587) | 757 benign + 769 malicious (~668 MB) | benign + malicious | benign = distribution sites; malicious = MalwareBazaar `.net` tag (per the repo's own scraper code) |
| Benign-NET | `bormaa/Benign-NET` (Apache-2.0 repo license) | 14,399 files (~7 GB) | benign | CNET / SourceForge / Softonic / Windows / other distribution sources |

- **Published vs actual:** the paper reports ≈216,006 malicious and 14,194 benign; the repositories actually contain **769 malicious** and **15,156 benign files** (7,907 distinct benign hashes after in-source dedup). The published counts were never claimable; all numbers here are actually-downloaded counts.
- MalwareBazaar supplementary scraping was **not** performed (no auth key in the environment; local keys exist only in unpushed files and were never read, printed, or committed).
- No sample timestamps, family identifiers, or AV metadata accompany the binaries — documented as a limitation throughout.

## 4. Actual downloaded sample counts

15,923 raw files hashed → 8,584 distinct SHA-256 (7,339 in-source duplicate files) → 13 non-PE/unparseable rejected → CLR data directory (entry 14) present in 8,421+1,513-of-1,526 Canadian-AI check earlier; final acceptance: **8,408 unique .NET samples**, 0 extraction failures. Machines: I386 8,189 train-fold-visible… full corpus: I386 dominant, AMD64 215 in validation+test slices (8,408 total: 8,193 I386 / 215 AMD64 across the reported folds).

Per-class accepted: **benign 7,653, malicious 755**.

## 5. Label quality assessment

- **Malicious (755): weak tag provenance.** All originate from MalwareBazaar `.net`-tag downloads (the repo's `malware_bazaar_scrapper.py` proves provenance). Tag presence is not per-sample AV confirmation; treated as weakly-labeled throughout and stated in every interpretation.
- **Benign (7,653): source provenance.** Downloaded from named distribution sites; 49 signed samples observed. Zero-detection-style trust was NOT assumed; label-confidence = source-based, medium. Windows-sourced files are the highest-confidence subgroup (their FPR slice behaves differently, §11).
- No cross-label hash conflicts exist (0 of 8,584 hashes).

## 6. License and usage restrictions

Canadian AI 2023 repo: no explicit license file (research artifact; used as-is for research, attribution given via DOI). Benign-NET: Apache-2.0 **repository** license — noted explicitly that this does not automatically grant redistribution rights to the third-party executables inside; binaries stay outside the MalGuard repo (`D:\MalGuard-ResearchData\dotnet_improvement\`), only hashes/metrics enter Git. No raw binaries were copied into the repository; no samples were executed (static `pefile`/`thrember` parsing only).

## 7. Exact duplicate analysis

- In-source duplicates: Canadian-AI benign 192, malicious 1; Benign-NET cnetnet 842, netexe 1,295, netwindows 93, softonicnet 3, sourceforge 3,291.
- Cross-source: 1,143 hashes appear in >1 source. **All 565 distinct Canadian-AI benign hashes are contained in Benign-NET** — the paper's benign folder is a strict subset of Benign-NET (same authors). Deduplicated to single copies (`dataset/cross_dedup_analysis.json`).
- Historical overlap: **0** hits against the 966,261-hash EMBER exclusion list (`dataset/ember_e412_distinct_hashes.npy`).
- DIKE: hashes were never persisted → cannot be checked; **no DIKE-independence claim is made** (limitation, unchanged from the audit).

## 8. Similarity and family leakage analysis

TLSH/ssdeep are unavailable in this environment (only `pefile`); no fuzzy-hash grouping was possible — **disclosed**. No family identifiers exist for the malicious set (bare MalwareBazaar-tag binaries). Mitigation used instead: benign grouped by source across all splits; malicious split is stratified random (seed 20261114) — residual family-variant leakage risk across the malicious train/test boundary is acknowledged and would be the first thing to fix with real family metadata.

## 9. Dataset split methodology

- Fractions 55/20/25 train/validation/test per class. Benign: stable per-source SHA-256 hash buckets (55/20/25) so every source appears in every split. Malicious: seeded RNG permutation.
- Split manifest: `splits/split_manifest.jsonl` (hash, source, label, split, row index); summary `splits/split_summary.json`.
- **Implementation bug found and fixed:** the manifest is written in group order, so manifest *position* ≠ `rows.jsonl` *row index*. The first training run (both candidates) silently used misaligned labels; detected via an impossible new-val AUC of 0.43 for the unchanged baseline; all downstream consumers were re-indexed via the preserved `row` field and both candidates retrained before any locked evaluation. Corrected reference metrics for the baseline are in `evaluation/baseline_new_corpus_folds.json`.
- Locked data: new-corpus test fold (2,033) and the 842-sample EMBER challenge set were never used for training, selection, or thresholds (challenge used exactly once, after freezing).

## 10. Feature compatibility verification

Extraction = the production serving path, unmodified: `thrember.PEFeatureExtractor.raw_features(bytes)` → `malguard.ml.pe_features.flatten_pe_features()` → float64 in `PE_SCHEMA.feature_names` order (373). Verified: exact name set match (0 missing / 0 extra), order identical to the baseline bundle's `_feature_names`, all-finite output, ~13 files/s. One infra bug fixed (not a contract issue): `np.lib.format.open_memmap` writes an `.npy` header, corrupting the repo's headerless `.f64` convention — switched to plain `np.memmap` writes and byte-validated against a live re-extraction (max diff 0.0). A second, earlier miscalibration (100 % FPR reading) was this same header bug and was caught before any conclusion was drawn.

## 11. Original model performance on new data

Baseline (immutable artifact, threshold 0.5639) on the full accepted corpus (8,408):

| metric | value | | metric | value |
|---|---|---|---|---|
| recall | 0.9695 | | **FPR** | **0.5365** |
| precision | 0.1513 | | specificity | 0.4635 |
| MCC | 0.2505 | | ROC-AUC | 0.9479 |
| PR-AUC | 0.7691 | | ECE (15-bin) | 0.5107 |

Benign FPR by source: CNET 61.2 %, Softonic 60.3 %, netexe 50.7 %, SourceForge 49.9 %, Canadian-AI 48.3 %, Windows 6.5 %. Machine slices: I386 FPR 54.1 % / FNR 2.9 %; **AMD64 (n=215) FPR 39.8 % / FNR 25.0 %** (AUC 0.823) — confirms and worsens the known AMD64 weakness. This validates the pre-activation report's generalization concern at much larger scale than DIKE's 27.94 %.

## 12. Candidate A training and evaluation results

- Data: EMBER train 219,993 (audited cache with 1.2.0 machine/subsystem rewrite) + new-corpus train 4,697. Combined 224,690 rows, 110,410 positives.
- Grid (3 configs, selection on combined validation only — EMBER val 39,999 + new val 1,678): winner `lgbm_deep` (800 est / 127 leaves / lr 0.05, early-stopped at 447 for selection; frozen refit at 800).
- Threshold: youden-J on combined validation = **0.6658645563193102** (test untouched).
- Artifact: `candidate_a/candidate_a_v0.1.0.joblib`, SHA-256 `b55eeb609451ff8e…` (full hash in `candidate_a_record.json`), schema `4e90a866324b0758`, never registered/activated.

Locked-test results (identical inputs to baseline):

| metric | baseline | Candidate A |
|---|---|---|
| new-corpus test n | 2,033 | 2,033 |
| FPR | 0.5431 | **0.0759** |
| FNR | 0.0426 | 0.0638 |
| MCC | 0.2433 | **0.6878** |
| ROC-AUC | 0.9417 | **0.9737** |
| PR-AUC | 0.7831 | **0.9175** |
| ECE | ~0.50 | 0.1023 |

EMBER test: MCC 0.9518 (baseline 0.9525), FPR 2.13 % (2.40 %), FNR 2.69 % (2.35 %), I386 FNR 2.36 % (2.05 %), **AMD64 FNR 5.44 % (4.77 %)** — small regressions on EMBER, large gains on the independent corpus.

New-corpus test FPR by source (Candidate A): SourceForge 3.8 %, Canadian-AI 3.8 %, netexe 10.0 %, CNET 11.9 %, Softonic 20.6 %, Windows 9.1 % — improvements everywhere, largest exactly where the baseline was worst.

## 13. Candidate B results

**Not trained.** Justification recorded rather than silently skipped: Candidate A's new-val AUC caps at 0.970 with a 7.9 % FPR floor at the youden-J point, i.e. the 373 header features demonstrably cannot fully separate this corpus (weighted A2 confirmed the ceiling at 0.972). That is positive evidence *for* a .NET-metadata schema (CLR header fields, metadata streams, P/Invoke, resources), which this mission scoped as separate-schema research — deferred as the recommended next step (§20), not attempted ad hoc.

Candidate A2 (trained, rejected): weighting new-malicious rows ×3/×8 with an FPR≤0.15-capped validation threshold reached FNR 2.0 % on the new-val fold but FPR 50.9 % — pure ROC-slide, no free lunch. Artifact `candidate_a2_v0.1.0.joblib` kept for the record with its rejection rationale.

## 14. Threshold and calibration analysis

- Baseline threshold 0.5639 is immutable and was never retuned.
- Candidate A threshold 0.6659: youden-J on combined validation; the full validation trade-off was reported, not just best-F1. On the new-val fold: FPR 7.86 % / FNR 5.30 %.
- Calibration: baseline ECE 0.51 on the new corpus (saturated over-confidence); Candidate A 0.10 — a 5× calibration improvement, the largest single-effect fix in this mission, achieved by validation data alone.
- A2's alternative threshold policy (max-recall s.t. FPR ≤ 0.15 on combined validation) is preserved in `candidate_a2_record.json` with its rejection metrics.

## 15. AMD64 versus I386 analysis

| slice | baseline FNR | Candidate A FNR |
|---|---|---|
| EMBER test I386 (52,216) | 2.05 % | 2.36 % |
| EMBER test AMD64 (7,241) | 4.77 % | 5.44 % |
| challenge I386 (757) | 11.76 % | 13.47 % |
| challenge AMD64 (85) | 34.12 % | 36.47 % |
| new-corpus test AMD64 (n=54, only ~5 malicious) | — | 100 % FNR (tiny n) |

The AMD64 gap persists in every model and grows on evasive data (34–36 % FNR on 85 challenge AMD64 samples). The new corpus adds only 215 AMD64 samples (mostly benign), so this mission's data does **not** fix the AMD64 weakness — it quantifies it more precisely: it is a data-coverage problem (AMD64 .NET is rare in both EMBER and the new corpus), not a threshold problem.

## 16. Evasive malware analysis

Locked challenge (842, first-and-only use): baseline FNR 14.01 % (118 FN — reproduces the audit exactly), Candidate A 15.80 % (133 FN). Confidence behavior: Candidate A's higher threshold (0.666 vs 0.564) explains part of the regression — the validation-optimal operating point for diverse benign software is slightly less sensitive to evasive malware. This is the honest trade-off of this mission: **+46.6 pp FPR improvement on independent benign software vs +1.8 pp FNR on evasive samples.** No threshold on either model simultaneously achieves the baseline's challenge FNR and Candidate A's new-corpus FPR (they are different operating points of different Pareto curves).

## 17. External holdout limitations

- DIKE vectors/hashes were never persisted → no DIKE evaluation was performed or claimed; the 27.94 % figure remains a recorded, unreproducible number.
- The new corpus itself is now the strongest external holdout available, but its malicious labels are tag-provenance (weak) and its benign sources are consumer-download sites; enterprise-benign .NET (signed corporate tooling) remains unrepresented — Windows-sourced files being the closest proxy (baseline FPR only 6.5 % there).
- The new-corpus test fold was inspected once (after Candidate A's validation-based freeze) and is disclosed as no longer pristine for further A-family selection; the challenge set was used once, after freezing, as designed.

## 18. Before-and-after comparisons

Summary (see §11–12 for full tables): independent-corpus FPR 53.7 % → 7.6 %; MCC 0.25 → 0.69; AUC 0.94 → 0.97; ECE 0.51 → 0.10; EMBER test parity (ΔMCC −0.0007); challenge FNR 14.0 % → 15.8 % (regression); AMD64 EMBER FNR 4.8 % → 5.4 % (regression). Net assessment: Candidate A is a better generalizer to unseen benign .NET software at slightly worse evasive-sample sensitivity; it is an improvement for the DIKE-like failure mode this mission targeted, not a strict dominance.

## 19. Model artifact hashes

| artifact | SHA-256 |
|---|---|
| `dotnet_candidate_v0.1.0.joblib` (immutable) | `691e686b0790b067d5c861af8075cf9b0e9ea557d3fbac7766d47d3c33d88a2c` (verified start & end) |
| `dotnet_candidate_v0.1.0.json` (sidecar) | `bb73805a4346cbd6154c4454eccae74d51375c46c9b6c6b5a414bd69eb88f9d3` |
| `candidate_a/candidate_a_v0.1.0.joblib` | in `candidate_a/candidate_a_record.json` (`b55eeb60…`) |
| `candidate_a/candidate_a2_v0.1.0.joblib` (rejected) | in `candidate_a/candidate_a2_record.json` |

## 20. Recommended next step

1. **Do not activate** Candidate A. If the FPR/generalization failure is the priority, the evidence supports promoting Candidate A *after* (a) obtaining family metadata or AV labels for the 755 weakly-labeled malicious samples, and (b) a third-party (non-self-collected) benign validation set — its challenge-set regression must be weighed by the product owner.
2. **Build Candidate B properly**: a separate-schema .NET-metadata feature extractor (CLR header, metadata tables, P/Invoke, resources, managed entry-point) — the measured 0.97 AUC ceiling of header-only features is the quantitative case for it.
3. **Fix AMD64 coverage**: acquire AMD64 .NET samples deliberately; current data cannot (215/8,408).
4. **Add TLSH/ssdeep grouping** to the environment so the disclosed family/variant leakage limitation can be closed, and re-split the malicious set family-aware.
5. Re-evaluate DIKE only if its hashes/raw samples ever surface; keep the exclusion-list discipline (966,261 hashes) for any future corpus.

---

### Evidence index (`experiments/dotnet_model_improvement_2026-11-14/`)

`baseline_snapshot.json`, `baseline_integrity_final.json` · `dataset/` (manifest 15,923 rows, cross_dedup_analysis.json, historical_hash_inventory.json, ember_e412_distinct_hashes.npy, acceptance_stats.json) · `features/` (extract_new_features.py, X_new.f64 8,408×373, rows.jsonl) · `splits/` (split_manifest.jsonl, split_summary.json) · `candidate_a/` (train scripts, records, both artifacts) · `evaluation/` (baseline_on_new_corpus.json, baseline_new_corpus_folds.json, candidates_new_val_fold.json, candidate_a_v0.1.0_locked_test_eval.json, challenge_locked_eval.json, *_predictions.npz) · raw data outside Git at `D:\MalGuard-ResearchData\dotnet_improvement\`.

Production untouched: no registry, routing, Win32/Win64/Universal/PDF/ELF/APK/script changes; the 410 pre-existing uncommitted paths were preserved; nothing committed or pushed.
