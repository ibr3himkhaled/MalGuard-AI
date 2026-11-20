# MalGuard — Candidate C: Independent .NET DLL Coverage & Generalization Improvement

**Date:** 2026-11-14 · **Status:** experimental research only — nothing activated, registered, committed, or pushed.
**Raw datasets:** outside Git under `D:\MalGuard-ResearchData\dotnet_candidate_c\` (Sources A/B) and the pre-existing `dotnet_improvement\` tree. Static parsing only; no sample was ever executed.

---

## 1. Executive summary

Candidate C attacked the demonstrated benign-DLL coverage gap directly, before any model change. Outcome: **the gap is fixed and the fix generalizes.**

| model | reserved NuGet holdout FPR (120) | fresh holdout FPR (193) | C test FPR | C test MCC | C test AUC |
|---|---:|---:|---:|---:|---:|
| baseline | 0.00 % | 0.52 % | 48.97 % | 0.2534 | 0.9427 |
| Candidate A | 0.00 % | 0.00 % | 3.47 % | 0.7911 | 0.9797 |
| Candidate B1 | 20.83 % | 12.95 % | 6.39 % | 0.6878 | 0.9678 |
| Candidate B2 | 52.50 % | 37.82 % | 5.93 % | 0.6944 | 0.9827 |
| **C1 (metadata-only)** | **0.00 %** | 2.07 % | 6.94 % | 0.6793 | 0.9704 |
| **C2 (hybrid)** | **0.00 %** | **0.00 %** | **1.73 %** | **0.8574** | **0.9863** |

- **Candidate C2** (same 469-feature hybrid architecture as B2; only the dataset changed) eliminates the external DLL false-positive problem completely (63/120 → 0/120 reserved; 73/193 → 0/193 fresh) **and** posts the best in-corpus operating point measured so far (MCC 0.857, FPR 1.73 %).
- **Candidate C1** (same 96-feature contract as B1) goes from 25/120 to **0/120** — the metadata architecture itself was sound; the data was not.
- **Readiness category: A (strong experimental improvement)** for the DLL-generalization dimension — with the standing caveats that malicious external generalization remains unverified (no managed-malicious external source was obtainable) and AMD64 remains data-starved. Candidate C2 is recommended for a separate pre-activation review; nothing was activated in this mission.

## 2. Original baseline

`dotnet_candidate_v0.1.0` — SHA-256 `691e686b…88a2c` (re-verified unchanged), sidecar `bb73805a…f9d3` (re-verified), `is_active=false`, threshold 0.5638518014236128. Recorded historical performance (from `dotnet_pre_activation_audit_2026-11-14/evaluation_results.json`, NOT recomputed): EMBER test MCC 0.9525 / FPR 2.40 % / FNR 2.35 %; challenge FNR 14.01 % (118/842).

## 3. Candidate A/B comparison (recap)

Candidate A (`b55eeb60…`, unchanged): independent-corpus FPR 7.6 %, EMBER parity, challenge FNR 15.80 % (recorded). Candidate B1/B2 (`6ad97d03…`/`b562d496…`, unchanged): best in-corpus metrics of mission B but external benign-DLL FPR 20.8 %/52.5 % (corrected figures, see §22). Both B failures were attributed (evidence: `candidate_c/evaluation/b2_failure_attribution.json`) to a single cause — see §22.

## 4. Dataset source investigation

| source | availability | decision |
|---|---|---|
| **A — MuharremAsln/Benign-Dataset** | live; 8,900 `.train` blobs, 3.94 GiB, directly downloadable, MZ-verified | **acquired in full** (8,900/8,900, 0 errors) |
| **B — NuGet official feed** (fresh class libraries) | live | **acquired** (735 unique accepted assemblies) |
| **C — "Order of Six Angles" managed .NET samples** | blog + GitHub (`OrderOfSixAngles`) contain a single Android-research post; **no managed .NET collection exists** | **not found** — documented; no malware external holdout from this source |
| **D — Assemblage Windows vcpkg DLLs** | project site 404, no Zenodo record found; structurally a C/C++ (vcpkg) corpus → managed subset ≈ 0 by construction | **not pursued** per the mission's early-stop rule |

## 5. Actual downloaded sample counts

- Source A: 8,900 files (3.94 GiB), all SHA-256-hashed, 0 download errors.
- Source B: 226 package-version fetches OK (15 failed/404), 72 intra-acquisition SHA dups, 34 historical-overlap exclusions, **735 accepted** unique managed DLLs.
- Source A managed subset (triage, §6): 949 managed DLL + 52 managed EXE → **816 accepted** after dedup (0 historical overlaps).

## 6. CLR acceptance and rejection statistics

Source A triage (`source_a_triage.jsonl`): **managed_dll 949, managed_exe 52, native_dll 4,887, native_exe 747, not_pe 2,265** (0 parse errors). Managed acceptance rule: CLR data directory (index 14) non-empty. Source B: every candidate `lib/*.dll` pefile-CLR-screened; **0 no-CLR** among kept; exclusions were duplicates (72) and historical hashes (34). Previous-corpus and reserved-holdout hash exclusion applied to both new sources (0 additional overlaps found).

## 7. Dataset provenance

- Source A: GitHub repository README states collection from a "clean Windows 11 environment", anonymized sequential names, max <20 MB. Provenance is the repository's self-description; no per-file signer verification was performed (signatures were not present in the collection metadata). Label confidence: **medium_source_provenance**.
- Source B: official `api.nuget.org` flat-container feed; per-assembly package ID + version + exact entry URL recorded in `source_b_manifest.jsonl`. Label confidence: **strong_official_feed**.
- Reserved NuGet holdout: unchanged status — **permanently reserved**, benign-only.

## 8. License assessment

Source A repository: **no LICENSE file**; README grants no explicit redistribution terms. Files are OS/application binaries collected for research; research-use is consistent with the stated intended use, but no assumption is made that bundled binaries' copyrights are covered — binary retention is limited to the local research volume, outside Git. Source B: each NuGet package carries its own license (recorded at package level in the manifest's package URL; mixed MIT/Apache-2.0/proprietary in this package set). No keys were accessed; MalwareBazaar remained unauthenticated (401) and was not bypassed.

## 9. Historical overlap analysis

Every candidate sample hash was checked against: the 966,261-hash EMBER exclusion inventory, the previous 8,408-sample corpus, the reserved 120-assembly holdout, and all prior manifests. Result: Source A **0 overlaps**; Source B **34 overlaps excluded** (recorded with status `historical_overlap`). Exact-duplicate handling within/across sources by SHA-256 (72 Source-B-internal dups removed). TLSH/ssdeep remain unavailable — limitation recorded, unchanged from missions A/B.

## 10. Benign DLL coverage analysis (the decisive gate)

Before training, `coverage_analysis.py` compared the new benign corpus against the reserved holdout on the dimensions that caused B1/B2 to fail:

| metric | previous benign corpus | new benign (Source A+B) | reserved holdout |
|---|---:|---:|---:|
| entrypoint-present fraction | 1.00 (all EXE) | **0.059** | 0.00 (all DLL) |
| mean `t_genericparam` | 0.38 | **1.81** | 4.69 |
| mean `t_interfaceimpl` | 0.69 | **2.53** | 5.03 |
| mean `t_methodspec` | 0.79 | **2.23** | 5.36 |
| managed DLLs in training | **0** | **1,506** | 120 (reserved) |
| AMD64 benign | ~0 | 117 | — |

**Gate verdict: PASS** — 87.5 % of reserved-holdout rows fall inside the new benign corpus's per-feature 10–90 % profile on the 8 key dimensions (`coverage_analysis.json`). The profile that B2 treated as malicious (no entrypoint, generic-heavy library structure) is now representable in training. Training proceeded only after this gate.

## 11. Malware label-confidence assessment

Unchanged and unchanged in size: the 755 malicious samples remain **weak (`weak_tag_provenance`)** — MalwareBazaar tag provenance with no per-sample AV/family metadata, and no new malicious source was obtainable (Source C not found; MalwareBazaar 401 without an authorized key). All malicious rows carry the same label-confidence category in the C manifest; no new malicious samples were added, so no new label risk was introduced.

## 12. Deduplication and leakage analysis

SHA-256 exact dedup across and within all sources (§9). Grouping before splitting: Source B rows grouped by **package+version** (all TFM/culture variants of an assembly family stay in one split — assertion-enforced); Source A files treated as independent; malicious rows keep their imphash-group assignment from mission B (imphash remains degenerate — 755 unique values — disclosed). Residual family-variant leakage risk on the malicious side is unchanged and disclosed. **Incident note:** during acquisition, a first Source B pass reproduced the mission-B collision bug one level deeper (culture subdirectories of satellite resource DLLs collapsed onto one path; 101/806 rows affected, detected by hash spot-check). Source B was **discarded and re-acquired with fully-qualified entry paths**; post-fix spot-check 0/150 mismatches. The affected dataset never reached training (rebuilt before).

## 13. Dataset split methodology

`candidate_c/splits/split_manifest_c.jsonl` (10,030 rows; assertions: row-permutation, group integrity, holdout isolation):
- Previous corpus keeps its mission-B assignment — **disclosed: the previous test fold is not pristine**; it is retained inside the C test fold (2,174 of 2,380 test rows) because it is the only source of labeled malicious samples.
- Source A managed: stable hash buckets 55/20/25; bucket ≥95 → fresh external benign holdout.
- Source B: package-level buckets 55/20/25; package bucket ≥80 → fresh external holdout (never trained on).
- Final counts: train 4,946 benign + 415 malicious; validation 1,874 + 151; test 2,191 + 189; fresh holdout 193 benign (33 packages + Source A tail).

## 14. Candidate C architectures

**C1** — existing `dotnet_metadata_v1` (96 features, schema ID `2fa0eee5d754d14f`), unchanged contract: tests whether data alone fixes B1's failure. **C2** — existing `dotnet_metadata_hybrid_v1` (373+96), unchanged contract: tests whether data alone fixes B2's failure. **C3 was not pursued**: both C1 and C2 met every acceptance criterion, so no new schema was created (per the mission's "do not create a new schema merely to appear advanced" rule).

## 15. Training configurations

`candidate_c/training/train_c.py`: LightGBM, 2-config grid (identical to mission B), winner selected on validation AUC only: C1 `lgbm_deep` (800/127/0.05), C2 `lgbm_regularised` (600/63/0.05 + regularisation). Seed 20261114. Thresholds by tie-safe unique-threshold youden-J on validation: C1 **0.0139**, C2 **0.0553**. Artifacts frozen with SHA-256 records: C1 `5fdace77e7b59e9e…44b5e`, C2 `6c1f6f39b9a4888a…7293` (`candidate_c1_record.json` / `candidate_c2_record.json`).

## 16. Validation results

C1 val AUC **0.9792** (B1 was 0.9795 on the smaller corpus — parity with far harder benign diversity). C2 val AUC **0.9907** (B2: 0.9884). No hyperparameter or threshold decision used locked-test or holdout data.

## 17. Locked-test results (`evaluation/candidate_c_evaluation.json`)

| metric (n=2,380, 189 malicious) | baseline | A | B1 | B2 | C1 | C2 |
|---|---:|---:|---:|---:|---:|---:|
| FPR | 48.97 % | 3.47 % | 6.39 % | 5.93 % | 6.94 % | **1.73 %** |
| FNR | 4.23 % | 6.35 % | 7.41 % | 8.47 % | 6.35 % | 7.94 % |
| MCC | 0.2534 | 0.7911 | 0.6878 | 0.6944 | 0.6793 | **0.8574** |
| ROC-AUC | 0.9427 | 0.9797 | 0.9678 | 0.9827 | 0.9704 | **0.9863** |

Note: B1/B2/C1/C2 test rows include ~206 new benign rows on which the B models misfire — their slightly worse FPR vs mission B is the external failure showing through, not a protocol change. Metrics for the previous-corpus rows only and new-rows-only subsets are stored alongside (new-rows-only FNR is undefined — no malicious new samples exist; NaN recorded deliberately).

## 18. Previous NuGet holdout comparison (reserved, n=120, first Candidate C use)

**C1: 0/120 (0.00 %). C2: 0/120 (0.00 %).** Baseline 0/120, A 0/120, B1 25/120 (20.83 %), B2 63/120 (52.50 %). This is the direct replication of the mission-B failure conditions with the identical architectures — the only changed variable is benign-DLL training coverage. **Coverage fix confirmed.**

## 19. Fresh external benign holdout results (n=193, never seen in any training)

**C2: 0/193 (0.00 %)** — across 33 packages from 3 independent NuGet packages' worth of library diversity plus Source A files, including package families and TFM generations absent from training. C1: 4/193 (2.07 %). Baseline 1/193; A 0/193; B1 25/193 (12.95 %); B2 73/193 (37.82 %). C2 generalizes to completely fresh benign libraries at Candidate-A level while beating A in-corpus.

## 20. Managed malware external evaluation

**Not available.** Source C does not exist; MalwareBazaar requires an auth key (401, not bypassed). No managed-malicious external set was acquired, so **no external detection generalization claim is made for any candidate**, including C2. The only malicious evidence remains the weak-label corpus rows (in-corpus) and the recorded historical challenge diagnostics.

## 21. AMD64 versus I386 analysis

C locked test: I386 n=2,289 — C2 FPR 1.81 % (best), A 3.52 %; AMD64 n=89 with **FNR 1.0 for every model (too few malicious AMD64 samples — statistically meaningless, not interpreted)**; C2's AMD64 benign FPR is 0/89 which is suggestive only. New benign AMD64 count rose from ~0 to 117 (Source A+B) — an improvement in benign coverage, but malicious AMD64 acquisition remains unsolved. All figures in `candidate_c_evaluation.json` slices.

## 22. Candidate B failure attribution (`evaluation/b2_failure_attribution.json`)

Primary cause: **missing benign-DLL training coverage (label proxy)**. Evidence:
1. `clr_has_entrypoint`: corpus benign mean 1.00 vs holdout 0.00 (z-shift −10⁶ scale; 100 % outside the benign 10–90 range). The corpus contained zero DLLs, so "no managed entrypoint" was a perfect benign/malicious separator in training.
2. Library-structure features (`t_genericparam`, `t_interfaceimpl`, `t_methodspec`, `t_typespec`, `t_nestedclass`): holdout means 4.7–5.7 vs benign 0.4–3.7; 86–96 % of holdout rows outside the benign range — generic-heavy library metadata was unseen in benign training data.
3. Top false positives (Dapper, Refit — small generic HTTP/ORM libraries) show exactly this signature.
4. Ruled out: feature-extraction behavior (extractor output verified deterministic and correct on holdout files), pure source shift (fresh-holdout packages from the same feed as training Source B now score 0), and model overfitting (C2, same architecture, fixes it with data alone).
**Cause 1 dominant, with a secondary generic-structure component — both data-coverage issues.** Threshold manipulation was not used; thresholds are validation-selected.

## 23. Calibration analysis

Locked test ECE (15-bin): baseline 0.49, A 0.054, B1 0.009, B2 0.010, C1 0.009, **C2 0.010** with Brier scores in the evidence file — C2 retains mission-B's excellent calibration while fixing external behavior. C2's mean holdout score is 0.0003 (reserved) / 0.0001 (fresh) — far from the 0.055 threshold; the external fix is not a threshold artifact.

## 24. Limitations

1. No malicious external holdout; C2's detection of *new families* remains unverified. 2. Weak malicious labels unchanged. 3. AMD64 malicious still n≈0 usable. 4. Source A provenance is self-described (no per-file signature verification). 5. **Incident:** the pre-activation audit's `recon_split.npz` was found corrupted (mid-JSON content + read CRC errors); the deterministic rebuild script ran but **did not reproduce its recorded fingerprint** (`fa275f43…` vs expected `0b128fd3…`) and its challenge indices did not reproduce the verified 118/842 baseline count — the rebuilt file was **discarded and NOT used**; historical EMBER/challenge figures in this report are the **recorded** values from `evaluation_results.json` and the mission-1 report. The integrity of all files used by this mission was explicitly re-verified (manifest + matrix reads OK; Source A/B spot-checks clean). 6. TLSH/ssdeep still unavailable. 7. C test fold is not pristine (previous fold included, disclosed). 8. Satellite-resource collision incident in first Source B pass — fixed pre-training (§12).

## 25. Readiness recommendation

**Category A — strong experimental improvement** on the DLL-generalization dimension: C2 (a) eliminates the external benign-DLL failure of its predecessor architecture with identical features, (b) achieves the best in-corpus MCC/FPR/AUC measured across all missions, (c) passes every leakage/coverage gate, and (d) does not rely on source-identification features. Recommendation: **Candidate C2 is eligible for a separate pre-activation review** (which must weigh the unverified malicious-external generalization and AMD64 gap); until then production behavior remains exactly as before. If the review requires external malicious evidence, the blocker is a malware-source auth key / a found managed-malware collection.

## 26. Production-integrity verification

`candidate_c/evaluation/production_integrity.json`: baseline joblib + sidecar **exact hash match**, `is_active=false`; Candidate A/A2/B1/B2 unchanged (hash-verified against mission records); C1/C2 artifacts match frozen records; **23 production model files** hashed and untouched; no registry, routing, threshold, Win32/Win64/Universal, PDF/Office/ELF/APK/script changes; Git status 411 entries (pre-existing preserved); nothing committed or pushed. All Candidate C code/artifacts live under `experiments/dotnet_model_improvement_2026-11-14/candidate_c/` and cannot be selected by production routing.
