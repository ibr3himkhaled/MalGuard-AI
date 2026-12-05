# Candidate C2 External Malware Validation — Evidence Directory

Mission date: 2026-11-15. Acquisition + frozen-model external validation; no model,
threshold, registry, routing, or activation changes of any kind.

## Contents

| File | Purpose |
|---|---|
| `query_malwarebazaar_tag.py` | Source B metadata query (get_taginfo, tag=.NET, limit 500) |
| `filter_dedup_candidates.py` | Exact-hash dedup vs combined 983,724-hash inventory + candidate selection |
| `download_malwarebazaar.py` | Bounded get_file download (AES zip, password `infected`, hash-verified) |
| `corroborate_oosa.py` | Per-hash MalwareBazaar intel lookup for the 50 OOSA samples |
| `download_dike_subset.py` | Bounded top-250 DikeDataset diagnostic download (dedup-filtered) |
| `clr_triage_all.py` | Static CLR triage of every acquired binary (DOS/PE/COR20/BSJB/machine) |
| `build_holdout_manifest.py` | Joins triage + metadata -> `external_holdout_manifest.jsonl` with label tiers |
| `evaluate_frozen_c2_external.py` | Frozen C2 evaluation (469 features, threshold 0.05529586085077469) |
| `assemble_evidence.py` | Builds the remaining evidence JSONs |
| `malwarebazaar_dotnet_tag_metadata.json` | 500 .NET-tag rows (metadata only) |
| `malwarebazaar_download_candidates.json` | 352 dedup-filtered download candidates (59 families) |
| `dike_malware_labels.csv`, `dike_download_subset.json` | Dike labels + selected subset |
| `source_a_oosa_manifest.jsonl` | OOSA collection manifest (50 rows) |
| `oosa_malwarebazaar_corroboration.json` | OOSA x MalwareBazaar corroboration (3/50 known) |
| `acquisition_manifest.jsonl` | Per-sample acquisition log (Bazaar + Dike; OOSA has its own manifest) |
| `clr_triage.jsonl` | 652 triage rows (352 Bazaar + 50 OOSA + 250 Dike) |
| `external_holdout_manifest.jsonl` | Final holdout manifest (652 rows; 384 included) |
| `frozen_c2_predictions.jsonl` | Per-sample frozen C2 predictions |
| `external_detection_evaluation.json` | All evaluation slices + exact binomial CIs |
| `source_inventory.json`, `source_decision_matrix.json` | Source investigation outcomes |
| `access_requests_draft.md` | BODMAS + Source D draft requests (NOT sent; user review only) |
| `hash_dedup_report.json` | Dedup methodology + results |
| `label_quality_report.json` | Tier policy + counts |
| `family_lineage_report.json` | Family inventory + upstream lineage |
| `amd64_evaluation.json` | Dedicated AMD64 sub-evaluation |
| `confidence_intervals.json` | CI method + intervals |
| `candidate_c2_integrity.json` | Artifact hash verification before/after + baseline check |
| `final_verdict.json` | Blocker A / Blocker B statuses |

## Key results

- 384 managed .NET malware samples evaluated (0 historical overlaps, 0 extraction failures).
- Overall recall 0.781 (95% CI 0.737–0.822), 300 TP / 84 FN.
- MalwareBazaar cohort: 0.795 (n=351); AMD64 slice: 0.673 (n=52).
- OOSA cohort: 0.636 (n=33); Tier A cross-corroborated subset: 3/3.
- Blocker A: PARTIALLY MITIGATED. Blocker B: IMPROVED — PRELIMINARY (n=57 AMD64).

Raw binaries are NOT in Git: `D:\MalGuard-ResearchData\dotnet_external_malware\`.

The MalwareBazaar auth key is never printed, logged, or stored in any file here.
