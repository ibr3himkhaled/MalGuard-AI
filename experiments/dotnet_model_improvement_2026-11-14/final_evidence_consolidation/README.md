# Final Evidence Consolidation — Mission Directory

Date: 2026-11-15. Documentation and metadata-only analysis; no new malware
binaries downloaded; no model/threshold/registry/routing changes; no commits.

## Contents

| File | Purpose |
|---|---|
| `analyze_bodmas_deep.py` | BODMAS CSV deep analysis (counts, normalization, overlap split, C2 cross-ref) |
| `bodmas_metadata_summary.json` | Full BODMAS metadata findings incl. 581/583 resolution |
| `bodmas_overlap_with_c2.json` | Cross-reference of BODMAS hashes vs the 384 C2 samples (0 matches) |
| `vera_cross_reference.py` | VERA label CSV cross-reference against the 384 samples |
| `vera_metadata_corroboration.json` | VERA retrieval + 1 exact match (Active, propagated label) |
| `assemble_final_evidence.py` | Builds the summary/status JSONs |
| `source_independence_summary.json` | Cohort provenance graph; independent sources = 0 |
| `final_c2_evidence_summary.json` | Authoritative frozen C2 metrics + corroboration addendum refs |
| `final_project_status.json` | Research/deployment state, blockers, report locations |
| `build_graduation_docx.py` | Renders the graduation report DOCX from the template copy |
| `MALGUARD_FINAL_GRADUATION_REPORT.md` source | `docs/reports/MALGUARD_FINAL_GRADUATION_REPORT.md` |
| DOCX output | `I:\Graduation Project Report\MalGuard_Final_Report_Draft.docx` (template NOT modified) |

## Key facts

- BODMAS: 57,293 malware rows / 581 case-normalized families / 0 malware-row
  inventory overlaps / 0 overlap with the 384 C2 samples.
- VERA: 43,447 labelled hashes; 1 exact match with the C2 384 (`954d8fcd…`,
  Active ransomware, propagated family "gandcrab") — corroboration only.
- Frozen C2 metrics unchanged: 384 samples, 300 TP / 84 FN, recall 0.781
  (CI 0.737–0.822), AMD64 n=57 recall 0.673.
- Blockers unchanged: A = PARTIALLY MITIGATED, B = IMPROVED — PRELIMINARY.
- Candidate C2: CONDITIONAL GO preserved; unregistered, inactive, frozen.
