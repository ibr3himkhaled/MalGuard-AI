# Final Report Quality Audit — TM471B Part B (MalGuard)

Date: 2026-11-15

## What this directory contains

Evidence that the reviewed graduation report was upgraded into
`I:\Graduation Project Report\MalGuard_TM471B_PartB_Final_Updated.docx`
without altering the original reviewed document or any model/production state.

| File | Purpose |
|---|---|
| `update_reviewed_docx.py` | Build script: copies the reviewed DOCX and performs targeted anchor-based insertions (subsections, 5 new tables, references, Arabic paragraph, Table 5-2 row). Idempotent — always rebuilds from the reviewed source. |
| `update_fields_export_pdf.py` | Word COM automation: updates TOC/LoF/LoT fields, repaginates, saves, exports PDF. |
| `inspect_reviewed_docx.py`, `dump_reviewed.py`, `dump_sel.txt`, `reviewed_dump.txt` | Pre-edit structural inspection of the reviewed document. |
| `pdf_pages/` | Rendered PDF pages used for visual inspection. |
| `source_document_inventory.json` | Source/output identity (SHA-256) and build-method decision record. |
| `original_document_preservation.json` | Proof the reviewed DOCX is unchanged + documented content removals (one duplicated limitation bullet). |
| `content_change_log.json` | Every insertion, correction, and preservation decision. |
| `technical_claims_audit.json` | Verification that conservative claims (C2 experimental/inactive, non-independent external evaluation, preliminary AMD64, no FPR/AUC on malware-only eval) are represented. |
| `figure_inventory.json`, `table_inventory.json` | Figures and tables preserved/added. |
| `reference_audit.json` | Harvard references: 5 new entries, all cited in text; zero placeholders. |
| `word_count_report.json` | Word counts under both counting conventions; official guide rule (Ch2 ≥ 2,000) met. |
| `docx_render_validation.json` | PDF render + visual inspection results. |
| `final_report_checklist.json` | Final acceptance checklist. |

## Key limitation documented

The existing full-rebuild script (`final_evidence_consolidation/build_graduation_docx.py`)
reconstructs the report from a blank template plus Markdown and cannot preserve
the reviewed DOCX's formatting, figures, or field structure. The least-disruptive
alternative (targeted insertion into a copy of the reviewed document) was used,
as permitted by the mission brief.

## Outputs

- `I:\Graduation Project Report\MalGuard_TM471B_PartB_Final_Updated.docx` (82 pages rendered)
- `I:\Graduation Project Report\MalGuard_TM471B_PartB_Final_Updated.pdf`
- Source reviewed DOCX SHA-256 verified unchanged:
  `8bdfb74617ea06acbb6681277fc27c4f7191be03bc13385c7fb09706b4d6f5a2`

## Remaining student-only fields

Title page: student name/ID and supervisor name (intentionally not invented).
