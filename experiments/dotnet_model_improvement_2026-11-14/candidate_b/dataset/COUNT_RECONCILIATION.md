# Previous report count reconciliation (Candidate B mission, 2026-11-14)

All numbers recomputed from `dataset/dataset_manifest.jsonl` (15,923 rows) and
`features/rows.jsonl` (8,408 rows). No historical evaluation result was modified.

## Raw file accounting (exact)

| quantity | value |
|---|---|
| manifest rows (= files hashed) | 15,923 |
| benign raw files | 15,154 (757 CA + 3,661 CNET + 2,534 netexe + 185 netwindows + 152 Softonic + 7,865 SourceForge) |
| malicious raw files | 769 (Canadian-AI) |
| distinct SHA-256 | 8,584 |
| duplicate file occurrences (same hash, later copy) | 7,339 |
| check | 8,584 + 7,339 = 15,923 ✓ |

Previous report said "15,156 benign files" — off by 2 (correct: 15,154).
Previous report said "15,923 raw files" — correct.

## Rejection accounting (the "176 vs 13" discrepancy)

Rejection happens on distinct hashes; the earlier report quoted the Canadian-AI-only
parser rejection count (13) as if it were the whole corpus.

| reason | rows | distinct hashes |
|---|---|---|
| non-PE (`PEFormatError`: 163 × "DOS Header magic not found" — installers/archives, 17 × empty file) | 180 | 161 |
| PE but CLR directory absent (native PE) | 15 | 15 |
| **total rejected** | **195** | **176** |

The 195 rejected rows include 19 rows whose hash had already appeared (as the same
rejection) earlier in the manifest; dedup happens before acceptance, so distinct
rejected = 176.

## Acceptance accounting (exact)

| quantity | value |
|---|---|
| distinct hashes | 8,584 |
| − distinct rejected | 176 |
| = accepted | **8,408** ✓ |
| accepted benign | 7,653 |
| accepted malicious | 755 |
| extraction failures after acceptance | 0 |

Previous report's "benign 6,798" was the count of *distinct Canadian-AI benign
hashes only* (565) plus nothing — actually 6,798 has no recomputable basis; the
correct accepted benign count is **7,653**. Previous "13 unparseable" was the
Canadian-AI-only count; the full-corpus count is 176 distinct rejected / 195 rows.

## What changes

Only the *inventory prose* of the previous report is corrected here. The dataset
itself (8,408 accepted samples, features, splits, and every metric computed from
them) is unchanged — the acceptance logic had always used the full rules above;
only the report's summarization was imprecise.
