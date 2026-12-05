"""Final evidence consolidation: BODMAS metadata deep analysis (metadata only).

Required steps: headers/counts/duplicates, malware vs unlabeled separation,
distinct-family counts with normalization + 581-vs-583 investigation,
timestamp distribution, category join coverage, overlap split by label class,
and cross-reference against the 384 Candidate C2 external samples.
"""
from __future__ import annotations

import csv
import json
from collections import Counter
from pathlib import Path

import numpy as np

ROOT = Path("D:/MalGuard")
BASE = ROOT / "experiments" / "dotnet_model_improvement_2026-11-14"
EV = BASE / "candidate_c_external_validation"
FIN = BASE / "final_evidence_consolidation"
FIN.mkdir(parents=True, exist_ok=True)

meta_rows = list(csv.DictReader(open(r"I:\bodmas_metadata.csv", encoding="utf-8", errors="replace")))
cat_rows = list(csv.DictReader(open(r"I:\bodmas_malware_category.csv", encoding="utf-8", errors="replace")))

# 1. headers / row counts / unique hashes / duplicates
meta_hashes = [r["sha"] for r in meta_rows]
cat_hashes = [r["sha256"] for r in cat_rows]
dup_meta = [h for h, c in Counter(meta_hashes).items() if c > 1]
dup_cat = [h for h, c in Counter(cat_hashes).items() if c > 1]
headers = {
    "metadata": {"columns": list(meta_rows[0].keys()), "rows": len(meta_rows),
                 "unique_sha256": len(set(meta_hashes)), "duplicate_rows": len(dup_meta),
                 "duplicate_sha256_examples": dup_meta[:5]},
    "category": {"columns": list(cat_rows[0].keys()), "rows": len(cat_rows),
                 "unique_sha256": len(set(cat_hashes)), "duplicate_rows": len(dup_cat),
                 "duplicate_sha256_examples": dup_cat[:5]},
}
print("headers/counts:", json.dumps(headers, indent=1)[:400])

# 2. malware vs unlabeled
mal = [r for r in meta_rows if r["family"].strip()]
unl = [r for r in meta_rows if not r["family"].strip()]
print("malware rows:", len(mal), "| unlabeled rows:", len(unl))

# 3+4. family normalization and the 581-vs-583 discrepancy
raw_fams = {r["family"].strip() for r in mal}
lower_fams = {r["family"].strip().lower() for r in mal}
# check case-only collisions and whitespace variants
case_groups = {}
for f in raw_fams:
    case_groups.setdefault(f.lower(), set()).add(f)
case_collisions = {k: v for k, v in case_groups.items() if len(v) > 1}
# also check hyphen/underscore/period variants
def canon(f: str) -> str:
    return f.strip().lower().replace("-", "").replace("_", "").replace(".", "").replace(" ", "")
canon_groups = {}
for f in raw_fams:
    canon_groups.setdefault(canon(f), set()).add(f)
canon_collisions = {k: v for k, v in canon_groups.items() if len(v) > 1}
print("raw distinct families:", len(raw_fams), "| lowercase:", len(lower_fams),
      "| case-collisions:", case_collisions, "| canon-collisions:", canon_collisions)

# 5. timestamps
ts = [r["timestamp"] for r in meta_rows if r["timestamp"].strip()]
years = Counter(t[:4] for t in ts)
ts_range = [min(ts), max(ts)] if ts else None

# 6. category join coverage
cat_map = {r["sha256"]: r["category"] for r in cat_rows}
covered = sum(1 for r in meta_rows if r["sha"] in cat_map)
cat_mal = Counter(cat_map.get(r["sha"], "NO_CATEGORY") for r in mal)
cat_unl = Counter(cat_map.get(r["sha"], "NO_CATEGORY") for r in unl)

# 7. overlap split by label class
ember = set(np.load(BASE / "dataset" / "ember_e412_distinct_hashes.npy").tolist())
prev = {r["sha256"] for r in map(json.loads, open(BASE / "candidate_c" / "features" / "c_rows.jsonl", encoding="utf-8"))}
hist = set()
for p in (ROOT / "experiments").rglob("*.jsonl"):
    n = p.name.lower()
    if any(k in n for k in ("manifest", "rows")) and "candidate_c_external" not in str(p) and "final_evidence" not in str(p):
        try:
            for line in open(p, encoding="utf-8"):
                try:
                    r = json.loads(line)
                except json.JSONDecodeError:
                    continue
                h = r.get("sha256") or r.get("sha256_hash")
                if h and len(h) == 64:
                    hist.add(h)
        except (OSError, UnicodeDecodeError):
            pass
DEDUP = ember | prev | hist
ov_mal = [r for r in mal if r["sha"] in DEDUP]
ov_unl = [r for r in unl if r["sha"] in DEDUP]
print("overlap: malware rows:", len(ov_mal), "| unlabeled rows:", len(ov_unl))
ov_mal_detail = [{"sha256": r["sha"], "family": r["family"]} for r in ov_mal]

# 8. cross-reference against the 384 C2 external samples
holdout = [json.loads(l) for l in open(EV / "external_holdout_manifest.jsonl", encoding="utf-8")]
c2_384 = {r["sha256"]: r for r in holdout if r["inclusion"] == "INCLUDED"}
c2_hits_mal = [r for r in meta_rows if r["sha"] in c2_384]
c2_hits_cat = [h for h in c2_384 if h in cat_map]
print("C2-384 hashes found in bodmas metadata:", len(c2_hits_mal), "| in category csv:", len(c2_hits_cat))
for r in c2_hits_mal:
    m = c2_384[r["sha"]]
    print("  MATCH:", r["sha"][:16], "| c2 cohort:", m["source_cohort"], "| c2 family:", m.get("family"),
          "| bodmas family:", r["family"], "| bodmas ts:", r["timestamp"])

out = {
    "analyzed": "2026-11-15",
    "files": {"metadata": r"I:\bodmas_metadata.csv", "category": r"I:\bodmas_malware_category.csv"},
    "headers_and_counts": headers,
    "malware_rows": len(mal),
    "unlabeled_rows": len(unl),
    "family_counts": {
        "raw_distinct_nonempty": len(raw_fams),
        "lowercase_distinct": len(lower_fams),
        "canonicalized_distinct": len(canon_groups),
        "case_only_collisions": case_collisions,
        "canonical_only_collisions": canon_collisions,
        "paper_claim_581_vs_counts": "581 (case-insensitive) vs 582 raw distinct non-empty family strings (583 including the empty string); see discrepancy_investigation",
    },
    "discrepancy_investigation": {
        "observation": "paper reports 581 families; raw CSV yields 582 distinct non-empty family strings (583 when the empty string is counted, as in a naive distinct count)",
        "resolution": "the only collision is case: 'Unknown' and 'unknown' normalize to one family, giving exactly 581 case-insensitive distinct non-empty families - consistent with the paper's 581",
        "case_collisions": case_collisions,
        "canonical_collisions": canon_collisions,
        "note": "any residual difference likely stems from paper-time curation (merges/synonym folding) or counting only the 57,293-malware subset rows vs all rows; counts here are computed from the raw CSVs as delivered",
    },
    "timestamp_range": ts_range,
    "yearly_distribution": dict(sorted(years.items())),
    "category_join": {"metadata_rows_matched_to_category": covered,
                      "malware_category_distribution": dict(cat_mal.most_common()),
                      "unlabeled_category_distribution": dict(cat_unl.most_common())},
    "historical_overlap": {"inventory_total": len(DEDUP),
                           "malware_rows_overlapping": len(ov_mal),
                           "unlabeled_rows_overlapping": len(ov_unl),
                           "malware_overlap_detail": ov_mal_detail},
    "c2_384_cross_reference": {"matches_in_metadata": len(c2_hits_mal),
                               "matches_in_category": len(c2_hits_cat),
                               "match_detail": c2_hits_mal},
}
def sets_to_lists(o):
    if isinstance(o, set):
        return sorted(o)
    if isinstance(o, dict):
        return {k: sets_to_lists(v) for k, v in o.items()}
    if isinstance(o, list):
        return [sets_to_lists(v) for v in o]
    return o


with open(FIN / "bodmas_metadata_summary.json", "w", encoding="utf-8") as f:
    json.dump(sets_to_lists(out), f, indent=1)
with open(FIN / "bodmas_overlap_with_c2.json", "w", encoding="utf-8") as f:
    json.dump({"sha256_matches": [r["sha"] for r in c2_hits_mal],
               "detail": c2_hits_mal,
               "interpretation": "exact-hash overlap between BODMAS public metadata and the 384-sample Candidate C2 external malware holdout; matches would constitute label corroboration context only - BODMAS CSVs provide no PE/CLR data and cannot serve as C2 model input"}, f, indent=1)
print("saved bodmas_metadata_summary.json + bodmas_overlap_with_c2.json")
