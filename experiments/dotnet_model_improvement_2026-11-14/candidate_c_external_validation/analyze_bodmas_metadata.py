"""BODMAS metadata analysis (metadata only - no binaries downloaded).

Cross-references the public BODMAS CSVs against MalGuard's combined
historical inventory, summarizes families/timestamps, and produces a
candidate-selection brief for the manual access request.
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

# combined historical dedup inventory
ember = set(np.load(BASE / "dataset" / "ember_e412_distinct_hashes.npy").tolist())
prev = {r["sha256"] for r in map(json.loads, open(BASE / "candidate_c" / "features" / "c_rows.jsonl", encoding="utf-8"))}
hist = set()
for p in (ROOT / "experiments").rglob("*.jsonl"):
    n = p.name.lower()
    if any(k in n for k in ("manifest", "rows")) and "candidate_c_external" not in str(p):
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
print("combined historical inventory:", len(DEDUP))

meta = list(csv.DictReader(open(r"I:\bodmas_metadata.csv", encoding="utf-8", errors="replace")))
cat = {r["sha256"]: r["category"] for r in csv.DictReader(open(r"I:\bodmas_malware_category.csv", encoding="utf-8", errors="replace"))}
print("metadata rows:", len(meta), "| category rows:", len(cat))

fam = Counter(r["family"] for r in meta)
print("named-family rows:", sum(1 for r in meta if r["family"]), "| distinct families:", len(fam))
print("top families:", fam.most_common(15))

years = Counter((r["timestamp"] or "?")[:4] for r in meta)
print("timestamp years:", dict(sorted(years.items())))

overlap = sum(1 for r in meta if r["sha"] in DEDUP)
print("historical inventory overlaps:", overlap, f"({overlap/len(meta)*100:.1f}%)")
new = [r for r in meta if r["sha"] not in DEDUP]
print("new (non-overlapping) rows:", len(new))

fam_new = Counter(r["family"] for r in new if r["family"])
print("distinct families among NEW rows:", len(fam_new))
print("top NEW families:", fam_new.most_common(20))

cats = Counter(cat.get(r["sha"], "?") for r in new)
print("categories among NEW rows:", cats.most_common(12))

out = {
    "analyzed": "2026-11-15",
    "bodmas_metadata_rows": len(meta),
    "distinct_families": len(fam),
    "timestamp_range": [min((r["timestamp"] for r in meta if r["timestamp"]), default=None),
                        max((r["timestamp"] for r in meta if r["timestamp"]), default=None)],
    "historical_inventory_overlaps": overlap,
    "new_rows": len(new),
    "distinct_families_among_new": len(fam_new),
    "top_families_overall": fam.most_common(25),
    "top_families_new": fam_new.most_common(25),
    "categories_new": cats.most_common(12),
}
with open(EV / "bodmas_metadata_analysis.json", "w", encoding="utf-8") as f:
    json.dump(out, f, indent=1)
print("saved bodmas_metadata_analysis.json")
