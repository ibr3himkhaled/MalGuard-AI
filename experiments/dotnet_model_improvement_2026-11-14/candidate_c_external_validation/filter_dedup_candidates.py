"""External malware validation, step 2: dedup filter of MalwareBazaar .NET-tag
metadata against every historical MalGuard inventory; candidate selection for
bounded download (family diversity + recency priority).
"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import numpy as np

ROOT = Path("D:/MalGuard")
BASE = ROOT / "experiments" / "dotnet_model_improvement_2026-11-14"
EV = BASE / "candidate_c_external_validation"

inventories: dict[str, set] = {}

# 1. EMBER exclusion inventory
ember = np.load(BASE / "dataset" / "ember_e412_distinct_hashes.npy")
inventories["ember_e412"] = set(ember.tolist())
print("ember hashes:", len(inventories["ember_e412"]))

# 2. previous .NET corpus + all candidate C rows (covers train/val/test/holdouts)
rows = [json.loads(l) for l in open(BASE / "candidate_c" / "features" / "c_rows.jsonl", encoding="utf-8")]
inventories["previous_dotnet_corpus"] = {r["sha256"] for r in rows}
print("previous corpus:", len(inventories["previous_dotnet_corpus"]))

# 3. all historical research manifests we can locate
extra = 0
all_hist = set()
for p in (ROOT / "experiments").rglob("*.jsonl"):
    name = p.name.lower()
    if any(k in name for k in ("manifest", "rows")) and "candidate_c_external" not in str(p):
        try:
            for line in open(p, encoding="utf-8"):
                line = line.strip()
                if not line:
                    continue
                try:
                    r = json.loads(line)
                except json.JSONDecodeError:
                    continue
                h = r.get("sha256") or r.get("sha256_hash")
                if h and len(h) == 64:
                    all_hist.add(h)
        except (OSError, UnicodeDecodeError):
            pass
inventories["other_research_manifests"] = all_hist
print("other manifest hashes:", len(all_hist))

DEDUP = set().union(*inventories.values())
print("combined dedup set:", len(DEDUP))

# filter the .NET tag rows
meta = json.load(open(EV / "malwarebazaar_dotnet_tag_metadata.json", encoding="utf-8"))["rows"]
cands = []
hist_hits = 0
for r in meta:
    if not (r.get("file_type_mime") or "").startswith("application/x-dosexec"):
        continue
    h = r["sha256_hash"]
    if h in DEDUP:
        hist_hits += 1
        continue
    cands.append(r)
print("historical overlaps excluded:", hist_hits)
print("remaining candidates:", len(cands))

# selection: prioritize family-labeled, spread across families, recent first
sigs = Counter((r.get("signature") or "none") for r in cands)
print("families among candidates:", len([s for s in sigs if s != "none"]))
per_family_cap = 25
picked, seen_fam = [], Counter()
for r in sorted(cands, key=lambda x: (x.get("first_seen") or ""), reverse=True):
    fam = r.get("signature") or "none"
    if seen_fam[fam] >= per_family_cap:
        continue
    seen_fam[fam] += 1
    picked.append(r)
print("picked for download:", len(picked), "| families:", len(seen_fam))
with open(EV / "malwarebazaar_download_candidates.json", "w", encoding="utf-8") as f:
    json.dump({"picked": picked, "dedup_set_sizes": {k: len(v) for k, v in inventories.items()},
               "historical_overlaps_excluded": hist_hits}, f)
