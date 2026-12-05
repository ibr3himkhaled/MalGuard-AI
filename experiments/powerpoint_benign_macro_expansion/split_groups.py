"""Phase 5 prep: split the 32 independent benign macro files by SOURCE GROUP
into training additions vs independent holdout. No file appears in both.
"""
import json
from pathlib import Path
from collections import Counter

OUT = Path(r"D:\MalGuard\experiments\powerpoint_benign_macro_expansion")
rows = [json.loads(l) for l in (OUT / "independent_benign_manifest.jsonl")
        .read_text(encoding="utf-8").splitlines() if l.strip()]
new = [r for r in rows if r["prior_overlap"] == "none"]
by_group = Counter(r["source_group"] for r in new)
print("groups:", dict(by_group))

# Holdout: entire source groups (never split a group across train/holdout)
HOLDOUT_GROUPS = {
    "WilliamSmithEdward__pyOpenVBA",   # 12 files, VBA-reader test suite
    "decalage2__oletools",             # 4 files, oletools test suite
    "scanny__python-pptx",             # 1 file
}
train_add = [r for r in new if r["source_group"] not in HOLDOUT_GROUPS]
holdout = [r for r in new if r["source_group"] in HOLDOUT_GROUPS]
print(f"train additions: {len(train_add)} "
      f"{dict(Counter(r['structural_format'] for r in train_add))}")
print(f"holdout: {len(holdout)} "
      f"{dict(Counter(r['structural_format'] for r in holdout))}")

(OUT / "split_decisions.json").write_text(json.dumps({
    "holdout_groups": sorted(HOLDOUT_GROUPS),
    "train_groups": sorted({r["source_group"] for r in train_add}),
    "train_additions": [r["sha256"] for r in train_add],
    "holdout_files": [r["sha256"] for r in holdout],
}, indent=1), encoding="utf-8")

# manifest consumed by consolidate_corpus: training additions only
tpath = Path(r"E:\MalGuard-Data\powerpoint\manifests"
             r"\benign_macro_training_manifest.jsonl")
with open(tpath, "w", encoding="utf-8") as f:
    for r in train_add:
        f.write(json.dumps({
            "sha256": r["sha256"], "path": r["path"],
            "bytes": r["bytes"], "name": r["member_name"],
            "structural_format": r["structural_format"],
            "source_group": r["source_group"],
        }) + "\n")
hpath = Path(r"E:\MalGuard-Data\powerpoint\manifests"
             r"\benign_macro_holdout_manifest.jsonl")
with open(hpath, "w", encoding="utf-8") as f:
    for r in holdout:
        f.write(json.dumps({
            "sha256": r["sha256"], "path": r["path"],
            "bytes": r["bytes"], "name": r["member_name"],
            "structural_format": r["structural_format"],
            "source_group": r["source_group"],
        }) + "\n")
print("training manifest:", tpath)
print("holdout manifest:", hpath)
