"""Build benign_pptm_manifest.jsonl from the earlier FPR evidence file."""
import hashlib
import json
from pathlib import Path

bp = json.loads(Path(
    r"D:\MalGuard\experiments\powerpoint_model\benign_pptm_fpr.json")
    .read_text(encoding="utf-8"))
OUT = Path(r"E:\MalGuard-Data\powerpoint\manifests\benign_pptm_manifest.jsonl")
rows, seen = [], set()
for row in bp["downloaded"]:
    if row["status"] != "valid_benign_pptm" or row["sha256"] in seen:
        continue
    seen.add(row["sha256"])
    p = Path(row["path"])
    rows.append({
        "sha256": row["sha256"],
        "path": str(p),
        "bytes": p.stat().st_size,
        "name": p.name,
        "label": "benign",
    })
with open(OUT, "w", encoding="utf-8") as f:
    for r in rows:
        f.write(json.dumps(r) + "\n")
print("benign pptm rows:", len(rows))
