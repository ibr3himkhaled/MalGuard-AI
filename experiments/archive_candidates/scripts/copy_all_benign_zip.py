import json
import shutil
from pathlib import Path

research = Path("E:/MalGuard_Datasets/Archive_Research/zip/benign")
research.mkdir(parents=True, exist_ok=True)

rows = [
    json.loads(l)
    for l in open("E:/MalGuard_Datasets/Archive_Research/zip/zip_manifest.jsonl")
    if l.strip()
]
benign = [r for r in rows if r.get("label") == "benign"]

search_roots = [
    Path("D:/MalGuard/datasets"),
    Path("D:/MalGuard/real_world_dataset"),
    Path("E:/MalGuard_Datasets/MSI_Research"),
    Path("E:/MalGuard_Datasets/Govdocs1_Pilot_10GiB/archives"),
]

for r in benign:
    dst = research / r["original_filename"]
    if dst.exists():
        print("Already on disk: " + r["original_filename"])
        continue
    found = None
    for root in search_roots:
        # Search recursively
        for p in root.rglob(r["original_filename"]):
            if p.is_file():
                found = p
                break
        if found:
            break
    if found:
        shutil.copy2(found, dst)
        print("Copied: " + r["original_filename"] + " from " + str(found))
    else:
        print("NOT FOUND: " + r["original_filename"])

print("\nFinal benign files on disk:")
for f in sorted(research.glob("*.zip")):
    print("  " + f.name + " (" + str(f.stat().st_size) + " bytes)")
