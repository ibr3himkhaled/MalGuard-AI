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

for r in benign:
    src = Path(r["source_url"]) / r["original_filename"]
    dst = research / r["original_filename"]
    if src.is_file():
        shutil.copy2(src, dst)
        print("Copied: " + r["original_filename"])
    else:
        print("NOT FOUND: " + str(src))
