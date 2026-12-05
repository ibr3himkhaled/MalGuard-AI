"""Remove dike manifest rows whose file never landed on disk, so the
harvester re-downloads them."""
import json
from pathlib import Path

DATA = Path(r"E:\MalGuard-Data\powerpoint")
man = DATA / "manifests" / "dike_manifest.jsonl"
kept, dropped = [], 0
for line in man.read_text(encoding="utf-8").splitlines():
    if not line.strip():
        continue
    r = json.loads(line)
    p = DATA / "dike" / f"{r['sha256']}.ole"
    if not p.exists():
        dropped += 1
        continue
    kept.append(line)
man.write_text("\n".join(kept) + "\n", encoding="utf-8")
print("kept:", len(kept), "dropped:", dropped)
