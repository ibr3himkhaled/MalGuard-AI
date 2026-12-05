import json
import olefile
from pathlib import Path

DATA = Path(r"E:\MalGuard-Data\powerpoint")
man = DATA / "manifests" / "mb_malicious.jsonl"
rows = [json.loads(l) for l in man.read_text(encoding="utf-8").splitlines() if l.strip()]
n = 0
for r in rows:
    if r.get("branch") != "other_ole":
        continue
    p = DATA / "malicious" / f"{r['downloaded_sha256'][:32]}.ppt.ole"
    if not p.exists():
        continue
    with olefile.OleFileIO(p) as ole:
        names = ["/".join(x) for x in ole.listdir()]
    print(r.get("file_name"), "|", names)
    n += 1
    if n >= 5:
        break
