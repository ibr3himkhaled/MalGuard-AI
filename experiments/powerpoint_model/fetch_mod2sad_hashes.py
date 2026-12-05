"""Download all MOD2SAD hash lists into the data volume (metadata only)."""
import json
import urllib.parse
import urllib.request
from pathlib import Path

OUT = Path(r"E:\MalGuard-Data\powerpoint\manifests\mod2sad")
OUT.mkdir(parents=True, exist_ok=True)

listing = json.loads(urllib.request.urlopen(urllib.request.Request(
    "https://api.github.com/repos/Jh1nJax/MOD2SAD/git/trees/HEAD?recursive=1",
    headers={"User-Agent": "x", "Accept": "application/vnd.github+json"}),
    timeout=120).read())
paths = [t["path"] for t in listing["tree"]
         if t["path"].endswith(".txt") and t["type"] == "blob"]
total_mal, total_ben = 0, 0
for p in paths:
    raw = urllib.request.urlopen(urllib.request.Request(
        f"https://raw.githubusercontent.com/Jh1nJax/MOD2SAD/main/"
        f"{urllib.parse.quote(p)}", headers={"User-Agent": "x"}),
        timeout=300).read().decode("utf-8", "replace")
    lines = [l.strip() for l in raw.splitlines()
             if l.strip() and not l.strip().lower().startswith("total")]
    (OUT / Path(p).name).write_text("\n".join(lines) + "\n", encoding="utf-8")
    n = len(lines)
    if "benign" in p.lower():
        total_ben += n
    else:
        total_mal += n
    print(f"{Path(p).name:45s} {n}")
print("TOTAL malicious hashes:", total_mal, "benign:", total_ben)
