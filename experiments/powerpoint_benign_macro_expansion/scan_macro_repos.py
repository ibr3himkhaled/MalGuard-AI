"""Phase 2 discovery c: tree-scan the macro-repo candidates."""
import json
import time
import urllib.request
from pathlib import Path

OUT = Path(r"D:\MalGuard\experiments\powerpoint_benign_macro_expansion")
prev = json.loads((OUT / "github_repo_search.json").read_text(encoding="utf-8"))
names = {f["repo"] for f in prev if not f["repo"].startswith("_error")}
extra = [
    "apache/poi", "dotnet/Open-XML-SDK", "plutext/docx4j",
    "aspose-slides/Aspose.Slides-for-Java",
    "aspose-slides/Aspose.Slides-for-Python-via-.NET",
    "aspose-slides/Aspose.Slides-for-.NET",
    "tonyqus/npoi", "ONLYOFFICE/sdkjs",
]
candidates = sorted(names | set(extra))
print(len(candidates), "repos to scan")

HDR = {"User-Agent": "MalGuard-research", "Accept": "application/vnd.github+json"}
TARGET_EXT = (".pptm", ".ppam", ".potm")


def get(url):
    try:
        req = urllib.request.Request(url, headers=HDR)
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.loads(r.read())
    except Exception as e:  # noqa: BLE001
        return {"_error": f"{type(e).__name__}: {e}"}


hits = {}
for repo in candidates:
    info = get(f"https://api.github.com/repos/{repo}")
    if "_error" in info or not info.get("default_branch"):
        continue
    tree = get(f"https://api.github.com/repos/{repo}/git/trees/"
               f"{info['default_branch']}?recursive=1")
    if "tree" not in tree:
        continue
    found = [t["path"] for t in tree["tree"]
             if any(t.get("path", "").lower().endswith(e)
                    for e in TARGET_EXT)]
    if found:
        hits[repo] = found
        print(f"{repo}: {len(found)} -> {found[:6]}")
    time.sleep(0.4)

(OUT / "macro_repo_hits.json").write_text(
    json.dumps(hits, indent=1), encoding="utf-8")
print("total repos with macro-family files:", len(hits))
print("total files:", sum(len(v) for v in hits.values()))
