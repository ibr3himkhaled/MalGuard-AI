"""Phase 2 discovery: scan candidate GitHub repos for benign macro-enabled
PowerPoint files (pptm/ppam/potm) plus extra benign pptx.

Metadata-first: fetch git trees, filter by path extension, record candidates.
Nothing downloaded here except tree JSON.
"""
import json
import time
import urllib.parse
import urllib.request
from pathlib import Path

OUT = Path(r"D:\MalGuard\experiments\powerpoint_benign_macro_expansion")
OUT.mkdir(exist_ok=True)
HDR = {"User-Agent": "MalGuard-research", "Accept": "application/vnd.github+json"}

REPOS = [
    "apache/poi",
    "npoise/NPOI",
    "tonyqus/npoi",
    "dotnet/Open-XML-SDK",
    "aspose-slides/Aspose.Slides-for-Java",
    "aspose-slides/Aspose.Slides-for-Python-via-.NET",
    "aspose-slides/Aspose.Slides-for-.NET",
    "aspose-slides/Aspose.Slides-for-Android-via-Java",
    "plutext/docx4j",
    "LibreOffice/core",
    "ONLYOFFICE/core",
    "ONLYOFFICE/sdkjs",
    "phonedude/piun",
    "OfficeDev/Open-XML-SDK",
    "microsoft/Office-Add-in-samples",
]

TARGET_EXT = (".pptm", ".ppam", ".potm", ".pptx")


def get(url: str):
    try:
        req = urllib.request.Request(url, headers=HDR)
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.loads(r.read())
    except Exception as e:  # noqa: BLE001
        return {"_error": f"{type(e).__name__}: {e}"}


results = {}
for repo in REPOS:
    info = get(f"https://api.github.com/repos/{repo}")
    if "_error" in info or info.get("default_branch") is None:
        print(f"{repo}: unavailable ({info.get('_error', info.get('message', '?'))})")
        continue
    branch = info["default_branch"]
    tree = get(
        f"https://api.github.com/repos/{repo}/git/trees/{branch}?recursive=1")
    if "_error" in tree or "tree" not in tree:
        print(f"{repo}: tree error {tree.get('_error', tree.get('message', '?'))}")
        continue
    hits = {}
    for t in tree["tree"]:
        p = t.get("path", "")
        low = p.lower()
        for ext in TARGET_EXT:
            if low.endswith(ext):
                hits.setdefault(ext, []).append(p)
                break
    results[repo] = {
        "branch": branch,
        "truncated": tree.get("truncated", False),
        "counts": {k: len(v) for k, v in hits.items()},
        "paths": {k: v for k, v in hits.items()},
    }
    print(f"{repo}: truncated={tree.get('truncated')} " +
          " ".join(f"{k}={len(v)}" for k, v in sorted(hits.items())))
    time.sleep(0.5)

(OUT / "github_tree_scan.json").write_text(
    json.dumps(results, indent=1), encoding="utf-8")
print("scan saved")
