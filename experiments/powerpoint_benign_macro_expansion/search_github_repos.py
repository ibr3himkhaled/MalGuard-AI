"""Phase 2 discovery b: GitHub repository search for macro-enabled PPT sources."""
import json
import time
import urllib.parse
import urllib.request
from pathlib import Path

OUT = Path(r"D:\MalGuard\experiments\powerpoint_benign_macro_expansion")
HDR = {"User-Agent": "MalGuard-research", "Accept": "application/vnd.github+json"}

QUERIES = [
    "pptm", "pptm macro", "powerpoint macro", "ppam",
    "potm", "vba powerpoint", "powerpoint add-in vba",
    "powerpoint test files", "macro presentation sample",
]


def search(q: str):
    url = ("https://api.github.com/search/repositories?q=" +
           urllib.parse.quote(q) + "&per_page=25")
    try:
        req = urllib.request.Request(url, headers=HDR)
        with urllib.request.urlopen(req, timeout=60) as r:
            data = json.loads(r.read())
        return [(it["full_name"], it.get("stargazers_count", 0),
                 (it.get("description") or "")[:80]) for it in data.get("items", [])]
    except Exception as e:  # noqa: BLE001
        return [("_error", f"{type(e).__name__}: {e}", "")]


found = []
for q in QUERIES:
    res = search(q)
    print(f"== {q}: {len(res)}")
    for name, stars, desc in res[:25]:
        print(f"   {name} ({stars}) {desc}")
        found.append({"query": q, "repo": name, "stars": stars})
    time.sleep(2.5)

(OUT / "github_repo_search.json").write_text(
    json.dumps(found, indent=1), encoding="utf-8")
