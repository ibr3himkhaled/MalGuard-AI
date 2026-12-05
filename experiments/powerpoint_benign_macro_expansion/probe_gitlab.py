"""Probe GitLab-hosted repos (LibreOffice, ONLYOFFICE) for pptm test files."""
import json
import urllib.parse
import urllib.request
from pathlib import Path

OUT = Path(r"D:\MalGuard\experiments\powerpoint_benign_macro_expansion")
HDR = {"User-Agent": "MalGuard-research"}

PROJECTS = [
    ("libreoffice/core", ["sd/qa/unit/data"]),
]


def tree(project: str, path: str = "", page: int = 1):
    url = (f"https://gitlab.com/api/v4/projects/{urllib.parse.quote(project, safe='')}"
           f"/repository/tree?path={urllib.parse.quote(path)}&per_page=100&page={page}")
    req = urllib.request.Request(url, headers=HDR)
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read())


def find_pptm(project: str, base: str, depth: int = 3):
    hits = []
    try:
        entries = tree(project, base)
    except Exception as e:  # noqa: BLE001
        return [f"__err__ {type(e).__name__} {e}"]
    for e in entries:
        if e["type"] == "tree" and depth > 0:
            hits += find_pptm(project, e["path"], depth - 1)
        elif any(e["name"].lower().endswith(x) for x in (".pptm", ".ppam", ".potm")):
            hits.append(e["path"])
    return hits


for project, bases in PROJECTS:
    for b in bases:
        res = find_pptm(project, b, depth=2)
        print(project, b, "->", len(res))
        for r in res[:30]:
            print("   ", r)
