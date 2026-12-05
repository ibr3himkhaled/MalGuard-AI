"""Zenodo record search for macro-enabled PowerPoint test assets/datasets."""
import json
import urllib.parse
import urllib.request
from pathlib import Path

OUT = Path(r"D:\MalGuard\experiments\powerpoint_benign_macro_expansion")
HDR = {"User-Agent": "MalGuard-research/1.0"}

QUERIES = [
    "pptm", "pptm macro", "powerpoint macro benign",
    "macro-enabled presentation", "ppam", "powerpoint test files",
]


def search(q):
    url = ("https://zenodo.org/api/records?q=" + urllib.parse.quote(q) +
           "&size=10")
    req = urllib.request.Request(url, headers=HDR)
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read())


all_hits = {}
for q in QUERIES:
    try:
        data = search(q)
        recs = data.get("hits", {}).get("hits", [])
        hits = []
        for rec in recs:
            for f in rec.get("files", []):
                key = f.get("key", "")
                if key.lower().endswith((".pptm", ".ppam", ".potm")):
                    hits.append((rec["metadata"]["title"], key,
                                 f.get("links", {}).get("self", "")))
        all_hits[q] = hits
        print(f"{q}: records={len(recs)} pptm-family-files={len(hits)}")
        for t, k, l in hits[:10]:
            print(f"    {t[:50]} | {k}")
    except Exception as e:  # noqa: BLE001
        print(f"{q}: error {type(e).__name__}: {e}")

(OUT / "zenodo_search.json").write_text(
    json.dumps(all_hits, indent=1, default=str), encoding="utf-8")
