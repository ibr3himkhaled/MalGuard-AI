"""Wikimedia Commons search for macro-enabled PowerPoint files (free API)."""
import json
import urllib.parse
import urllib.request
from pathlib import Path

OUT = Path(r"D:\MalGuard\experiments\powerpoint_benign_macro_expansion")
HDR = {"User-Agent": "MalGuard-research/1.0 (benign corpus expansion)"}

QUERIES = [
    'filemime:"application/vnd.ms-powerpoint.presentation.macroEnabled.12"',
    'filemime:"application/vnd.ms-powerpoint.addin.macroEnabled.12"',
    'filemime:"application/vnd.ms-powerpoint.template.macroEnabled.12"',
    "pptm", "ppam", "potm",
]


def api(params: dict):
    url = ("https://commons.wikimedia.org/w/api.php?" +
           urllib.parse.urlencode(params))
    req = urllib.request.Request(url, headers=HDR)
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read())


all_hits = {}
for q in QUERIES:
    try:
        data = api({"action": "query", "list": "search",
                    "srsearch": q, "srnamespace": "6", "srlimit": "50",
                    "format": "json"})
        hits = [it["title"] for it in data["query"]["search"]]
        all_hits[q] = hits
        print(f"{q}: {len(hits)}")
        for h in hits[:15]:
            print("   ", h)
    except Exception as e:  # noqa: BLE001
        print(f"{q}: error {type(e).__name__}: {e}")

(OUT / "commons_search.json").write_text(
    json.dumps(all_hits, indent=1), encoding="utf-8")
