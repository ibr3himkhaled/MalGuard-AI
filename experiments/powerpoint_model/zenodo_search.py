import json
import urllib.parse
import urllib.request


def zen(query):
    url = ("https://zenodo.org/api/records?q=" + urllib.parse.quote(query)
           + "&size=8&sort=mostdownloaded")
    req = urllib.request.Request(url, headers={"User-Agent": "x"})
    return json.load(urllib.request.urlopen(req, timeout=60))


for q in ("office malware dataset", "maldoc dataset", "macro malware",
          "powerpoint malware", "phishing attachment dataset", "malicious pptx"):
    try:
        r = zen(q)
        print("==", q)
        for h in r.get("hits", {}).get("hits", []):
            meta = h.get("metadata", {})
            files = h.get("files", [])
            total_mb = sum(f.get("size", 0) for f in files) / 1e6
            print("  -", h["id"], "|", (meta.get("title") or "")[:70],
                  "| files:", len(files), "| %.0f MB" % total_mb)
    except Exception as e:  # noqa: BLE001
        print(q, "ERR", e)
