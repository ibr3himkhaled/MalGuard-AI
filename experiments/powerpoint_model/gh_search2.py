import json
import urllib.parse
import urllib.request


def gh(path):
    req = urllib.request.Request(
        "https://api.github.com/" + path,
        headers={"User-Agent": "x", "Accept": "application/vnd.github+json"})
    return json.load(urllib.request.urlopen(req, timeout=60))


queries = [
    "pptx vba malware",
    "pptm malicious",
    "maldoc pptx",
    "evil pptx",
    "macro_pptx",
    "office macro samples",
]
for q in queries:
    try:
        r = gh("search/repositories?q=" + urllib.parse.quote(q) + "&per_page=10")
        items = r.get("items", [])
        print("==", q, "total:", r.get("total_count"))
        for it in items:
            print("  ", it["full_name"], "| %dKB" % it["size"],
                  "| stars=%d" % it["stargazers_count"],
                  "|", (it.get("description") or "")[:70])
    except Exception as e:  # noqa: BLE001
        print(q, "ERR", e)
