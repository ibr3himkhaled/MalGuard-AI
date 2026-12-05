import json
import urllib.parse
import urllib.request


def gh(path):
    req = urllib.request.Request(
        "https://api.github.com/" + path, headers={"User-Agent": "x"})
    return json.load(urllib.request.urlopen(req, timeout=60))


for q in ["pptx malware samples", "ppt malware dataset",
          "malicious powerpoint samples", "maldoc collection pptx",
          "office malware samples ppt"]:
    try:
        r = gh("search/repositories?q=" + urllib.parse.quote(q) + "&per_page=8")
        print("==", q)
        for it in r.get("items", []):
            desc = (it.get("description") or "")[:80]
            print("  ", it["full_name"], "| size=%dKB" % it["size"],
                  "| stars=%d" % it["stargazers_count"], "|", desc)
    except Exception as e:  # noqa: BLE001
        print(q, "ERR", e)
