import json
import urllib.parse
import urllib.request


def hf(path):
    req = urllib.request.Request(
        "https://huggingface.co/api/" + path, headers={"User-Agent": "x"})
    return json.load(urllib.request.urlopen(req, timeout=60))


for q in ("maldoc", "office malware", "macro malware", "pptx malware",
          "phishing document", "malicious document", "powerpoint malware"):
    try:
        r = hf("datasets?search=" + urllib.parse.quote(q) + "&limit=10")
        print("==", q)
        for d in r:
            print("  ", d["id"], "| downloads:", d.get("downloads"))
    except Exception as e:  # noqa: BLE001
        print(q, "ERR", e)
