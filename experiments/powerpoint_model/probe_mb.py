"""Probe MalwareBazaar API: discover what file types / tags exist for PowerPoint."""
import json
import urllib.request

API = "https://mb-api.abuse.ch/api/v1/"
KEY = "ebe74ac02f13ce2539583707ec46d3a28a3d15c876f006c7"


def post(data: dict, timeout: int = 60):
    data.setdefault("api_key", KEY)
    req = urllib.request.Request(
        API, data=json.dumps(data).encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode(errors="replace"))
    except Exception as e:  # noqa: BLE001
        return {"_error": f"{type(e).__name__}: {e}"}


for q in ("get_taglist", "get_file_type_list", "get_filetype_list"):
    r = post({"query": q})
    print("==", q, "==")
    s = json.dumps(r)[:600]
    print(s)
