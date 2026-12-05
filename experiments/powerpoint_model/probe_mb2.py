"""Probe MalwareBazaar API v2: public metadata queries + key validity check."""
import json
import urllib.request

API = "https://mb-api.abuse.ch/api/v1/"
KEY = "ebe74ac02f13ce2539583707ec46d3a28a3d15c876f006c7"


def post(data: dict, timeout: int = 90):
    req = urllib.request.Request(
        API, data=json.dumps(data).encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            ct = r.headers.get("Content-Type", "")
            raw = r.read()
            if "json" in ct:
                return json.loads(raw.decode(errors="replace"))
            return {"_content_type": ct, "_bytes": len(raw), "_head": raw[:40]}
    except Exception as e:  # noqa: BLE001
        return {"_error": f"{type(e).__name__}: {e}"}


# 1. public tag list
r = post({"query": "get_taglist", "api_key": "public"})
tags = r.get("data") if isinstance(r, dict) else None
print("taglist status:", r.get("query_status") if isinstance(r, dict) else r)
if tags:
    ppt_tags = [t for t in tags if any(s in str(t).lower() for s in ("ppt", "office", "powerpoint", "maldoc"))]
    print("ppt/office-related tags:", ppt_tags[:40])

# 2. recent with file_type ppt (probe accepted values)
for ft in ("ppt", "pptx", "doc", "docx"):
    r = post({"query": "get_recent", "file_type": ft, "limit": 5, "api_key": "public"})
    print("recent", ft, "->", r.get("query_status"), "| n =", len(r.get("data") or []) if isinstance(r, dict) else "-")
    if isinstance(r, dict) and r.get("data"):
        d = r["data"][0]
        print("   sample:", {k: d.get(k) for k in ("sha256_hash", "file_type", "file_type_mime", "file_name", "signature", "tags")})

# 3. auth key validity: get_file on a known recent sha256 (download headers only)
