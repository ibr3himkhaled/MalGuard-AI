"""MalwareBazaar client (Auth-Key header) + PowerPoint availability probe."""
import json
import urllib.parse
import urllib.request

API = "https://mb-api.abuse.ch/api/v1/"
KEY = "ebe74ac02f13ce2539583707ec46d3a28a3d15c876f006c7"
HDR = {"Auth-Key": KEY}


def post(data: dict, timeout: int = 90, raw: bool = False):
    req = urllib.request.Request(
        API, data=urllib.parse.urlencode(data).encode(), headers=HDR
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read()
            if raw:
                return body
            try:
                return json.loads(body.decode(errors="replace"))
            except Exception:
                return {"_nonjson": True, "_bytes": len(body), "_head": body[:60]}
    except Exception as e:  # noqa: BLE001
        return {"_error": f"{type(e).__name__}: {e}"}


if __name__ == "__main__":
    # accepted file_type values for get_file_type: probe ppt & pptx directly
    for ft in ("ppt", "pptx", "pptm"):
        r = post({"query": "get_file_type", "file_type": ft, "limit": 3})
        st = r.get("query_status")
        n = len(r.get("data") or [])
        print(f"file_type={ft}: status={st} n={n}")
        if n:
            d = r["data"][0]
            print("  ex:", {k: d.get(k) for k in ("sha256_hash", "file_type", "file_type_mime", "file_name", "signature")})
    # tags that may carry ppt maldocs
    for tag in ("PPT", "pptx", "Office", "maldoc"):
        r = post({"query": "get_taginfo", "tag": tag, "limit": 3})
        st = r.get("query_status")
        n = len(r.get("data") or [])
        print(f"tag={tag}: status={st} n={n}")
