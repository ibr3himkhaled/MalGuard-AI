"""Verify pptx/pptm/ppam candidates via get_info metadata before download."""
import json
import sys

sys.path.insert(0, r"D:\MalGuard\experiments\powerpoint_model")
from mb_client import post  # noqa: E402

CAND = r"E:\MalGuard-Data\powerpoint\manifests\mb_candidates.json"
cands = json.load(open(CAND, encoding="utf-8"))
focus = [d for d in cands
         if (d.get("mb_file_type") or "").lower() in ("pptx", "pptm", "ppam")]
print("focus candidates:", len(focus))

verified = []
for d in focus:
    r = post({"query": "get_info", "hash": d["sha256"]})
    rows = r.get("data") or []
    if not rows:
        d["verify_status"] = r.get("query_status")
        print(d["sha256"][:16], r.get("query_status"))
        continue
    info = rows[0]
    # structural confirmation from metadata fields
    checks = {
        "file_type": info.get("file_type"),
        "mime": info.get("file_type_mime"),
        "magika": info.get("magika"),
        "name": (info.get("file_name") or "")[:48],
        "ole": bool(info.get("ole_information")),
        "tags": (info.get("tags") or [])[:4],
    }
    d["verify_status"] = "ok"
    d["info"] = checks
    verified.append((d["sha256"], checks))
    print(d["sha256"][:16], checks)

json.dump(cands, open(CAND, "w", encoding="utf-8"), indent=1)
json.dump([{"sha256": h, **c} for h, c in verified],
          open(r"E:\MalGuard-Data\powerpoint\manifests\mb_pptx_verified.json", "w",
               encoding="utf-8"), indent=1)
print("verified:", len(verified))
