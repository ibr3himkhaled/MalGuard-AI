"""Enumerate accepted file_type values via get_file_type, and harvest
metadata-only PowerPoint candidates."""
import json
import sys
import time

sys.path.insert(0, r"D:\MalGuard\experiments\powerpoint_model")
from mb_client import post  # noqa: E402

CAND = r"E:\MalGuard-Data\powerpoint\manifests\mb_candidates.json"
try:
    existing = {d["sha256"]: d for d in json.load(open(CAND, encoding="utf-8"))}
except Exception:
    existing = {}

added = 0
stats = {}


def absorb(rows, label):
    global added
    for d in rows or []:
        h = d.get("sha256_hash")
        if not h:
            continue
        if h not in existing:
            existing[h] = {
                "sha256": h,
                "mb_file_type": d.get("file_type"),
                "mime": d.get("file_type_mime"),
                "file_name": d.get("file_name"),
                "signature": d.get("signature"),
                "tags": d.get("tags") or [],
                "magika": d.get("magika"),
                "trid": d.get("trid"),
                "first_seen": d.get("first_seen"),
                "file_size": d.get("file_size"),
                "queried_as": label,
                "downloaded": False,
            }
            added += 1


# 1. get_file_type: probe candidate values
for ft in ("ppt", "pptx", "pptm", "ppam", "pot", "pps", "odp", "doc", "xls",
           "ole", "office", "docx", "xlsx"):
    r = post({"query": "get_file_type", "file_type": ft, "limit": 1000})
    rows = r.get("data") or []
    stats[ft] = (r.get("query_status"), len(rows))
    print(f"file_type={ft}: {r.get('query_status')} rows={len(rows)}")
    absorb(rows, f"file_type:{ft}")
    time.sleep(1)

# 2. recent_detections: metadata sweep for ppt extensions in names/tags
for page in range(3):
    r = post({"query": "recent_detections", "limit": 1000, "page": page})
    rows = r.get("data") or []
    print(f"recent_detections page={page}: {r.get('query_status')} rows={len(rows)}")
    absorb(rows, f"recent:{page}")
    time.sleep(1)

out = sorted(existing.values(), key=lambda d: (d.get("mb_file_type") or "", d["sha256"]))
json.dump(out, open(CAND, "w", encoding="utf-8"), indent=1)
ppt = [d for d in out if (d.get("mb_file_type") or "").lower() in
       ("ppt", "pptx", "pptm", "pps", "ppa", "ppam", "pot")
       or (d.get("file_name") or "").lower().endswith(
           (".ppt", ".pptx", ".pptm", ".pps", ".ppa", ".ppam", ".pot"))]
print("STATS:", json.dumps(stats))
print("TOTAL:", len(out), "added:", added, "ppt-indicator candidates:", len(ppt))
