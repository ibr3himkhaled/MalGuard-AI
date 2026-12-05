import json
import sys
import time

sys.path.insert(0, r"D:\MalGuard\experiments\powerpoint_model")
from mb_client import post  # noqa: E402

CAND = r"E:\MalGuard-Data\powerpoint\manifests\mb_candidates.json"
existing = {d["sha256"]: d for d in json.load(open(CAND, encoding="utf-8"))}
added = 0


def absorb(rows, label):
    global added
    for d in rows or []:
        h = d.get("sha256_hash")
        if not h or h in existing:
            continue
        existing[h] = {
            "sha256": h,
            "mb_file_type": d.get("file_type"),
            "mime": d.get("file_type_mime"),
            "file_name": d.get("file_name"),
            "signature": d.get("signature"),
            "tags": d.get("tags") or [],
            "first_seen": d.get("first_seen"),
            "file_size": d.get("file_size"),
            "queried_as": label,
        }
        added += 1


# correct parameter name per API docs
names = ["PP97M", "PP", "ppt", "PPT", "PowerPoint", "Ole2", "VBA", "Macro"]
for n in names:
    r = post({"query": "get_clamavinfo", "signature": n, "limit": 1000})
    rows = r.get("data") or []
    print(f"clamav={n}: {r.get('query_status')} rows={len(rows)}")
    absorb(rows, f"clamav2:{n}")
    time.sleep(1)

# tag variants
for tag in ("PP97M", "PPT_W", "macro", "VBA", "Macros", "Office", "office"):
    r = post({"query": "get_taginfo", "tag": tag, "limit": 1000})
    rows = r.get("data") or []
    print(f"tag={tag}: {r.get('query_status')} rows={len(rows)}")
    absorb(rows, f"tag2:{tag}")
    time.sleep(1)

out = sorted(existing.values(), key=lambda d: (d["mb_file_type"] or "", d["sha256"]))
json.dump(out, open(CAND, "w", encoding="utf-8"), indent=1)
ppt = [d for d in out if (d.get("mb_file_type") or "") in ("ppt", "pptx", "pptm", "pps")
       or (d.get("file_name") or "").lower().endswith((".ppt", ".pptx", ".pptm", ".pps"))]
print("TOTAL:", len(out), "added:", added, "ppt-ish:", len(ppt))
