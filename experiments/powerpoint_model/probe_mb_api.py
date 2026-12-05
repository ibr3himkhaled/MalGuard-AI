"""Probe MalwareBazaar API: which queries/file_type values are real.

Metadata-first discovery per the strategy change: never download binaries
from here, only metadata. Output: accepted queries, accepted file_type
values, and a ppt-indicator candidate inventory.
"""
import json
import sys

sys.path.insert(0, r"D:\MalGuard\experiments\powerpoint_model")
from mb_client import post  # noqa: E402

# 1. which queries exist?
for q in ("get_file_type", "recent_detections", "get_recent", "get_taglist",
          "get_siginfo", "get_taginfo", "get_clamavinfo", "get_info", "get-whitelist"):
    r = post({"query": q, "limit": 5} if q != "get_recent" else {"limit": 5})
    print(f"{q}: {r.get('query_status')}", str(r)[:120])

# 2. what file_type values are accepted by get_recent / file_type filter?
for ft in ("ppt", "pptx", "pptm", "pps", "ppa", "doc", "docx", "xls"):
    r = post({"query": "get_recent", "file_type": ft, "limit": 3})
    rows = r.get("data") or []
    print(f"get_recent file_type={ft}: {r.get('query_status')} rows={len(rows)}")
    for d in rows[:2]:
        print("   ", d.get("file_type"), "|", d.get("file_type_mime"), "|",
              d.get("file_name", "")[:40], "| magika:", d.get("magika"))
