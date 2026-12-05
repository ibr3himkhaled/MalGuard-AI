"""Expand MalwareBazaar candidate discovery for PowerPoint.

Beyond file_type/tag: ClamAV signature queries, YARA rule queries, signature
(family) queries, and recent_detections. Everything static metadata only.
"""
import json
import sys
import time

sys.path.insert(0, r"D:\MalGuard\experiments\powerpoint_model")
from mb_client import post  # noqa: E402

CAND = r"E:\MalGuard-Data\powerpoint\manifests\mb_candidates.json"

existing = {}
try:
    for d in json.load(open(CAND, encoding="utf-8")):
        existing[d["sha256"]] = d
except FileNotFoundError:
    pass

added = 0


def absorb(rows, label):
    global added
    for d in rows or []:
        h = d.get("sha256_hash")
        if not h:
            continue
        if h in existing:
            existing[h].setdefault("queried_as", label) if False else None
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


# 1. ClamAV signatures that specifically name PPT
clamav_names = [
    "PPT", "PowerPoint", "Powerpoint", "PPT.Downloader", "PPT.Agent",
    "Ole2.VBA", "Doc.Downloader",
]
for name in clamav_names:
    r = post({"query": "get_clamavinfo", "clamav": name, "limit": 1000})
    rows = r.get("data") or []
    print(f"clamav={name}: {r.get('query_status')} rows={len(rows)}")
    absorb(rows, f"clamav:{name}")
    time.sleep(1)

# 2. YARA rules targeting ppt
yara_names = ["ppt", "PPT", "PowerPoint", "office_ppt", "PPTMacro"]
for name in yara_names:
    r = post({"query": "get_yarainfo", "yara_rule": name, "limit": 1000})
    rows = r.get("data") or []
    print(f"yara={name}: {r.get('query_status')} rows={len(rows)}")
    absorb(rows, f"yara:{name}")
    time.sleep(1)

# 3. family signatures that ship ppt maldocs
sigs = [
    "Phorpiex", "Rusty", "AgentTesla", "Formbook", "Remcos", "AsyncRAT",
    "Nanocore", "SnakeKeylogger", "GuLoader", "ZLoader", "Lokibot", "AveMaria",
    "Warzone", "Masslogger", "Duni", "Brightnet", "Zberp", "Zegost",
]
for s in sigs:
    r = post({"query": "get_siginfo", "signature": s, "limit": 1000})
    rows = r.get("data") or []
    print(f"sig={s}: {r.get('query_status')} rows={len(rows)}")
    absorb(rows, f"sig:{s}")
    time.sleep(1)

# 4. recent detections (largest window)
for hours in (168,):
    r = post({"query": "recent_detections", "hours": hours})
    rows = r.get("data") or []
    print(f"recent_detections {hours}h: rows={len(rows)}")
    absorb(rows, f"recent:{hours}h")

out = sorted(existing.values(), key=lambda d: (d["mb_file_type"] or "", d["sha256"]))
json.dump(out, open(CAND, "w", encoding="utf-8"), indent=1)
byft: dict[str, int] = {}
for d in out:
    byft[d["mb_file_type"] or "?"] = byft.get(d["mb_file_type"] or "?", 0) + 1
print("TOTAL candidates:", len(out), "added:", added)
print("by mb_file_type:", byft)
# how many look office-like by name or mime
office = [d for d in out if "powerpoint" in (d.get("mime") or "").lower()
          or (d.get("file_name") or "").lower().endswith((".ppt", ".pptx", ".pptm", ".pps", ".ppsx", ".pot", ".potx"))]
print("powerpoint-ish by name/mime:", len(office))
