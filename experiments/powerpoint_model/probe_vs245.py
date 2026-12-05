"""VirusShare package 245 (OLE-document package): metadata-only ppt coverage.

Download the public MD5 hash list, then query MalwareBazaar get_info (md5) for
a sample to estimate how many members are actually PowerPoint. No binaries
downloaded here.
"""
import json
import sys
import time
import urllib.request

sys.path.insert(0, r"D:\MalGuard\experiments\powerpoint_model")
from mb_client import post  # noqa: E402

URL = "https://virusshare.com/hashfiles/VirusShare_00245.md5"
raw = urllib.request.urlopen(urllib.request.Request(URL, headers={"User-Agent": "x"}), timeout=120).read().decode()
hashes = [l.split(":")[0].strip() for l in raw.splitlines() if l and not l.startswith("#")]
print("package 245 hashes:", len(hashes))

import random
random.seed(42)
sample = random.sample(hashes, 500)

from collections import Counter
types = Counter()
ppt_hashes = []
errors = 0
for i, md5 in enumerate(sample):
    try:
        r = post({"query": "get_info", "hash": md5})
        rows = r.get("data") or []
        if rows:
            ft = (rows[0].get("file_type") or "unknown").lower()
            types[ft] += 1
            if ft in ("ppt", "pptx", "pptm", "ppam", "pps"):
                ppt_hashes.append({"md5": md5, "file_type": ft,
                                   "file_name": rows[0].get("file_name"),
                                   "tags": rows[0].get("tags")})
        else:
            types["not_on_mb"] += 1
    except Exception as e:  # noqa: BLE001
        errors += 1
        types[f"err"] += 1
    time.sleep(0.25)
    if (i + 1) % 100 == 0:
        print(f"{i+1}/500 done", dict(types), flush=True)

print("FINAL:", dict(types), "errors:", errors)
print("ppt in sample:", len(ppt_hashes))
for h in ppt_hashes[:15]:
    print("  ", h)
json.dump(ppt_hashes, open(r"E:\MalGuard-Data\powerpoint\manifests\vs245_ppt_probe.json", "w"), indent=1)
