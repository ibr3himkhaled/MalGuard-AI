import sys

sys.path.insert(0, r"D:\MalGuard\experiments\powerpoint_model")
from mb_client import post  # noqa: E402

import json

cands = json.load(open(
    r"E:\MalGuard-Data\powerpoint\manifests\mod2sad_ppt_candidates.json",
    encoding="utf-8"))
h = cands[0]["sha256"]
# raw=True on error body shows what MB actually returned
r = post({"query": "get_file", "sha256_hash": h}, raw=True, timeout=90)
print("type:", type(r))
print("head:", (r[:200] if isinstance(r, (bytes, bytearray)) else r))
# metadata still works?
r2 = post({"query": "get_info", "hash": h})
print("get_info status:", r2.get("query_status"))
