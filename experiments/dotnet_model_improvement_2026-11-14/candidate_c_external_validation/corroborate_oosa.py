"""External malware validation, step 4: corroborate the Order Of Six Angles
managed-dotnet samples against MalwareBazaar intel (get_info per hash).
Metadata only — no downloads. Key read from MALWAREBAZAAR_AUTH_KEY, never stored.
"""
from __future__ import annotations

import json
import os
import subprocess
import time
import urllib.parse
from pathlib import Path

ROOT = Path("D:/MalGuard")
BASE = ROOT / "experiments" / "dotnet_model_improvement_2026-11-14"
EV = BASE / "candidate_c_external_validation"

key = os.environ.get("MALWAREBAZAAR_AUTH_KEY", "")
assert key


def post(data: dict) -> bytes:
    body = urllib.parse.urlencode(data)
    proc = subprocess.run(
        ["curl.exe", "-s", "-X", "POST", "-H", f"Auth-Key: {key}",
         "-H", "User-Agent: MalGuard-Research/1.0", "--data", body,
         "https://mb-api.abuse.ch/api/v1/"],
        capture_output=True, timeout=180)
    return proc.stdout


rows = [json.loads(l) for l in open(EV / "source_a_oosa_manifest.jsonl", encoding="utf-8")]
out = []
for i, r in enumerate(rows):
    raw = post({"query": "get_info", "hash": r["sha256"]})
    try:
        j = json.loads(raw.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        j = {"query_status": "http_error"}
    known = None
    if j.get("query_status") == "ok" and j.get("data"):
        d = j["data"][0]
        known = {k: d.get(k) for k in ("sha256_hash", "first_seen", "last_seen", "file_name",
                                       "file_type_mime", "file_arch", "signature", "tags",
                                       "imphash", "tlsh", "ssdeep", "reporter", "code_sign",
                                       "origin_country", "delivery_method")}
    out.append({"sha256": r["sha256"], "oosa_arch": r["architecture"],
                "oosa_size": r["size"], "malwarebazaar": known})
    if (i + 1) % 10 == 0:
        print(f"{i + 1}/50", flush=True)
    time.sleep(0.4)

known_n = sum(1 for o in out if o["malwarebazaar"])
print("known to MalwareBazaar:", known_n, "/ 50")
with open(EV / "oosa_malwarebazaar_corroboration.json", "w", encoding="utf-8") as f:
    json.dump({"queried": "2026-11-15", "results": out}, f, indent=1)
