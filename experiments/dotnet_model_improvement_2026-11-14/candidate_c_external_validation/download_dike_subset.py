"""External malware validation, step 5: DikeDataset dedup filter and bounded
selective download of a diagnostic subset (labels are VirusTotal-weighted ->
Tier B secondary cohort). Static only; samples saved outside Git.
"""
from __future__ import annotations

import csv
import json
import subprocess
import time
from pathlib import Path

import numpy as np

ROOT = Path("D:/MalGuard")
BASE = ROOT / "experiments" / "dotnet_model_improvement_2026-11-14"
EV = BASE / "candidate_c_external_validation"
OUT = Path("D:/MalGuard-ResearchData/dotnet_external_malware/dikediataset")
OUT.mkdir(parents=True, exist_ok=True)

# combined historical dedup set (same as filter_dedup_candidates.py)
ember = set(np.load(BASE / "dataset" / "ember_e412_distinct_hashes.npy").tolist())
prev = {r["sha256"] for r in map(json.loads, open(BASE / "candidate_c" / "features" / "c_rows.jsonl", encoding="utf-8"))}
hist = set()
for p in (ROOT / "experiments").rglob("*.jsonl"):
    n = p.name.lower()
    if any(k in n for k in ("manifest", "rows")) and "candidate_c_external" not in str(p):
        try:
            for line in open(p, encoding="utf-8"):
                try:
                    r = json.loads(line)
                except json.JSONDecodeError:
                    continue
                h = r.get("sha256") or r.get("sha256_hash")
                if h and len(h) == 64:
                    hist.add(h)
        except (OSError, UnicodeDecodeError):
            pass
DEDUP = ember | prev | hist
print("dedup set:", len(DEDUP))

rows = list(csv.DictReader(open(EV / "dike_malware_labels.csv", encoding="utf-8")))
# dike uses git blob sha? No: 'hash' column -> verify length
print("hash example:", rows[0]["hash"], "len:", len(rows[0]["hash"]))
cands = [r for r in rows if len(r["hash"]) == 64 and r["hash"] not in DEDUP]
print("dike malware rows:", len(rows), "| after dedup:", len(cands))
cands.sort(key=lambda r: float(r["malice"]), reverse=True)

# bounded: take top-N by malice for selective download
N = 250
picked = cands[:N]
with open(EV / "dike_download_subset.json", "w", encoding="utf-8") as f:
    json.dump(picked, f)

mf = open(EV / "acquisition_manifest.jsonl", "a", encoding="utf-8")
stats = {"acquired": 0, "http_error": 0, "hash_mismatch": 0, "bytes": 0}
for i, r in enumerate(picked):
    h = r["hash"]
    dest = OUT / f"{h}.bin"
    if dest.exists():
        continue
    url = f"https://raw.githubusercontent.com/iosifache/DikeDataset/main/files/malware/{h}.exe"
    proc = subprocess.run(["curl.exe", "-sL", "-o", str(dest), "-w", "%{http_code}", url],
                          capture_output=True, timeout=300)
    code = proc.stdout.decode()[-3:]
    rec = {"sha256": h, "source": "dikediataset", "upstream": "figshare(VirusShare/Malicia)-derived",
           "malice": r["malice"], "type": r["type"], "status": f"http_{code}"}
    if code == "200" and dest.exists():
        import hashlib
        data = dest.read_bytes()
        if hashlib.sha256(data).hexdigest() == h:
            rec["status"] = "acquired"
            rec["disk_size"] = len(data)
            stats["acquired"] += 1
            stats["bytes"] += len(data)
        else:
            rec["status"] = "hash_mismatch"
            dest.unlink(missing_ok=True)
            stats["hash_mismatch"] += 1
    else:
        dest.unlink(missing_ok=True)
        stats["http_error"] += 1
    mf.write(json.dumps(rec) + "\n")
    mf.flush()
    if (i + 1) % 50 == 0:
        print(f"{i + 1}/{N}", stats, flush=True)
    time.sleep(0.15)
mf.close()
print("FINAL:", stats)
