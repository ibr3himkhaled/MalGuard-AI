"""External malware validation, step 7: build external_holdout_manifest.jsonl.

Joins CLR triage, acquisition metadata, OOSA corroboration and Dike labels;
applies exact-overlap re-verification on the downloaded bytes; assigns label
tiers and inclusion decisions.
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path

import numpy as np

ROOT = Path("D:/MalGuard")
BASE = ROOT / "experiments" / "dotnet_model_improvement_2026-11-14"
EV = BASE / "candidate_c_external_validation"
DIRS = Path("D:/MalGuard-ResearchData/dotnet_external_malware")

triage = [json.loads(l) for l in open(EV / "clr_triage.jsonl", encoding="utf-8")]
tri_by_hash = {r["sha256"]: r for r in triage}
acq_by_hash = {}
for line in open(EV / "acquisition_manifest.jsonl", encoding="utf-8"):
    if line.strip():
        r = json.loads(line)
        key = r.get("sha256") or r.get("sha256_hash")
        if key:
            acq_by_hash[key] = r
corr = json.load(open(EV / "oosa_malwarebazaar_corroboration.json", encoding="utf-8"))["results"]
corr_by_hash = {r["sha256"]: r["malwarebazaar"] for r in corr if r["malwarebazaar"]}
dike = {r["hash"]: r for r in (json.load(open(EV / "dike_download_subset.json", encoding="utf-8")))}

# historical dedup inventory (re-verify against downloaded bytes)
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

rows_out = []
for h, t in tri_by_hash.items():
    src = t["source"]
    row = {
        "sha256": h,
        "source_cohort": src,
        "size": t.get("size"),
        "classification": t["classification"],
        "valid_managed": t.get("valid_managed", False),
        "machine": t.get("machine"),
        "is_dll": t.get("is_dll"),
        "runtime_version": t.get("runtime_version"),
        "com_flags": t.get("com_flags"),
        "il_only": t.get("il_only"),
        "obfuscation_name_indicators": t.get("obfuscation_name_indicators", []),
        "historical_exact_overlap": h in DEDUP,
    }
    if src == "malwarebazaar_dotnet_tag":
        m = acq_by_hash.get(h, {})
        sig = m.get("signature")
        row.update({
            "upstream_source": "malwarebazaar (previously used provenance source - NOT fully independent)",
            "family": sig,
            "first_seen": m.get("first_seen"),
            "file_name": m.get("file_name"),
            "tags": m.get("tags"),
            "imphash": m.get("imphash"),
            "tlsh": m.get("tlsh"),
            "ssdeep": m.get("ssdeep"),
            "reporter": m.get("reporter"),
            "label_basis": "recognized malware feed + family signature attribution (abuse.ch)",
            "tier": "B",  # signature feed without independent corroboration -> Tier B per policy
        })
    elif src == "oosa_managed_dotnet":
        c = corr_by_hash.get(h)
        row.update({
            "upstream_source": "orderofsixangles curated collection (upstream undisclosed)",
            "family": c.get("signature") if c else None,
            "first_seen": c.get("first_seen") if c else None,
            "label_basis": ("cross-source corroboration (OOSA collection + MalwareBazaar intel)"
                            if c else "collection-level malware designation only"),
            "tier": "A" if c else "B",
            "corroborating_record": c,
        })
    else:  # dikediataset
        d = dike.get(h, {})
        row.update({
            "upstream_source": "figshare(VirusShare/Malicia)-derived via DikeDataset (lineage overlaps generic PE collections)",
            "family": None,
            "label_basis": f"VirusTotal-weighted malice score {d.get('malice')} (weak)",
            "tier": "B",
            "dike_malice": d.get("malice"),
            "dike_type": d.get("type"),
        })
    # inclusion decision
    if not row["valid_managed"]:
        row["inclusion"] = "EXCLUDED_NON_MANAGED"
    elif row["historical_exact_overlap"]:
        row["inclusion"] = "EXCLUDED_HISTORICAL_OVERLAP"
    else:
        row["inclusion"] = "INCLUDED"
    rows_out.append(row)

with open(EV / "external_holdout_manifest.jsonl", "w", encoding="utf-8") as f:
    for r in rows_out:
        f.write(json.dumps(r) + "\n")

print("total rows:", len(rows_out))
print("inclusion:", Counter(r["inclusion"] for r in rows_out))
print("tiers among included:", Counter(r["tier"] for r in rows_out if r["inclusion"] == "INCLUDED"))
inc = [r for r in rows_out if r["inclusion"] == "INCLUDED"]
print("included arch:", Counter(r["machine"] for r in inc))
print("included exe/dll:", Counter(("DLL" if r["is_dll"] else "EXE") for r in inc))
fams = Counter(r["family"] for r in inc if r["family"])
print("included families:", len(fams), "| top:", fams.most_common(12))
print("AMD64 included:", sum(1 for r in inc if r["machine"] == "AMD64"))
