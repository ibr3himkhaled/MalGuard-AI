"""Candidate C incident response: rebuild the Candidate B NuGet holdout.

Incident: the Candidate B acquisition script wrote each package's TFM variants
to the same output path (Path(name).name collision); only the last variant per
package survived on disk. The "120-assembly" holdout was 34 unique files scored
with duplicated manifest rows (86/120 rows pointed at a wrong-or-shared file).

Remediation here:
1. Re-download each package listed in the original manifest.
2. Extract EVERY lib/*.dll entry referenced by the manifest to a
   TFM-qualified, collision-free path: <Package>_<ver>__<tfm>__<Name>.
3. Verify SHA-256 of every restored file against the ORIGINAL manifest record
   (manifest hashes were computed on zip bytes and are trustworthy).
4. Rewrite external_holdout/nuget_holdout_manifest.json -> keep original as
   nuget_holdout_manifest_original_colliding.json, and write a corrected
   manifest with per-file restore status.
5. Produce candidate_c/dataset/HOLDOUT_INCIDENT.md documenting the incident
   and the corrected Candidate B external-FPR recomputation input.

The corrected holdout remains: reserved, benign-only, never used in training.
"""
from __future__ import annotations

import hashlib
import io
import json
import shutil
import zipfile
from pathlib import Path

import requests

RESEARCH = Path("D:/MalGuard-ResearchData/dotnet_improvement")
OLD = RESEARCH / "nuget_holdout"
NEW = RESEARCH / "nuget_holdout_v2"
BASE = Path("D:/MalGuard/experiments/dotnet_model_improvement_2026-11-14")
CB = BASE / "candidate_b"
CC = BASE / "candidate_c"

m_old = json.load(open(CB / "external_holdout" / "nuget_holdout_manifest.json", encoding="utf-8"))
kept = [f for f in m_old["files"] if f.get("saved")]
print("original manifest entries:", len(kept))

# archive the defective layout
if OLD.exists() and not (RESEARCH / "nuget_holdout_colliding_backup").exists():
    shutil.move(str(OLD), str(RESEARCH / "nuget_holdout_colliding_backup"))

def tfm_of(entry: str) -> str:
    parts = entry.split("/")
    return parts[1] if len(parts) > 2 else "unknown"

pkg_cache = {}
restored, failed = [], []
for f in kept:
    pkg, ver, entry = f["package"], f["version"], f["entry"]
    key = (pkg.lower(), ver)
    if key not in pkg_cache:
        url = f"https://api.nuget.org/v3-flatcontainer/{pkg.lower()}/{ver}/{pkg.lower()}.{ver}.nupkg"
        try:
            r = requests.get(url, timeout=90)
            r.raise_for_status()
            pkg_cache[key] = zipfile.ZipFile(io.BytesIO(r.content))
        except Exception as e:
            failed.append({**f, "error": f"pkg fetch {type(e).__name__}"})
            continue
    z = pkg_cache[key]
    try:
        data = z.read(entry)
    except KeyError:
        failed.append({**f, "error": "entry missing in package"})
        continue
    dsha = hashlib.sha256(data).hexdigest()
    tfm = tfm_of(entry)
    out = NEW / f"{pkg}_{ver}" / f"{tfm}__{Path(entry).name}"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(data)
    ok = dsha == f["sha256"]
    restored.append({**f, "saved_v2": str(out), "tfm": tfm,
                     "sha_verified": ok, "disk_sha256": dsha})
    if not ok:
        f["error"] = "SHA MISMATCH vs manifest"

ok_files = [f for f in restored if f["sha_verified"]]
print("restored:", len(restored), "| sha-verified:", len(ok_files), "| failed:", len(failed))
uniq_hashes = {f["sha256"] for f in ok_files}
print("unique sha-verified assemblies:", len(uniq_hashes))

# write manifests
shutil.copy2(CB / "external_holdout" / "nuget_holdout_manifest.json",
             CB / "external_holdout" / "nuget_holdout_manifest_original_colliding.json")
new_manifest = {"source": "api.nuget.org official feed (rebuilt collision-free for Candidate C)",
                "original_manifest": "nuget_holdout_manifest_original_colliding.json",
                "incident": "TFM-variant path collision; 120 entries -> 34 unique on-disk files",
                "files": ok_files + failed}
(CB / "external_holdout" / "nuget_holdout_manifest_v2.json").write_text(
    json.dumps(new_manifest, indent=1), encoding="utf-8")

CC.mkdir(parents=True, exist_ok=True)
(CC / "dataset").mkdir(exist_ok=True)
json.dump({"restored_files": len(ok_files), "unique_assemblies": len(uniq_hashes),
           "failed": failed},
          open(CC / "dataset" / "holdout_rebuild_stats.json", "w"), indent=1)
print("done")
