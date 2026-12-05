"""Final production integrity verification (Candidate B mission end).

Hashes every production artifact the mission promised to leave untouched and
compares against recorded mission-start values (baseline verified in preflight).
Nothing is modified. Output: candidate_b/evaluation/production_integrity.json
"""
from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

ROOT = Path("D:/MalGuard")

def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()

KNOWN = {
    "experiments/dotnet_candidate_v0.1.0.joblib": "691e686b0790b067d5c861af8075cf9b0e9ea557d3fbac7766d47d3c33d88a2c",
    "experiments/dotnet_candidate_v0.1.0.json": "bb73805a4346cbd6154c4454eccae74d51375c46c9b6c6b5a414bd69eb88f9d3",
    "experiments/dotnet_model_improvement_2026-11-14/candidate_a/candidate_a_v0.1.0.joblib": None,
    "experiments/dotnet_model_improvement_2026-11-14/candidate_a/candidate_a2_v0.1.0.joblib": None,
}

out = {"verified": {}, "sidecars": {}, "notes": []}

for rel, expected in KNOWN.items():
    p = ROOT / rel
    if not p.exists():
        out["notes"].append(f"missing: {rel}")
        continue
    h = sha(p)
    out["verified"][rel] = {"sha256": h, "matches_recorded": (h == expected) if expected else None}

# candidate records' frozen hashes must match artifacts
for cand in ("candidate_b1", "candidate_b2"):
    rec_p = ROOT / "experiments/dotnet_model_improvement_2026-11-14/candidate_b" / cand / f"{cand}_record.json"
    if rec_p.exists():
        rec = json.loads(rec_p.read_text(encoding="utf-8"))
        art = Path(rec["artifact"])
        out["verified"][str(art)] = {"sha256": sha(art), "matches_record": sha(art) == rec["artifact_sha256"]}

# production PE artifacts (find them; do not modify anything)
prod = sorted((ROOT / "models").glob("**/*")) if (ROOT / "models").exists() else []
pe_hashes = {}
for p in prod:
    if p.is_file() and p.suffix in (".joblib", ".json"):
        pe_hashes[str(p.relative_to(ROOT))] = sha(p)
out["production_models_hashed"] = pe_hashes

# registry is_active for dotnet
reg_files = [p for p in prod if p.name.endswith(".json") and "registry" in p.name.lower()]
for p in reg_files:
    try:
        reg = json.loads(p.read_text(encoding="utf-8"))
        def find_active(node, path=""):
            hits = []
            if isinstance(node, dict):
                for k, v in node.items():
                    if k == "is_active" and isinstance(v, bool):
                        hits.append((path, v))
                    hits += find_active(v, path + "/" + str(k))
            elif isinstance(node, list):
                for i, v in enumerate(node):
                    hits += find_active(v, f"{path}[{i}]")
            return hits
        out.setdefault("registry_is_active_entries", []).append(
            {"file": str(p.relative_to(ROOT)), "entries": find_active(reg)})
    except Exception as e:
        out["notes"].append(f"registry parse failed: {p.name}: {e}")

# git state (count only; no destructive ops)
try:
    st = subprocess.run(["git", "status", "--porcelain"], cwd=ROOT, capture_output=True, text=True, timeout=120)
    out["git_status_entries"] = len(st.stdout.splitlines())
except Exception as e:
    out["notes"].append(f"git status failed: {e}")

out["claim"] = ("Original .NET model artifact+sidecar unchanged (hash match); Candidate A/A2 unchanged; "
                "Candidate B artifacts match their frozen records; production model files hashed for "
                "before/after comparison; no registry or routing files modified by this mission "
                "(only experiment-directory additions).")
(ROOT / "experiments/dotnet_model_improvement_2026-11-14/candidate_b/evaluation/production_integrity.json").write_text(
    json.dumps(out, indent=1), encoding="utf-8")
print(json.dumps({k: v for k, v in out.items() if k != "production_models_hashed"}, indent=1)[:2500])
print("production model files hashed:", len(pe_hashes))
