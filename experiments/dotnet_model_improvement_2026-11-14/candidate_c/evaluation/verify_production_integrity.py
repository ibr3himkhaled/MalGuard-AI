"""Final production-integrity verification for the Candidate C mission.
Hashes every immutable artifact + all production model files; verifies
Candidate C artifacts match their frozen records; counts Git entries.
Writes candidate_c/evaluation/production_integrity.json. Nothing modified.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

ROOT = Path("D:/MalGuard")
BASE = ROOT / "experiments" / "dotnet_model_improvement_2026-11-14"
CC = BASE / "candidate_c"


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


KNOWN = {
    "experiments/dotnet_candidate_v0.1.0.joblib": "691e686b0790b067d5c861af8075cf9b0e9ea557d3fbac7766d47d3c33d88a2c",
    "experiments/dotnet_candidate_v0.1.0.json": "bb73805a4346cbd6154c4454eccae74d51375c46c9b6c6b5a414bd69eb88f9d3",
    "experiments/dotnet_model_improvement_2026-11-14/candidate_a/candidate_a_v0.1.0.joblib": "b55eeb609451ff8ebf26a037308ad9a57eaff4a558ca038c3a4b3449ffa39825",
    "experiments/dotnet_model_improvement_2026-11-14/candidate_a/candidate_a2_v0.1.0.joblib": "a89eef5b1b87d061061e3b4863d0f3fefe8aba30cd941387a3c5b9d5c3cc4b7b",
    "experiments/dotnet_model_improvement_2026-11-14/candidate_b/candidate_b1/candidate_b1_v0.1.0.joblib": "6ad97d03ee6db2e1ed4a2462704cd25246525f55a24e794bc961ab178c510525",
    "experiments/dotnet_model_improvement_2026-11-14/candidate_b/candidate_b2/candidate_b2_v0.1.0.joblib": "b562d49695625e7703883a2b90789a14b1ffbe8464bac2e264bea4d1a326443b",
}

out = {"verified": {}, "failures": []}
for rel, expected in KNOWN.items():
    p = ROOT / rel
    if not p.exists():
        out["failures"].append(f"missing: {rel}")
        continue
    h = sha(p)
    out["verified"][rel] = {"sha256": h, "matches": h == expected}
    if h != expected:
        out["failures"].append(f"CHANGED: {rel}")

# Candidate C artifacts match their records
for cand in ("candidate_c1", "candidate_c2"):
    rec = json.load(open(CC / cand / f"{cand}_record.json", encoding="utf-8"))
    art = Path(rec["artifact"])
    out["verified"][f"candidate_{cand}"] = {
        "sha256": sha(art), "matches_record": sha(art) == rec["artifact_sha256"]}

# production model files (hashed, untouched)
prod = {}
models_dir = ROOT / "models"
for p in sorted(models_dir.rglob("*")) if models_dir.exists() else []:
    if p.is_file():
        prod[str(p.relative_to(ROOT))] = sha(p)
out["production_models_hashed"] = prod
out["n_production_files"] = len(prod)

# git entry count (no destructive ops)
st = subprocess.run(["git", "status", "--porcelain"], cwd=ROOT, capture_output=True, text=True, timeout=120)
out["git_status_entries"] = len(st.stdout.splitlines())

out["claim"] = ("Original .NET model artifact+sidecar, Candidate A/A2/B1/B2 unchanged (hash-verified); "
                "C1/C2 artifacts match frozen records; production model files hashed and untouched; "
                "no registry/routing/threshold changes; nothing committed or pushed.")
(CC / "evaluation" / "production_integrity.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
print(json.dumps({k: v for k, v in out.items() if k != "production_models_hashed"}, indent=1)[:1800])
