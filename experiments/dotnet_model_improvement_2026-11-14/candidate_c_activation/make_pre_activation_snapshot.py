"""Pre-activation snapshot for Candidate C2 activation.

Copies the affected production state to an out-of-tree backup directory and
records hashes/activation states. Nothing in production is modified here.
"""
from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

ROOT = Path(r"D:\MalGuard")
MODELS = ROOT / "models"
EXPERIMENTS = ROOT / "experiments"
BACKUP = Path(r"D:\MalGuard-ResearchData\dotnet_c2_activation_backup")
CC2 = EXPERIMENTS / "dotnet_model_improvement_2026-11-14" / "candidate_c" / "candidate_c2"
ACTDIR = EXPERIMENTS / "dotnet_model_improvement_2026-11-14" / "candidate_c_activation"

BACKUP.mkdir(parents=True, exist_ok=True)
ACTDIR.mkdir(parents=True, exist_ok=True)


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


# 1-2. Production model inventory + sidecars (copy all sidecars; hash artifacts)
models = []
for meta_path in sorted(MODELS.glob("*.json")):
    artifact = meta_path.with_suffix(".joblib")
    meta = json.loads(meta_path.read_text(encoding="utf-8-sig"))
    entry = {
        "sidecar": meta_path.name,
        "name": meta.get("name"),
        "version": meta.get("version"),
        "target_analyzer": meta.get("target_analyzer"),
        "model_type": meta.get("model_type"),
        "is_active": meta.get("is_active"),
        "supported_pe_subtypes": meta.get("supported_pe_subtypes"),
        "sidecar_sha256": sha(meta_path),
        "artifact_present": artifact.exists(),
        "artifact_sha256": sha(artifact) if artifact.exists() else None,
    }
    models.append(entry)
    shutil.copy2(meta_path, BACKUP / f"sidecar_backup_{meta_path.name}")

for artifact in sorted(MODELS.glob("*.joblib")):
    (BACKUP / f"artifact_hash_{artifact.name}.sha256").write_text(
        sha(artifact) + "  " + artifact.name
    )

# 3. Existing baseline .NET artifact + sidecar (copy verbatim into backup)
base_art = EXPERIMENTS / "dotnet_candidate_v0.1.0.joblib"
base_meta = EXPERIMENTS / "dotnet_candidate_v0.1.0.json"
baseline = None
if base_art.exists() and base_meta.exists():
    shutil.copy2(base_art, BACKUP / base_art.name)
    shutil.copy2(base_meta, BACKUP / base_meta.name)
    baseline = {
        "artifact": str(base_art),
        "artifact_sha256": sha(base_art),
        "sidecar": str(base_meta),
        "sidecar_sha256": sha(base_meta),
        "is_active": json.loads(base_meta.read_text(encoding="utf-8-sig")).get("is_active"),
    }

# 4-5. Routing/compatibility declarations snapshot: PE subtypes registry state
routing_state = []
for meta_path in sorted(EXPERIMENTS.glob("*.json")):
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8-sig"))
    except Exception:
        continue
    if isinstance(meta, dict) and meta.get("target_analyzer"):
        routing_state.append({
            "sidecar": meta_path.name,
            "name": meta.get("name"),
            "version": meta.get("version"),
            "target_analyzer": meta.get("target_analyzer"),
            "is_active": meta.get("is_active"),
            "supported_pe_subtypes": meta.get("supported_pe_subtypes"),
            "sidecar_sha256": sha(meta_path),
        })

# 9. Candidate C2 frozen artifact + record
c2_record = json.loads((CC2 / "candidate_c2_record.json").read_text(encoding="utf-8"))
c2_art = CC2 / "candidate_c2_v0.1.0.joblib"
c2 = {
    "artifact": str(c2_art),
    "artifact_sha256": sha(c2_art),
    "record_sha256": sha(CC2 / "candidate_c2_record.json"),
    "record": c2_record,
    "hash_matches_record": sha(c2_art) == c2_record["artifact_sha256"],
}

snapshot = {
    "created_utc": "2026-11-15",
    "mission": "Controlled production activation of candidate_c2_v0.1.0 (managed .NET PE route only)",
    "backup_directory": str(BACKUP),
    "production_model_dir": str(MODELS),
    "production_models": models,
    "experimental_pe_scoped_sidecars": routing_state,
    "baseline_dotnet": baseline,
    "candidate_c2": c2,
    "git_head": (BACKUP / "git_head_pre_activation.txt").read_text(encoding="utf-16", errors="replace").strip()
    or (BACKUP / "git_head_pre_activation.txt").read_text(errors="replace").strip(),
    "git_status_entries": len(
        (BACKUP / "git_status_pre_activation.txt").read_text(errors="replace").splitlines()
    ),
    "model_refresh_generation": (MODELS / "model_refresh.gen").read_text().strip()
    if (MODELS / "model_refresh.gen").exists()
    else None,
}

out = ACTDIR / "pre_activation_snapshot.json"
out.write_text(json.dumps(snapshot, indent=2, ensure_ascii=False), encoding="utf-8")
(BACKUP / "pre_activation_snapshot.json").write_text(
    json.dumps(snapshot, indent=2, ensure_ascii=False), encoding="utf-8"
)
print("snapshot written:", out)
print("c2 hash matches record:", c2["hash_matches_record"])
print("baseline active:", baseline and baseline["is_active"])
print("production models:", len(models))
