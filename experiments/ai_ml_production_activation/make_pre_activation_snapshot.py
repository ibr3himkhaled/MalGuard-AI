"""Comprehensive pre-activation snapshot for the AI/ML production activation mission.

Backs up every production sidecar + artifact hashes, the dedicated APK/SCRIPT
serving artifacts, and the git state, out-of-tree.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path

ROOT = Path(r"D:\MalGuard")
MODELS = ROOT / "models"
EXPERIMENTS = ROOT / "experiments"
BACKUP = Path(r"D:\MalGuard-ResearchData\ai_ml_activation_backup")
ACTDIR = EXPERIMENTS / "ai_ml_production_activation"

BACKUP.mkdir(parents=True, exist_ok=True)
ACTDIR.mkdir(parents=True, exist_ok=True)


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


# 1. Production registry: every sidecar + artifact hash, copied to backup
models = []
for meta_path in sorted(MODELS.glob("*.json")):
    artifact = meta_path.with_suffix(".joblib")
    meta = json.loads(meta_path.read_text(encoding="utf-8-sig"))
    entry = {
        "sidecar": meta_path.name,
        "name": meta.get("name"),
        "version": meta.get("version"),
        "target_analyzer": meta.get("target_analyzer"),
        "supported_pe_subtypes": meta.get("supported_pe_subtypes"),
        "model_type": meta.get("model_type"),
        "is_active": meta.get("is_active"),
        "threshold": meta.get("threshold"),
        "n_features": len(meta.get("feature_names", [])),
        "sidecar_sha256": sha(meta_path),
        "artifact_present": artifact.exists(),
        "artifact_sha256": sha(artifact) if artifact.exists() else None,
    }
    models.append(entry)
    shutil.copy2(meta_path, BACKUP / f"sidecar_{meta_path.name}")

for artifact in sorted(MODELS.glob("*.joblib")):
    (BACKUP / f"artifact_hash_{artifact.name}.sha256").write_text(sha(artifact) + "  " + artifact.name)

# 2. Dedicated serving artifacts (APK + SCRIPT) — copy sidecars, hash artifacts
dedicated = {}
for label, art_path, side_path in [
    ("apk_v030_active", EXPERIMENTS / "apk_candidate_v0.3.0.joblib", EXPERIMENTS / "apk_candidate_v0.3.0.json"),
    ("apk_v030_preserved", EXPERIMENTS / "apk_candidate" / "v030" / "apk_candidate_v0.3.0.joblib",
     EXPERIMENTS / "apk_candidate" / "v030" / "apk_candidate_v0.3.0.json"),
    ("script_v010", EXPERIMENTS / "exp-009-script-model" / "exp-009-script-model.joblib",
     EXPERIMENTS / "exp-009-script-model" / "script_candidate.sidecar.json"),
]:
    if art_path.exists():
        entry = {
            "artifact": str(art_path),
            "artifact_sha256": sha(art_path),
            "sidecar": str(side_path),
            "sidecar_sha256": sha(side_path) if side_path.exists() else None,
            "sidecar_present": side_path.exists(),
        }
        dedicated[label] = entry
        if side_path.exists():
            shutil.copy2(side_path, BACKUP / f"dedicated_{label}_sidecar.json")

# 3. Git state
git_head = subprocess.run(["git", "-C", str(ROOT), "log", "-1", "--format=%H %s"],
                          capture_output=True, text=True).stdout.strip()
git_status = subprocess.run(["git", "-C", str(ROOT), "status", "--porcelain"],
                            capture_output=True, text=True).stdout
(BACKUP / "git_status_pre_activation.txt").write_text(git_status, encoding="utf-8")
(BACKUP / "git_head_pre_activation.txt").write_text(git_head, encoding="utf-8")

# 4. Baseline dotnet + activation evidence dirs (referenced, hashed)
baseline_art = EXPERIMENTS / "dotnet_candidate_v0.1.0.joblib"
baseline = None
if baseline_art.exists():
    baseline = {
        "artifact_sha256": sha(baseline_art),
        "sidecar_sha256": sha(EXPERIMENTS / "dotnet_candidate_v0.1.0.json"),
    }

gen_file = MODELS / "model_refresh.gen"
snapshot = {
    "created_utc": "2026-11-15",
    "mission": "Complete AI/ML model promotion to active production (inventory + eligible promotions)",
    "backup_directory": str(BACKUP),
    "production_models": models,
    "dedicated_serving_artifacts": dedicated,
    "baseline_dotnet_candidate": baseline,
    "git_head": git_head,
    "git_status_entries": len(git_status.splitlines()),
    "model_refresh_generation": gen_file.read_text().strip() if gen_file.exists() else None,
}
out = ACTDIR / "pre_activation_snapshot.json"
out.write_text(json.dumps(snapshot, indent=2, ensure_ascii=False), encoding="utf-8")
(BACKUP / "pre_activation_snapshot.json").write_text(json.dumps(snapshot, indent=2), encoding="utf-8")
print("snapshot:", out)
print("production models:", len(models), "| active:", sum(1 for m in models if m["is_active"]))
print("dedicated artifacts hashed:", list(dedicated))
print("baseline dotnet:", baseline)
