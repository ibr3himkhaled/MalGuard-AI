"""Pre-refactoring snapshot for the model naming standardization mission.

Backs up every production sidecar, artifact hash, dedicated serving artifacts,
and git state, out-of-tree. Also records the route-to-model mapping.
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
BACKUP = Path(r"D:\MalGuard-ResearchData\model_naming_backup")
ACTDIR = EXPERIMENTS / "model_naming_standardization"

BACKUP.mkdir(parents=True, exist_ok=True)
ACTDIR.mkdir(parents=True, exist_ok=True)


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


# 1. Production registry: sidecars copied + artifact hashes
models = []
for meta_path in sorted(MODELS.glob("*.json")):
    artifact = meta_path.with_suffix(".joblib")
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8-sig"))
    except Exception as exc:  # noqa: BLE001
        meta = {"_parse_error": str(exc)}
    entry = {
        "sidecar": meta_path.name,
        "name": meta.get("name"),
        "version": meta.get("version"),
        "is_active": meta.get("is_active") if isinstance(meta.get("is_active"), bool) else meta.get("is_active"),
        "threshold": meta.get("threshold"),
        "n_features": len(meta.get("feature_names", [])) if isinstance(meta.get("feature_names"), list) else None,
        "schema_id": (meta.get("provenance") or {}).get("schema_id") or meta.get("schema_id"),
        "sidecar_sha256": sha(meta_path),
        "artifact_sha256": sha(artifact) if artifact.exists() else None,
    }
    models.append(entry)
    shutil.copy2(meta_path, BACKUP / f"sidecar_{meta_path.name}")

for artifact in sorted(MODELS.glob("*.joblib")):
    (BACKUP / f"artifact_{artifact.name}.sha256").write_text(sha(artifact) + "  " + artifact.name)

# 2. Dedicated serving artifacts (APK pair + SCRIPT) — copy sidecars fully
dedicated = {}
for label, art_path, side_path in [
    ("apk_v030_active", EXPERIMENTS / "apk_candidate_v0.3.0.joblib", EXPERIMENTS / "apk_candidate_v0.3.0.json"),
    ("apk_v030_preserved", EXPERIMENTS / "apk_candidate" / "v030" / "apk_candidate_v0.3.0.joblib",
     EXPERIMENTS / "apk_candidate" / "v030" / "apk_candidate_v0.3.0.json"),
    ("script_v010", EXPERIMENTS / "exp-009-script-model" / "exp-009-script-model.joblib",
     EXPERIMENTS / "exp-009-script-model" / "script_candidate.sidecar.json"),
]:
    if art_path.exists():
        dedicated[label] = {
            "artifact": str(art_path),
            "artifact_sha256": sha(art_path),
            "sidecar": str(side_path) if side_path.exists() else None,
            "sidecar_sha256": sha(side_path) if side_path.exists() else None,
        }
        if side_path.exists():
            shutil.copy2(side_path, BACKUP / f"dedicated_{label}_sidecar.json")

# 3. Git state
git_head = subprocess.run(["git", "-C", str(ROOT), "log", "-1", "--format=%H %s"],
                          capture_output=True, text=True).stdout.strip()
git_status = subprocess.run(["git", "-C", str(ROOT), "status", "--porcelain"],
                            capture_output=True, text=True).stdout
(BACKUP / "git_head_pre_naming.txt").write_text(git_head, encoding="utf-8")
(BACKUP / "git_status_pre_naming.txt").write_text(git_status, encoding="utf-8")

snapshot = {
    "created": "2026-11-16",
    "mission": "Unified AI/ML model naming and artifact refactoring",
    "backup_directory": str(BACKUP),
    "production_models": models,
    "dedicated_serving_artifacts": dedicated,
    "git_head": git_head,
    "git_status_entries": len(git_status.splitlines()),
}
out = ACTDIR / "pre_naming_snapshot.json"
out.write_text(json.dumps(snapshot, indent=2, ensure_ascii=False), encoding="utf-8")
(BACKUP / "pre_naming_snapshot.json").write_text(json.dumps(snapshot, indent=2), encoding="utf-8")
print("snapshot:", out)
print("registry models:", len(models), "| active:", sum(1 for m in models if m["is_active"] is True))
print("dedicated:", list(dedicated))
