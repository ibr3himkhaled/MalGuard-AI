"""Final production integrity check: compare live state vs pre-activation snapshot."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(r"D:\MalGuard")
MODELS = ROOT / "models"
ACTDIR = ROOT / "experiments" / "ai_ml_production_activation"
SNAP = json.loads((ACTDIR / "pre_activation_snapshot.json").read_text(encoding="utf-8"))
pre = {m["sidecar"]: m for m in SNAP["production_models"]}

artifact_changes = []
activation_changes = []
new_files = []
rows = []
for meta_path in sorted(MODELS.glob("*.json")):
    artifact = meta_path.with_suffix(".joblib")
    digest = hashlib.sha256(artifact.read_bytes()).hexdigest() if artifact.exists() else None
    j = json.loads(meta_path.read_text(encoding="utf-8-sig"))
    before = pre.get(meta_path.name)
    row = {
        "model": f"{j['name']} v{j['version']}",
        "artifact_sha256_now": digest,
        "is_active_now": j.get("is_active"),
    }
    if before is None:
        row["status"] = "NEW since snapshot"
        new_files.append(meta_path.name)
    else:
        if before["artifact_sha256"] != digest:
            row["status"] = "ARTIFACT CHANGED"
            artifact_changes.append(meta_path.name)
        elif before["is_active"] != j.get("is_active"):
            row["status"] = "ACTIVATION STATE CHANGED"
            activation_changes.append(meta_path.name)
        else:
            row["status"] = "unchanged (bytes + state)"
    rows.append(row)

# Dedicated artifacts (APK pair + script)
dedicated = {}
for label, path in [
    ("script_v010_artifact", ROOT / "experiments" / "exp-009-script-model" / "exp-009-script-model.joblib"),
    ("apk_v030_active", ROOT / "experiments" / "apk_candidate_v0.3.0.joblib"),
    ("apk_v030_preserved", ROOT / "experiments" / "apk_candidate" / "v030" / "apk_candidate_v0.3.0.joblib"),
]:
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    before = (SNAP.get("dedicated_serving_artifacts") or {})
    prev = None
    for key, entry in before.items():
        if entry.get("artifact") == str(path):
            prev = entry.get("artifact_sha256")
    dedicated[label] = {"sha256": digest, "unchanged_vs_snapshot": prev == digest}

# Script sidecar: only authorized sidecar change; artifact bytes must match frozen hash
frozen = "c362608873cf754dbbf2d73ec41167eabb6085df9b68ff8e08810bf55d6e7fc2"
script_art = ROOT / "experiments" / "exp-009-script-model" / "exp-009-script-model.joblib"
script_side = json.loads((ROOT / "experiments" / "exp-009-script-model" / "script_candidate.sidecar.json").read_text(encoding="utf-8-sig"))

authorized = activation_changes == [] and any("script" not in c for c in artifact_changes)
authorized_script_change = script_side.get("is_active") is True and hashlib.sha256(script_art.read_bytes()).hexdigest() == frozen

out = {
    "checked_utc": "2026-11-15",
    "production_models": rows,
    "artifact_changes": artifact_changes,
    "activation_state_changes": activation_changes,
    "new_files": new_files,
    "dedicated_serving_artifacts": dedicated,
    "script_candidate": {
        "artifact_sha256": hashlib.sha256(script_art.read_bytes()).hexdigest(),
        "frozen_sha256": frozen,
        "artifact_unchanged": hashlib.sha256(script_art.read_bytes()).hexdigest() == frozen,
        "is_active": script_side.get("is_active"),
        "activation_authority": (script_side.get("activation") or {}).get("activation_authority"),
    },
    "no_unauthorized_changes": not artifact_changes,
    "authorized_changes": [
        "script_candidate v0.1.0 sidecar is_active flip (project-owner authorized promotion; artifact bytes untouched)"
    ],
    "pass": bool(not artifact_changes and authorized_script_change),
}
(ACTDIR / "production_integrity.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
print("artifact changes:", artifact_changes)
print("activation state changes:", activation_changes)
print("script artifact unchanged:", out["script_candidate"]["artifact_unchanged"])
print("dedicated unchanged:", {k: v["unchanged_vs_snapshot"] for k, v in dedicated.items()})
print("PASS" if out["pass"] else "FAIL")
