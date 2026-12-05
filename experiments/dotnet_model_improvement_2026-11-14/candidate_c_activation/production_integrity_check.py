"""Post-activation production integrity: every production model vs snapshot."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

MODELS = Path(r"D:\MalGuard\models")
EV = Path(r"D:\MalGuard\experiments\dotnet_model_improvement_2026-11-14\candidate_c_activation")
snapshot = json.loads((EV / "pre_activation_snapshot.json").read_text(encoding="utf-8"))

pre = {m["sidecar"]: m for m in snapshot["production_models"]}
rows = []
changed = []
for meta_path in sorted(MODELS.glob("*.json")):
    artifact = meta_path.with_suffix(".joblib")
    meta = json.loads(meta_path.read_text(encoding="utf-8-sig"))
    entry = {
        "sidecar": meta_path.name,
        "name": meta.get("name"),
        "version": meta.get("version"),
        "is_active": meta.get("is_active"),
        "sidecar_sha256": hashlib.sha256(meta_path.read_bytes()).hexdigest(),
        "artifact_sha256": hashlib.sha256(artifact.read_bytes()).hexdigest() if artifact.exists() else None,
    }
    before = pre.get(meta_path.name)
    if before is None:
        entry["status"] = "new (candidate_c2 registration, authorized)"
        changed.append(meta_path.name)
    else:
        entry["status"] = "unchanged"
        if before["artifact_sha256"] != entry["artifact_sha256"]:
            entry["status"] = "ARTIFACT CHANGED (unauthorized)"
        elif before["sidecar_sha256"] != entry["sidecar_sha256"]:
            # sidecar may only differ by the authorized is_active flip
            diff_keys = []
            before_sidecar = json.loads(
                (Path(r"D:\MalGuard-ResearchData\dotnet_c2_activation_backup") / f"sidecar_backup_{meta_path.name}")
                .read_text(encoding="utf-8-sig")
            )
            for k in set(before_sidecar) | set(meta):
                if before_sidecar.get(k) != meta.get(k):
                    diff_keys.append(k)
            if diff_keys == ["is_active"] or diff_keys == []:
                entry["status"] = "sidecar: is_active flip only (authorized mechanism)"
                entry["sidecar_diff_keys"] = diff_keys
            else:
                entry["status"] = f"SIDECAR CHANGED (unauthorized): {diff_keys}"
                entry["sidecar_diff_keys"] = diff_keys
        if entry["status"] != "unchanged":
            changed.append(meta_path.name)
    rows.append(entry)

# Baseline dotnet model (experiments) unchanged
base_art = Path(r"D:\MalGuard\experiments\dotnet_candidate_v0.1.0.joblib")
base_meta = Path(r"D:\MalGuard\experiments\dotnet_candidate_v0.1.0.json")
base_now = {
    "artifact_sha256": hashlib.sha256(base_art.read_bytes()).hexdigest(),
    "sidecar_sha256": hashlib.sha256(base_meta.read_bytes()).hexdigest(),
    "is_active": json.loads(base_meta.read_text(encoding="utf-8-sig")).get("is_active"),
}
baseline_unchanged = (
    base_now["artifact_sha256"] == snapshot["baseline_dotnet"]["artifact_sha256"]
    and base_now["sidecar_sha256"] == snapshot["baseline_dotnet"]["sidecar_sha256"]
    and base_now["is_active"] is False
)

# Experimental C2 source artifact unchanged
c2_src = Path(r"D:\MalGuard\experiments\dotnet_model_improvement_2026-11-14\candidate_c\candidate_c2\candidate_c2_v0.1.0.joblib")
c2_src_sha = hashlib.sha256(c2_src.read_bytes()).hexdigest()

unauthorized = [r for r in rows if r["status"].startswith(("ARTIFACT CHANGED", "SIDECAR CHANGED"))]

out = {
    "production_models": rows,
    "new_entries": changed,
    "unauthorized_changes": unauthorized,
    "baseline_dotnet_unchanged": baseline_unchanged,
    "baseline_dotnet_now": base_now,
    "experimental_c2_source_artifact_sha256": c2_src_sha,
    "experimental_c2_source_unchanged": c2_src_sha == "6c1f6f39b9a4888a615ae78516c48189e952634a7e13753702c0549a1c5f7293",
    "pass": not unauthorized and baseline_unchanged and c2_src_sha == "6c1f6f39b9a4888a615ae78516c48189e952634a7e13753702c0549a1c5f7293",
}
(EV / "production_integrity.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
for r in rows:
    print(r["status"], "|", r["sidecar"])
print("baseline unchanged:", baseline_unchanged)
print("c2 source unchanged:", out["experimental_c2_source_unchanged"])
print("INTEGRITY:", "PASS" if out["pass"] else "FAIL")
