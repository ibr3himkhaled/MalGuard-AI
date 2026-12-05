"""Pre-activation review: artifact integrity + registry/routing state.

Verifies every immutable hash, records registry activation states and routing
configuration, loads Candidate C2 without modifying anything, and inspects the
model's feature contract. Writes artifact_integrity.json.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path("D:/MalGuard")
sys.path.insert(0, str(ROOT))
BASE = ROOT / "experiments" / "dotnet_model_improvement_2026-11-14"
CC = BASE / "candidate_c"
OUT = BASE / "candidate_c_pre_activation_review"
OUT.mkdir(exist_ok=True)


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


KNOWN = {
    "experiments/dotnet_candidate_v0.1.0.joblib": "691e686b0790b067d5c861af8075cf9b0e9ea557d3fbac7766d47d3c33d88a2c",
    "experiments/dotnet_candidate_v0.1.0.json": "bb73805a4346cbd6154c4454eccae74d51375c46c9b6c6b5a414bd69eb88f9d3",
    f"experiments/{BASE.name}/candidate_a/candidate_a_v0.1.0.joblib": "b55eeb609451ff8ebf26a037308ad9a57eaff4a558ca038c3a4b3449ffa39825",
    f"experiments/{BASE.name}/candidate_a/candidate_a2_v0.1.0.joblib": "a89eef5b1b87d061061e3b4863d0f3fefe8aba30cd941387a3c5b9d5c3cc4b7b",
    f"experiments/{BASE.name}/candidate_b/candidate_b1/candidate_b1_v0.1.0.joblib": "6ad97d03ee6db2e1ed4a2462704cd25246525f55a24e794bc961ab178c510525",
    f"experiments/{BASE.name}/candidate_b/candidate_b2/candidate_b2_v0.1.0.joblib": "b562d49695625e7703883a2b90789a14b1ffbe8464bac2e264bea4d1a326443b",
    f"experiments/{BASE.name}/candidate_c/candidate_c1/candidate_c1_v0.1.0.joblib": "5fdace77e7b59e9e5e3670f979ac4bf711fa692e429485be10f4ac5434e44b5e",
    f"experiments/{BASE.name}/candidate_c/candidate_c2/candidate_c2_v0.1.0.joblib": "6c1f6f39b9a4888a615ae78516c48189e952634a7e13753702c0549a1c5f7293",
}

out: dict = {"verified": {}, "failures": []}
for rel, expected in KNOWN.items():
    p = ROOT / rel
    h = sha(p) if p.exists() else None
    ok = h == expected
    out["verified"][rel] = {"sha256": h, "matches": ok}
    if not ok:
        out["failures"].append(rel)

# C2 record consistency
rec = json.load(open(CC / "candidate_c2" / "candidate_c2_record.json", encoding="utf-8"))
c2_job = CC / "candidate_c2" / "candidate_c2_v0.1.0.joblib"
out["candidate_c2_record"] = {
    "artifact_sha256_recorded": rec["artifact_sha256"],
    "artifact_sha256_on_disk": sha(c2_job),
    "matches": sha(c2_job) == rec["artifact_sha256"],
    "n_features_recorded": rec["n_features"],
    "schema_name": rec["schema_name"],
    "schema_id": rec["schema_id"],
    "threshold_recorded": rec["threshold"],
    "seed": rec["seed"],
    "winner_config": rec["winner_config"],
    "status_field": rec.get("status"),
}

# registry + routing state (read-only)
from config.settings import settings  # noqa: E402
from malguard.ml.discovery import discover  # noqa: E402

prod_dir = Path(settings.model_path).resolve()
exp_dir = prod_dir.parent / "experiments"
prod = discover([prod_dir], verify_digests=True)
exp = discover([exp_dir], verify_digests=False)

out["registry_state"] = {
    "production_dir": str(prod_dir),
    "production_models": [
        {"label": m.label, "is_active": m.sidecar.get("is_active"),
         "target_analyzer": m.sidecar.get("target_analyzer"),
         "subtypes": m.sidecar.get("supported_pe_subtypes")}
        for m in prod.models
    ],
    "production_discovery_failures": [
        {"path": str(p), "reason": r} for p, r, _ in prod.rejected
    ],
    "experimental_dir": str(exp_dir),
    "experimental_models_accepted": [
        {"label": m.label, "is_active": m.sidecar.get("is_active")} for m in exp.models
    ],
    "dotnet_in_production_dir": any(m.sidecar.get("target_analyzer", "").lower() in ("pe", "dotnet") and "dotnet" in m.label for m in prod.models),
}

# Is Candidate C2 visible to routing? It has no _v<ver>.json sidecar and lives in
# a subdirectory of experiments/, which discovery does not scan (top-level glob).
c2_sidecar = c2_job.with_suffix(".json")
out["candidate_c2_routing_visibility"] = {
    "sidecar_exists": c2_sidecar.exists(),
    "record_file_is_sidecar_name": c2_sidecar.with_name("candidate_c2_record.json").name,
    "lives_under": str(c2_job.parent),
    "note": ("candidate_c2_record.json does not match the <name>_v<version>.json sidecar "
             "pattern, and discovery() globs only the top level of experiments/. "
             "Candidate C2 is therefore invisible to _scan_pe_models/routing_candidates."),
}

# sidecar of the original baseline
side = json.load(open(ROOT / "experiments/dotnet_candidate_v0.1.0.json", encoding="utf-8"))
out["baseline_sidecar_state"] = {
    "is_active": side.get("is_active"),
    "version": side.get("version"),
    "threshold": side.get("provenance", {}).get("threshold"),
    "n_features": side.get("n_features") or side.get("provenance", {}).get("n_features"),
}

# model load inspection
import joblib  # noqa: E402
import numpy as np  # noqa: E402

model = joblib.load(c2_job)
inner = getattr(model, "model", model)
fn = list(getattr(inner, "feature_name_", []))
out["model_inspection"] = {
    "wrapper_type": type(model).__name__,
    "inner_type": type(inner).__name__,
    "n_features": getattr(inner, "n_features_", None),
    "n_feature_names": len(fn),
    "feature_names_are_generic": fn[:3] == ["Column_0", "Column_1", "Column_2"],
    "classes_": [int(c) for c in getattr(model, "classes_", getattr(inner, "classes_", []))],
    "predict_proba_available": hasattr(model, "predict_proba"),
}

# production file count hash inventory (unchanged from mission C)
prod_files = {str(p.relative_to(ROOT)): sha(p) for p in sorted(prod_dir.rglob("*")) if p.is_file()}
out["production_files_hashed_n"] = len(prod_files)

# previous mission integrity record cross-check
prev = json.load(open(CC / "evaluation" / "production_integrity.json", encoding="utf-8"))
out["crosscheck_mission_c_integrity"] = {
    "n_production_files_then": prev.get("n_production_files"),
    "n_production_files_now": len(prod_files),
    "failures": out["failures"],
}
(OUT / "artifact_integrity.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
brief = {k: out[k] for k in ("failures", "candidate_c2_record", "candidate_c2_routing_visibility", "baseline_sidecar_state", "model_inspection")}
brief["registry_labels"] = [m["label"] + (" ACTIVE" if m["is_active"] else "") for m in out["registry_state"]["production_models"]]
print(json.dumps(brief, indent=1)[:2600])
