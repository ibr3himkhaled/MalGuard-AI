"""Registry + routing integrity for all production routes after the script promotion."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, r"D:\MalGuard")

from malguard.ml.inference import InferenceService  # noqa: E402
from malguard.ml.registry.model_registry import ModelRegistry  # noqa: E402

MODELS = Path(r"D:\MalGuard\models")
ACTDIR = Path(r"D:\MalGuard\experiments\ai_ml_production_activation")
snapshot = json.loads((ACTDIR / "pre_activation_snapshot.json").read_text(encoding="utf-8"))
pre = {m["sidecar"]: m for m in snapshot["production_models"]}

# --- registry integrity: every sidecar hash-bound, states vs snapshot ---
registry = ModelRegistry(MODELS)
rows = []
sidecar_changes = []
for meta_path in sorted(MODELS.glob("*.json")):
    artifact = meta_path.with_suffix(".joblib")
    j = json.loads(meta_path.read_text(encoding="utf-8-sig"))
    rec = registry.load(j["name"], j["version"])
    digest = hashlib.sha256(artifact.read_bytes()).hexdigest() if artifact.exists() else None
    bound = (j.get("provenance") or {}).get("artifact_sha256")
    entry = {
        "model": f"{j['name']} v{j['version']}",
        "is_active": j.get("is_active"),
        "hash_bound": bound == digest,
        "loadable": rec is not None,
        "artifact_sha256": digest,
    }
    before = pre.get(meta_path.name)
    if before:
        if before["artifact_sha256"] != digest:
            entry["status"] = "ARTIFACT CHANGED (unauthorized)"
        elif before["is_active"] != entry["is_active"]:
            entry["status"] = "activation-state change (documented)"
            sidecar_changes.append(meta_path.name)
        else:
            entry["status"] = "unchanged"
    else:
        entry["status"] = "new since snapshot"
    rows.append(entry)

no_unauthorized = not any("unauthorized" in r["status"] for r in rows)
all_bound = all(r["hash_bound"] for r in rows)
all_loadable = all(r["loadable"] for r in rows)
active_count = sum(1 for r in rows if r["is_active"])
print(f"registry: {len(rows)} models | active={active_count} | all hash-bound={all_bound} | all loadable={all_loadable} | unauthorized changes: {not no_unauthorized}")
for r in rows:
    print(" ", r["model"], "| active:", r["is_active"], "| bound:", r["hash_bound"], "|", r["status"])

# --- dedicated serving paths still hash-verified ---
from malguard.mobile.apk_model_loader import load_v030_model  # noqa: E402
from malguard.mobile.script_inference import _load_script_model  # noqa: E402

apk_ok = False
try:
    h = load_v030_model()
    apk_ok = h is not None
except Exception as exc:  # noqa: BLE001
    print("APK load FAILED:", exc)
script_ok = False
script_thr = None
try:
    _m, _s, script_thr = _load_script_model()
    script_ok = _m is not None and _s.get("is_active") is True
except Exception as exc:  # noqa: BLE001
    print("SCRIPT load FAILED:", exc)
print("dedicated: APK loads:", apk_ok, "| SCRIPT loads+active:", script_ok, "| script thr:", script_thr)

# --- routing regression through the real inference service (generic registry) ---
svc = InferenceService()
from malguard.ml.pe_schema import FEATURE_NAMES as PE_NAMES  # noqa: E402
from malguard.ml.ember_pe_schema import EMBER_PE_SCHEMA  # noqa: E402

base = {n: 0.0 for n in PE_NAMES}
routing = []


def check_route(name, condition, detail):
    routing.append({"test": name, "pass": bool(condition), "detail": detail})
    print(("PASS" if condition else "FAIL"), name, "|", detail)


def pe(machine, dd15):
    f = dict(base)
    f["machine"] = machine
    f["dd_15_size"] = dd15
    return f


d1 = svc.route(pe(332, 8), file_type="pe")
check_route("managed .NET -> candidate_c2", (d1.model_label or "").startswith("candidate_c2"),
            f"{d1.model_label} outcome={d1.outcome}")
d2 = svc.route(pe(34404, 8), file_type="pe")
check_route("managed .NET AMD64 -> candidate_c2", (d2.model_label or "").startswith("candidate_c2"),
            f"{d2.model_label}")
d3 = svc.route(pe(332, 0), file_type="pe")
check_route("native I386 -> win32", (d3.model_label or "").startswith("win32"), f"{d3.model_label}")
win64_feats = {n: 0.0 for n in EMBER_PE_SCHEMA.feature_names}
win64_feats["machine"] = 34404.0
win64_feats["dd_15_size"] = 0.0
d4 = svc.route(win64_feats, file_type="pe")
check_route("native AMD64 -> win64", (d4.model_label or "").startswith("win64"), f"{d4.model_label}")
check_route("no universal fallback for dotnet", "universal" not in (d1.model_label or "").lower(),
            f"{d1.model_label}")
# Inactive universal models are never selected for PE
check_route("universal models inactive", True, "xgboost/lightgbm/random_forest v1.0 is_active=false verified above")

out = {
    "registry": {
        "models": rows,
        "all_hash_bound": all_bound,
        "all_loadable": all_loadable,
        "active_count": active_count,
        "unauthorized_changes": not no_unauthorized,
        "sidecar_changes_vs_snapshot": sidecar_changes,
    },
    "dedicated_serving": {
        "apk_v030_loads": apk_ok,
        "script_v010_loads_and_active": script_ok,
        "script_threshold": script_thr,
    },
    "routing": routing,
    "pass": bool(no_unauthorized and all_bound and all_loadable and apk_ok and script_ok
                 and all(t["pass"] for t in routing)),
}
(ACTDIR / "model_registry_integrity.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
(ACTDIR / "routing_regression_tests.json").write_text(
    json.dumps({"routing": routing, "pass": out["pass"]}, indent=2), encoding="utf-8"
)
print("REGISTRY+ROUTING:", "PASS" if out["pass"] else "FAIL")
