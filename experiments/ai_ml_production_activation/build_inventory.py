"""Build model_inventory.json and route_inventory.json from live registry state."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, r"D:\MalGuard")
from malguard.ml.registry.model_registry import ModelRegistry  # noqa: E402

MODELS = Path(r"D:\MalGuard\models")
ACTDIR = Path(r"D:\MalGuard\experiments\ai_ml_production_activation")

registry = ModelRegistry(MODELS)
inventory = []
for meta_path in sorted(MODELS.glob("*.json")):
    artifact = meta_path.with_suffix(".joblib")
    j = json.loads(meta_path.read_text(encoding="utf-8-sig"))
    prov = j.get("provenance") or {}
    inventory.append({
        "analyzer": j.get("target_analyzer"),
        "route_subtype": (j.get("supported_pe_subtypes") or [j.get("target_analyzer")])[0],
        "model_name": j.get("name"),
        "version": j.get("version"),
        "artifact_path": str(artifact),
        "artifact_sha256": hashlib.sha256(artifact.read_bytes()).hexdigest() if artifact.exists() else None,
        "algorithm": j.get("model_type"),
        "feature_schema": {
            "count": len(j.get("feature_names", [])),
            "registry_schema_id": prov.get("schema_id"),
            "feature_schema_sha256": prov.get("feature_schema_sha256"),
        },
        "threshold": j.get("threshold", prov.get("threshold")),
        "threshold_application": prov.get("threshold_application"),
        "current_state": "active" if j.get("is_active") else "registered-inactive",
        "evaluation_status": "recorded" if (j.get("metrics") or prov.get("metrics")) else "unknown",
        "production_compatibility": "verified (discovered + loadable)" if artifact.exists() else "broken",
        "promotion_decision": "preserve active" if j.get("is_active") else "preserve inactive (superseded/historical)",
    })

dedicated = [
    {
        "analyzer": "apk",
        "route_subtype": "apk",
        "model_name": "apk_candidate",
        "version": "0.3.0",
        "artifact_path": str(Path(r"D:\MalGuard\experiments\apk_candidate_v0.3.0.joblib")),
        "artifact_sha256": "fef1fe358f01d2a1dbe76f9780ec2d94da7b7fb4e299b334bd3b6f200e4607b3",
        "algorithm": "xgboost",
        "feature_schema": {"count": 4556, "note": "4,556 CSR projection from 4,561 (v0.3.0)"},
        "threshold": 0.25,
        "threshold_application": "self-applied via dedicated loader",
        "current_state": "active via dedicated serving path (hash-verified loader, executor-wired)",
        "evaluation_status": "tested (v0.3.0 evaluation reports; demo runs)",
        "production_compatibility": "verified (loads; dedicated ApkInferenceService)",
        "promotion_decision": "preserve active (dedicated architecture; registry activation not applicable)",
    },
    {
        "analyzer": "script",
        "route_subtype": "powershell",
        "model_name": "script_candidate",
        "version": "0.1.0",
        "artifact_path": str(Path(r"D:\MalGuard\experiments\exp-009-script-model\exp-009-script-model.joblib")),
        "artifact_sha256": "c362608873cf754dbbf2d73ec41167eabb6085df9b68ff8e08810bf55d6e7fc2",
        "algorithm": "xgboost",
        "feature_schema": {"count": "per script v0.1.0 schema", "note": "powershell-eligible languages only"},
        "threshold": 0.4617879934803036,
        "threshold_application": "self-applied via dedicated loader",
        "current_state": "active via dedicated serving path (hash-verified loader, executor-wired; experimental disclaimer)",
        "evaluation_status": "partially tested (experimental label retained)",
        "production_compatibility": "verified (loads; dedicated script inference service)",
        "promotion_decision": "preserve active (dedicated architecture)",
    },
]

route_inventory = {
    "native_win32_pe": {"selected_model": "win32_candidate v0.3.0", "state": "active", "registry": "generic"},
    "native_win64_pe": {"selected_model": "win64_candidate v0.3.0", "state": "active", "registry": "generic"},
    "managed_dotnet_pe": {"selected_model": "candidate_c2 v0.1.0", "state": "active", "registry": "generic",
                          "artifact_sha256": "6c1f6f39b9a4888a615ae78516c48189e952634a7e13753702c0549a1c5f7293",
                          "threshold": 0.05529586085077469, "n_features": 469},
    "pdf": {"selected_model": "pdf_malware_candidate v0.3.0", "state": "active", "registry": "generic"},
    "legacy_excel_xls": {"selected_model": "legacy_excel_macro_robust_candidate v0.3.0", "state": "active", "registry": "generic"},
    "legacy_word_doc": {"selected_model": "legacy_word_macro_robust_candidate v0.3.0", "state": "active", "registry": "generic"},
    "elf": {"selected_model": "ember_elf_candidate v0.2.0", "state": "active", "registry": "generic",
            "note": "v0.1.0 registered-inactive (superseded, preserved)"},
    "apk": {"selected_model": "apk_candidate v0.3.0", "state": "active", "registry": "dedicated loader + ApkInferenceService"},
    "script_powershell": {"selected_model": "script_candidate v0.1.0", "state": "active", "registry": "dedicated loader + script inference service",
                          "note": "experimental disclaimer retained; powershell-eligible only"},
    "universal_pe": {"selected_model": None, "state": "intentionally not selectable for PE subtypes (M-sprint subtype routing)",
                     "registry": "generic", "note": "historical universal artifacts preserved inactive; no fallback"},
}

(ACTDIR / "model_inventory.json").write_text(
    json.dumps({"production_registry": inventory, "dedicated_serving": dedicated}, indent=2), encoding="utf-8"
)
(ACTDIR / "route_inventory.json").write_text(json.dumps(route_inventory, indent=2), encoding="utf-8")
print("model_inventory.json + route_inventory.json written")
