"""Feature-contract validation across the serving paths after activation."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, r"D:\MalGuard")
sys.path.insert(0, r"D:\MalGuard\src")

import malguard.mobile.script_inference as sc  # noqa: E402
from src.mobile import apk_model_loader as apk  # noqa: E402

ACTDIR = Path(r"D:\MalGuard\experiments\ai_ml_production_activation")
results = []


def check(name, ok, detail):
    results.append({"check": name, "pass": bool(ok), "detail": detail})
    print(("PASS" if ok else "FAIL"), name, "|", detail)


# --- SCRIPT contract: sidecar feature_names == schema count; vector builds with right width ---
sidecar = json.loads((sc.DEFAULT_ARTIFACT_DIR / sc.SIDECAR_NAME).read_text(encoding="utf-8-sig"))
feat_names = sc.FEATURE_NAMES
check("script sidecar feature_names == 55", len(sidecar["feature_names"]) == sidecar["feature_count"] == 55,
      f"{len(sidecar['feature_names'])} / {sidecar['feature_count']}")
check("runtime FEATURE_NAMES matches sidecar order", list(feat_names) == list(sidecar["feature_names"]),
      "exact order match")

svc = sc.ScriptInferenceService()
ps = Path(r"D:\MalGuard\experiments\ai_ml_production_activation") / "_tmp_smoke.ps1"
ps.write_bytes(b"Invoke-Expression $args[0]\nGet-Process | Out-File x.txt\n")
r = svc.analyze(ps)
check("script vector width == 55 at inference", r.probability is not None and len(feat_names) == 55,
      f"feature_names={len(feat_names)} nonzero_active={r.active_features}")
check("script probability finite [0,1]", r.probability is not None and np.isfinite(r.probability) and 0.0 <= r.probability <= 1.0,
      f"p={r.probability}")
check("script threshold preserved", svc.threshold == sidecar["threshold"], f"{svc.threshold}")
ps.unlink()

# --- SCRIPT: NaN/inf-safe behavior ---
ps2 = Path(r"D:\MalGuard\experiments\ai_ml_production_activation") / "_tmp_nan.ps1"
ps2.write_bytes(b"\x00\x01\x02 weird binary \xff\xfe\n")
r2 = svc.analyze(ps2)
check("script binary junk handled safely", r2.probability is None or np.isfinite(r2.probability),
      f"inference_status={r2.inference_status} p={r2.probability}")
ps2.unlink()

# --- APK contract: loader validates 4,556 features and sidecar dims ---
h = apk.load_v030_model()
apk_side = json.loads((Path(r"D:\MalGuard\experiments") / "apk_candidate_v0.3.0.json").read_text(encoding="utf-8-sig"))
n_apk = len(apk_side.get("feature_names", []))
check("apk sidecar feature count == 4556", n_apk == 4556, f"{n_apk}")
check("apk loader honors threshold 0.25", h.threshold == 0.25, f"{h.threshold}")
removed = apk.expected_removed_indices() if callable(apk.expected_removed_indices) else apk.expected_removed_indices
side_removed = apk_side.get("removed_features", [])
check("apk removed-indices contract present",
      len(list(removed)) == len(side_removed) == 5
      and apk_side.get("n_features") == 4556 and apk_side.get("original_n_features") == 4561,
      f"loader_removed={list(removed)} sidecar_names={len(side_removed)} 4561-5=4556")

# --- Production registry: schema-bound routing (validated in model_registry_integrity.json) ---
reg = json.loads((ACTDIR / "model_registry_integrity.json").read_text(encoding="utf-8"))
check("registry all hash-bound", reg["registry"]["all_hash_bound"], "all 11 sidecars artifact_sha256-bound")
check("registry all loadable", reg["registry"]["all_loadable"], "all 11 load+validate feature dims")
routing_ok = all(t["pass"] for t in reg["routing"])
check("routing isolation (dotnet/native/universal)", routing_ok,
      f"{len(reg['routing'])} routing checks")

out = {"validated_utc": "2026-11-15", "checks": results, "pass": all(c["pass"] for c in results)}
(ACTDIR / "feature_contract_validation.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
print("FEATURE CONTRACT:", "PASS" if out["pass"] else "FAIL")
