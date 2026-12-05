"""Post-rename verification: hashes, registry integrity, routing, dedicated loaders."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, r"D:\MalGuard")
sys.path.insert(0, r"D:\MalGuard\src")

ACTDIR = Path(r"D:\MalGuard\experiments\model_naming_standardization")
SNAP = json.loads((ACTDIR / "pre_naming_snapshot.json").read_text(encoding="utf-8"))
pre_models = {m["sidecar"]: m for m in SNAP["production_models"]}
pre_ded = SNAP["dedicated_serving_artifacts"]

checks = []


def check(name, ok, detail):
    checks.append({"check": name, "pass": bool(ok), "detail": str(detail)})
    print(("PASS" if ok else "FAIL"), name, "|", detail)


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


MODELS = Path(r"D:\MalGuard\models")

EXPECTED_ACTIVE = {
    "win32_candidate_v0.3.0.json",
    "win64_candidate_v0.3.0.json",
    "dotnet_candidate_v0.1.0.json",
    "pdf_candidate_v0.3.0.json",
    "excel_candidate_v0.3.0.json",
    "word_candidate_v0.3.0.json",
    "elf_candidate_v0.2.0.json",
}
EXPECTED_ARCHIVED = {
    "ember_elf_candidate_v0.1.0.json",
    "xgboost_v1.0.json", "lightgbm_v1.0.json", "random_forest_v1.0.json",
}

# 1. Registry contents + artifact hashes vs snapshot (renamed artifacts same bytes)
import re
active_files, archived_files = set(), set()
sidecar_name_ok = True
for meta_path in sorted(MODELS.glob("*.json")):
    artifact = meta_path.with_suffix(".joblib")
    meta = json.loads(meta_path.read_text(encoding="utf-8-sig"))
    m = re.match(r"^(?P<name>.+)_v(?P<ver>[\d.]+)\.json$", meta_path.name)
    digest = sha(artifact)
    if meta_path.name in pre_models:
        pre_art = pre_models[meta_path.name]["artifact_sha256"]
        check(f"artifact bytes preserved: {meta_path.name}", pre_art == digest, digest[:16])
    # filename <-> name field invariant
    check(f"sidecar name matches filename: {meta_path.name}",
          m and m.group("name") == meta.get("name"),
          f"name={meta.get('name')}")
    if meta.get("is_active") is True:
        active_files.add(meta_path.name)
    else:
        archived_files.add(meta_path.name)
    sidecar_name_ok &= bool(m and m.group("name") == meta.get("name"))

check("active set matches expected", active_files == EXPECTED_ACTIVE, f"got {sorted(active_files)}")
check("archived set matches expected", archived_files == EXPECTED_ARCHIVED, f"got {sorted(archived_files)}")
check("no old filenames remain", not (MODELS / "candidate_c2_v0.1.0.json").exists()
      and not (MODELS / "pdf_malware_candidate_v0.3.0.json").exists()
      and not (MODELS / "legacy_excel_macro_robust_candidate_v0.3.0.json").exists()
      and not (MODELS / "legacy_word_macro_robust_candidate_v0.3.0.json").exists()
      and not (MODELS / "ember_elf_candidate_v0.2.0.json").exists(),
      "old production filenames gone")

# 2. All models loadable via the registry
from malguard.ml.registry.model_registry import ModelRegistry  # noqa: E402
registry = ModelRegistry(MODELS)
load_failures = []
active_records = {}
for meta_path in sorted(MODELS.glob("*.json")):
    j = json.loads(meta_path.read_text(encoding="utf-8-sig"))
    rec = registry.load(j["name"], j["version"])
    if rec is None:
        load_failures.append(meta_path.name)
    elif j.get("is_active") is True:
        active_records[j["name"]] = rec
check("all 11 models loadable", not load_failures, f"failures={load_failures}")

# 3. Sidecar hash binding still valid (provenance artifact_sha256 == artifact bytes)
binding_fail = []
for meta_path in sorted(MODELS.glob("*.json")):
    j = json.loads(meta_path.read_text(encoding="utf-8-sig"))
    bound = (j.get("provenance") or {}).get("artifact_sha256")
    digest = sha(meta_path.with_suffix(".joblib"))
    if bound and bound != digest:
        binding_fail.append(meta_path.name)
check("all hash-bound sidecars still bind correct bytes", not binding_fail, f"failures={binding_fail}")

# 4. Routing through the real inference service
from malguard.ml.inference import InferenceService  # noqa: E402
from malguard.ml.pe_schema import FEATURE_NAMES as PE_NAMES  # noqa: E402
from malguard.ml.ember_pe_schema import EMBER_PE_SCHEMA  # noqa: E402
svc = InferenceService()
routing = []


def pe(machine, dd15, feats=None):
    f = dict(feats or {n: 0.0 for n in PE_NAMES})
    f["machine"] = machine
    f["dd_15_size"] = dd15
    return f


d1 = svc.route(pe(332, 8), file_type="pe")
routing.append(check("managed .NET -> dotnet_candidate", (d1.model_label or "").startswith("dotnet_candidate"), d1.model_label))
d3 = svc.route(pe(332, 0), file_type="pe")
routing.append(check("native I386 -> win32", (d3.model_label or "").startswith("win32"), d3.model_label))
w = {n: 0.0 for n in EMBER_PE_SCHEMA.feature_names}
w["machine"] = 34404.0
w["dd_15_size"] = 0.0
d4 = svc.route(w, file_type="pe")
routing.append(check("native AMD64 -> win64", (d4.model_label or "").startswith("win64"), d4.model_label))
routing.append(check("no universal fallback for dotnet", "universal" not in (d1.model_label or "").lower(), d1.model_label))

# 5. Dedicated serving paths
from src.mobile.apk_model_loader import load_v030_model  # noqa: E402
h = load_v030_model()
check("APK dedicated loader works", h is not None and h.threshold == 0.25,
      f"artifact={h.artifact_path.name} thr={h.threshold}")
apk_pre = pre_ded["apk_v030_active"]["artifact_sha256"]
check("APK artifact bytes preserved", sha(h.artifact_path) == apk_pre, apk_pre[:16])

import malguard.mobile.script_inference as sc  # noqa: E402
m, s, thr = sc._load_script_model()
check("SCRIPT dedicated loader works + active", s.get("name") == "powershell_candidate" and s.get("is_active") is True and thr == 0.4617879934803036,
      f"name={s.get('name')} active={s.get('is_active')} thr={thr}")
script_pre = pre_ded["script_v010"]["artifact_sha256"]
check("SCRIPT artifact bytes preserved", sha(sc.DEFAULT_ARTIFACT_DIR / sc.ARTIFACT_NAME) == script_pre, script_pre[:16])

# PowerShell end-to-end scoring
tmp = Path(r"D:\MalGuard\experiments\model_naming_standardization\_tmp_route.ps1")
tmp.write_bytes(b"Invoke-Expression $args[0]\nGet-Process | Out-File x.txt\n")
r = sc.ScriptInferenceService().analyze(tmp)
check("PowerShell route scores with new model label",
      r.ai_scored is True and r.model == "powershell_candidate_v0.1.0",
      f"model={r.model} p={r.probability}")
tmp.unlink()

out = {"checks": checks, "pass": all(c["pass"] for c in checks)}
(ACTDIR / "post_rename_verification.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
print("POST-RENAME VERIFICATION:", "PASS" if out["pass"] else "FAIL")
