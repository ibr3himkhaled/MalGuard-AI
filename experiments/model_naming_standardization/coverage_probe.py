"""Runtime coverage probe: what does the production router actually do per file type?

For each supported file-type route, ask the production InferenceService +
registry what an upload would receive (active model / withheld / unsupported).
"""
from __future__ import annotations

import json
import sys

sys.path.insert(0, r"D:\MalGuard")
sys.path.insert(0, r"D:\MalGuard\src")

from malguard.ml.inference import InferenceService
from malguard.ml.universal_schema import FEATURE_NAMES as UNIV
from malguard.ml.pe_schema import FEATURE_NAMES as PE
from malguard.ml.ember_pe_schema import EMBER_PE_SCHEMA

svc = InferenceService()
engine = svc.engine
reg = engine.registry

def active_for(analyzer):
    r = reg.get_active_for_analyzer(analyzer)
    return f"{r.name} v{r.version}" if r else None

rows = {}
# active model per target analyzer, straight from the production registry
for target in ("pe", "win32", "win64", "dotnet", "pdf", "legacy_excel",
               "legacy_word", "legacy_office", "elf", "apk", "script",
               "universal", "ooxml", "odf", "msi", "rtf", "archive"):
    rows[f"active_for({target})"] = active_for(target)

# route() decisions for the file types the executor's generic branch serves
def probe(ft, features):
    try:
        d = svc.route(features, file_type=ft)
        return {"model": d.model_label, "outcome": str(d.outcome), "skip": str(d.skip_reasons[0])[:110] if getattr(d, "skip_reasons", None) else None}
    except Exception as e:  # noqa: BLE001
        return {"error": f"{type(e).__name__}: {e}"[:130]}

u = {n: 0.0 for n in UNIV}
for ft in ("ooxml", "odf", "msi", "rtf", "archive", "elf", "pdf", "pe"):
    rows[f"route({ft})"] = probe(ft, u)

# PE subtypes through the actual subtype detector path
def pe_probe(machine, dd15):
    f = {n: 0.0 for n in PE}
    f["machine"] = machine
    f["dd_15_size"] = dd15
    d = svc.route(f, file_type="pe")
    return {"model": d.model_label, "outcome": str(d.outcome)}

rows["route(pe I386)"] = pe_probe(332, 8)
rows["route(pe AMD64)"] = pe_probe(34404, 0)
rows["route(pe managed)"] = pe_probe(332, 5)

# dedicated services
from src.mobile.apk_model_loader import load_v030_model  # noqa: E402
h = load_v030_model()
rows["apk_dedicated"] = {"artifact": h.artifact_path.name, "threshold": h.threshold,
                         "sidecar": {k: h.sidecar.get(k) for k in ("name", "version", "is_active")}}

import malguard.mobile.script_inference as sc  # noqa: E402
m, s, thr = sc._load_script_model()
rows["script_dedicated"] = {"name": s.get("name"), "version": s.get("version"),
                            "is_active": s.get("is_active"), "threshold": thr}
# script language eligibility rules
import inspect  # noqa: E402
elig = inspect.getsource(sc)  # noqa: E402
rows["script_eligible_languages"] = [ln.strip() for ln in elig.splitlines()
                                     if "languages" in ln.lower() and "=" in ln and not ln.strip().startswith("#")][:6]

print(json.dumps(rows, indent=1, default=str))
