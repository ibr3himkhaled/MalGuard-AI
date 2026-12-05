"""Pre-activation routing + inference tests for candidate_c2_v0.1.0.

Run with the model registered (inactive). Checks selection, isolation, and
safe-failure behavior without activating anything.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, r"D:\MalGuard")

from malguard.ml.inference import InferenceService  # noqa: E402
from malguard.ml.pe_subtypes import PESubtype  # noqa: E402

results = []


def check(name, condition, detail):
    results.append({"test": name, "pass": bool(condition), "detail": detail})
    print(("PASS" if condition else "FAIL"), name, "|", detail)


svc = InferenceService()

# Synthetic PE feature vectors. Only routing-relevant keys matter here, but the
# full 373 PE names are provided so routing is realistic.
from malguard.ml.pe_schema import FEATURE_NAMES as PE_NAMES  # noqa: E402

base = {name: 0.0 for name in PE_NAMES}


def feats(machine: int, dd15: int):
    f = dict(base)
    f["machine"] = machine
    f["dd_15_size"] = dd15
    return f


def route_test(label, f, expect_model, expect_subtype=None):
    decision = svc.route(f, file_type="pe")
    model = decision.model_label
    ok = expect_model is None if model is None else (
        expect_model in (model,)
    )
    sub = decision.subtype.value if decision.subtype else None
    if expect_subtype is not None:
        ok = ok and sub == expect_subtype
    check(label, ok, f"model={model} subtype={sub} outcome={decision.outcome}")
    return decision


# Managed .NET I386/AMD64 -> candidate_c2 selected (even while inactive, the
# *routing* decision names the eligible model; active gate applies at scoring).
d = route_test("managed I386 -> candidate_c2", feats(332, 8), "candidate_c2 v0.1.0", "dotnet")
d = route_test("managed AMD64 -> candidate_c2", feats(34404, 8), "candidate_c2 v0.1.0", "dotnet")
# Native -> Win32/Win64 (real machine codes only; dd_15_size=0)
route_test("native I386 -> win32", feats(332, 0), "win32_candidate v0.3.0", "win32")
route_test("native AMD64 -> win64", feats(34404, 0), "win64_candidate v0.3.0", "win64")

# No Universal fallback for dotnet: the routed model must never be a universal one
dec = svc.route(feats(332, 8), file_type="pe")
check("no universal fallback for dotnet", "universal" not in (dec.model_label or "").lower(),
      f"model={dec.model_label}")

# Subtype detection unit checks
from malguard.ml.pe_subtypes import detect_pe_subtype  # noqa: E402

d1 = detect_pe_subtype(feats(332, 8))
d2 = detect_pe_subtype(feats(34404, 8))
d3 = detect_pe_subtype(feats(332, 0))
check("detect managed I386", d1.subtype is PESubtype.DOTNET, f"{d1.subtype} {getattr(d1,'reason','')}")
check("detect managed AMD64", d2.subtype is PESubtype.DOTNET, f"{d2.subtype} {getattr(d2,'reason','')}")
check("detect native I386", d3.subtype is PESubtype.WIN32, f"{d3.subtype}")

# Scoring while inactive must refuse (safe failure), not fabricate a probability.
from malguard.ml.inference import ExperimentalCandidateInactive  # noqa: E402

try:
    svc.predict(feats(332, 8), file_type="pe", target_analyzer="pe")
    check("inactive scoring refuses", False, "no exception raised")
except ExperimentalCandidateInactive as exc:
    check("inactive scoring refuses", True, f"{type(exc).__name__}: {exc}")
except Exception as exc:  # noqa: BLE001
    check("inactive scoring refuses", False, f"{type(exc).__name__}: {exc}")

# Real benign managed .NET DLL through the full analyzer path while inactive:
# must route to candidate_c2 and then refuse scoring (inactive), not regress
# to universal or a fabricated benign verdict.
from malguard.analyzers.pe.analyzer import PEAnalyzer  # noqa: E402

fixture = Path(
    r"D:\MalGuard-ResearchData\dotnet_improvement\nuget_holdout_v2"
    r"\Newtonsoft.Json_13.0.4\net20__Newtonsoft.Json.dll"
)
real = PEAnalyzer().extract_features(fixture)
dec = svc.route(real, file_type="pe")
check("benign DLL routes to candidate_c2", (dec.model_label or "").startswith("candidate_c2"),
      f"model={dec.model_label} subtype={dec.subtype.value if dec.subtype else None}")
try:
    r = svc.predict(real, file_type="pe", target_analyzer="pe")
    check("benign DLL scoring inactive refuses", False,
          f"scored anyway: prediction={r.prediction} conf={r.confidence}")
except ExperimentalCandidateInactive as exc:
    check("benign DLL scoring inactive refuses", True, str(exc)[:120])

out = {"tests": results,
       "all_pass": all(t["pass"] for t in results)}
ev = Path(r"D:\MalGuard\experiments\dotnet_model_improvement_2026-11-14\candidate_c_activation")
(ev / "routing_tests_pre_activation.json").write_text(
    json.dumps(out, indent=2), encoding="utf-8"
)
print("ALL PASS" if out["all_pass"] else "SOME FAILED")
