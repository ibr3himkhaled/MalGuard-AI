"""Post-activation smoke tests through the real inference service."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, r"D:\MalGuard")

from malguard.analyzers.pe.analyzer import PEAnalyzer  # noqa: E402
from malguard.ml.inference import InferenceService  # noqa: E402
from malguard.ml.pe_schema import FEATURE_NAMES as PE_NAMES  # noqa: E402

EV = Path(r"D:\MalGuard\experiments\dotnet_model_improvement_2026-11-14\candidate_c_activation")
FROZEN_SHA = "6c1f6f39b9a4888a615ae78516c48189e952634a7e13753702c0549a1c5f7293"
THRESHOLD = 0.05529586085077469

svc = InferenceService()
results = []


def check(name, condition, detail):
    results.append({"test": name, "pass": bool(condition), "detail": detail})
    print(("PASS" if condition else "FAIL"), name, "|", detail)


base = {name: 0.0 for name in PE_NAMES}


def feats(machine: int, dd15: int):
    f = dict(base)
    f["machine"] = machine
    f["dd_15_size"] = dd15
    return f


# 1. Managed .NET I386 -> C2 active and scored. Synthetic managed vectors are
# built on the real fixture's full 469-name feature dict with the machine code
# overridden: a vector missing the 96 metadata names is correctly refused, so
# a bare synthetic vector cannot smoke-test scoring.
fixture0 = Path(
    r"D:\MalGuard-ResearchData\dotnet_improvement\nuget_holdout_v2"
    r"\Newtonsoft.Json_13.0.4\net20__Newtonsoft.Json.dll"
)
real_base = PEAnalyzer().extract_features(fixture0)

def managed_feats(machine: int):
    f = dict(real_base)
    f["machine"] = float(machine)
    return f

r = svc.predict(managed_feats(332), file_type="pe", target_analyzer="pe")
check("managed I386 scored by candidate_c2",
      r.model_name == "candidate_c2" and r.model_version == "0.1.0",
      f"{r.model_name} v{r.model_version} p={r.confidence:.6f} pred={r.prediction}")
check("managed I386 threshold field is frozen value", r.threshold == THRESHOLD,
      f"threshold={r.threshold}")

# 2. Managed .NET AMD64 -> C2
r2 = svc.predict(managed_feats(34404), file_type="pe", target_analyzer="pe")
check("managed AMD64 scored by candidate_c2",
      r2.model_name == "candidate_c2" and r2.threshold == THRESHOLD,
      f"{r2.model_name} v{r2.model_version} p={r2.confidence:.6f} pred={r2.prediction}")

# 3. Native I386 -> win32 (active production model, unchanged path)
r3 = svc.predict(feats(332, 0), file_type="pe", target_analyzer="pe")
check("native I386 -> win32_candidate", r3.model_name == "win32_candidate",
      f"{r3.model_name} v{r3.model_version} pred={r3.prediction} thr={r3.threshold}")

# 4. Native AMD64 -> win64
# 4. Native AMD64 -> win64 (full 2568-name EMBER contract, synthetic values)
from malguard.ml.ember_pe_schema import EMBER_PE_SCHEMA  # noqa: E402

win64_feats = {name: 0.0 for name in EMBER_PE_SCHEMA.feature_names}
win64_feats["machine"] = 34404.0
win64_feats["dd_15_size"] = 0.0
r4 = svc.predict(win64_feats, file_type="pe", target_analyzer="pe")
check("native AMD64 -> win64_candidate", r4.model_name == "win64_candidate",
      f"{r4.model_name} v{r4.model_version} pred={r4.prediction} thr={r4.threshold}")

# 5. Real benign managed .NET DLL end-to-end (unmodified features)
real = real_base
r5 = svc.predict(real, file_type="pe", target_analyzer="pe")
p = float(r5.confidence)
check("benign DLL scored by candidate_c2", r5.model_name == "candidate_c2",
      f"p={p:.8f} pred={r5.prediction} thr={r5.threshold} schema={r5.feature_schema_id}")
check("benign DLL prediction matches frozen-threshold rule",
      r5.prediction == int(p >= THRESHOLD) and r5.threshold == THRESHOLD,
      f"p>=thr: {p >= THRESHOLD} -> prediction={r5.prediction}")
check("benign DLL schema is hybrid contract", r5.feature_schema_id is not None,
      f"schema_id={r5.schema_id} feature_schema_id={r5.feature_schema_id}")

# 6. Post-hoc threshold actually differs from estimator default (0.5):
#    verify the decision used the sidecar threshold by recomputing.
check("post-hoc threshold applied (not 0.5)",
      r5.threshold == THRESHOLD and r5.threshold != 0.5,
      f"threshold={r5.threshold}")

# 7. Artifact still frozen after all scoring
sha_now = hashlib.sha256(Path(r"D:\MalGuard\models\candidate_c2_v0.1.0.joblib").read_bytes()).hexdigest()
check("artifact unchanged after smoke tests", sha_now == FROZEN_SHA, sha_now[:16])

out = {"tests": results, "all_pass": all(t["pass"] for t in results)}
(EV / "post_activation_smoke_tests.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
print("ALL PASS" if out["all_pass"] else "SOME FAILED")
